// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use rustix::io::{Errno, fcntl_dupfd_cloexec};
use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, recv, send,
    socket_with,
};

use crate::error::{Error, Result};
use crate::fork::Owner;
use crate::wire::{LENGTH, REPLY_MAX, length};

const FIRST: usize = 4 << 10;
const SLACK: Duration = Duration::from_millis(1);
const BEHIND_STANDARD: RawFd = 3;

pub(crate) struct Link {
    socket: OwnedFd,
    owner: Owner,
    patience: Duration,
}

impl Link {
    pub(crate) fn open(path: &Path, deadline: Instant) -> Result<Link> {
        if path.as_os_str().is_empty() {
            return Err(Errno::INVAL.into());
        }
        let address = SocketAddrUnix::new(path)?;
        let owner = Owner::current()?;
        let socket = socket_with(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let mut link = Link {
            socket: at_or_above(socket, BEHIND_STANDARD)?,
            owner,
            patience: Duration::MAX,
        };
        loop {
            link.wait_until(deadline)?;
            match connect(&link.socket, &address) {
                Ok(()) => return Ok(link),
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(errno) => return Err(errno.into()),
            }
        }
    }

    pub(crate) fn is_own(&self) -> bool {
        self.owner.is_current()
    }

    fn wait_until(&mut self, deadline: Instant) -> Result<()> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Errno::TIMEDOUT.into());
        }
        let patience = in_milliseconds(left);
        if patience.abs_diff(self.patience) > SLACK {
            for side in [Timeout::Send, Timeout::Recv] {
                set_socket_timeout(&self.socket, side, Some(patience))?;
            }
            self.patience = patience;
        }
        Ok(())
    }

    pub(crate) fn exchange(
        &mut self,
        request: &[u8],
        reply: &mut Vec<u8>,
        deadline: Instant,
    ) -> Result<Option<usize>> {
        let mut sent = 0;
        while sent < request.len() {
            self.wait_until(deadline)?;
            match send(&self.socket, &request[sent..], SendFlags::NOSIGNAL) {
                Ok(count) => sent += count,
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(Errno::PIPE | Errno::CONNRESET) => return Ok(None),
                Err(errno) => return Err(errno.into()),
            }
        }
        if reply.len() < FIRST {
            reply.resize(FIRST, 0);
        }
        let mut have = 0;
        let mut want = None;
        while want.is_none_or(|want| have < want) {
            self.wait_until(deadline)?;
            match recv(&self.socket, &mut reply[have..], RecvFlags::empty()) {
                Ok((0, _)) | Err(Errno::CONNRESET) if have == 0 => return Ok(None),
                Ok((0, _)) => return Err(Errno::CONNRESET.into()),
                Ok((count, _)) => have += count,
                Err(Errno::INTR | Errno::AGAIN) => {}
                Err(errno) => return Err(errno.into()),
            }
            if want.is_none()
                && let Some(length) = length(&reply[..have])
            {
                if length > REPLY_MAX {
                    return Err(Error::Malformed(format!("it takes {length} bytes")));
                }
                let end = LENGTH + length;
                if reply.len() < end {
                    reply.resize(end, 0);
                }
                want = Some(end);
            }
        }
        if want != Some(have) {
            return Err(Error::Malformed("bytes follow it".to_owned()));
        }
        Ok(want)
    }
}

fn at_or_above(socket: OwnedFd, lowest: RawFd) -> Result<OwnedFd> {
    if socket.as_raw_fd() >= lowest {
        return Ok(socket);
    }
    Ok(fcntl_dupfd_cloexec(&socket, lowest)?)
}

fn in_milliseconds(left: Duration) -> Duration {
    Duration::from_secs(left.as_secs()) + Duration::from_millis(u64::from(left.subsec_millis()) + 1)
}

#[cfg(test)]
mod tests {
    use rustix::io::{FdFlags, fcntl_getfd};
    use rustix::net::socketpair;

    use super::*;

    /// fcntl(2): `F_DUPFD_CLOEXEC` gives a descriptor at or above its argument, which is the same open file
    /// and has `FD_CLOEXEC` set. A socket below the bound moves there, and one that is not below it stays
    /// where it is.
    #[test]
    fn a_socket_below_the_bound_moves_there() {
        let stream = (AddressFamily::UNIX, SocketType::STREAM);
        let (ours, theirs) = socketpair(stream.0, stream.1, SocketFlags::CLOEXEC, None).unwrap();
        let was = ours.as_raw_fd();
        let stayed = at_or_above(ours, was).unwrap();
        assert_eq!(stayed.as_raw_fd(), was);

        let moved = at_or_above(stayed, was + 100).unwrap();
        assert!(moved.as_raw_fd() >= was + 100);
        assert!(fcntl_getfd(&moved).unwrap().contains(FdFlags::CLOEXEC));
        assert_eq!(send(&moved, b"x", SendFlags::empty()), Ok(1));
        let mut byte = [0];
        assert_eq!(
            recv(&theirs, &mut byte, RecvFlags::empty()).map(|got| got.0),
            Ok(1)
        );
        assert_eq!(&byte, b"x");
    }

    /// `SO_RCVTIMEO` of socket(7) takes seconds and microseconds, and of the latter fewer than a million. A
    /// wait is no shorter than what is left.
    #[test]
    fn a_wait_ends_on_a_whole_millisecond() {
        let nanoseconds = |left| in_milliseconds(Duration::from_nanos(left)).as_nanos();
        assert_eq!(nanoseconds(1), 1_000_000);
        assert_eq!(nanoseconds(1_000_000), 2_000_000);
        assert_eq!(nanoseconds(29_999_999_500), 30_000_000_000);
        assert_eq!(nanoseconds(999_999_999), 1_000_000_000);
        assert_eq!(nanoseconds(30_000_000_000), 30_001_000_000);
    }
}
