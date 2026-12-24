// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::net::sockopt::{Timeout, set_socket_timeout};
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};

use crate::error::{Error, Result};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub(crate) struct Link {
    dir: PathBuf,
    preferred: Option<PathBuf>,
    socket: &'static str,
    uid: u32,
    timeout: Option<Duration>,
    stream: Option<UnixStream>,
    pid: u32,
}

impl Link {
    pub(crate) fn new(dir: &Path, socket: &'static str, uid: u32) -> Link {
        Link {
            dir: dir.to_owned(),
            preferred: None,
            socket,
            uid,
            timeout: Some(TIMEOUT),
            stream: None,
            pid: std::process::id(),
        }
    }

    pub(crate) fn preferring(mut self, dir: &Path) -> Link {
        self.preferred = Some(dir.to_owned());
        self
    }

    pub(crate) fn set_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        if timeout == Some(Duration::ZERO) {
            return Err(io::Error::new(ErrorKind::InvalidInput, "a wait of zero").into());
        }
        if let Some(stream) = &self.stream {
            stream.set_read_timeout(timeout)?;
            stream.set_write_timeout(timeout)?;
        }
        self.timeout = timeout;
        Ok(())
    }

    pub(crate) fn request<T>(
        &mut self,
        reopen: bool,
        greet: impl Fn(&mut UnixStream) -> Result<()>,
        exchange: impl Fn(&mut UnixStream) -> Result<T>,
    ) -> Result<T> {
        if self.pid != std::process::id() {
            self.stream = None;
            self.pid = std::process::id();
        }
        if let Some(mut stream) = self.stream.take() {
            match exchange(&mut stream) {
                Ok(reply) => {
                    self.stream = Some(stream);
                    return Ok(reply);
                }
                Err(err) if reopen && closed(&err) => {}
                Err(err) => return Err(err),
            }
        } else if !reopen {
            return Err(Error::Io(io::Error::new(
                ErrorKind::NotConnected,
                "the connection closed",
            )));
        }
        let mut stream = self.open()?;
        greet(&mut stream)?;
        let reply = exchange(&mut stream)?;
        self.stream = Some(stream);
        Ok(reply)
    }

    fn open(&self) -> Result<UnixStream> {
        if let Some(preferred) = &self.preferred
            && fs::symlink_metadata(preferred.join(self.socket)).is_ok()
        {
            match self.open_in(preferred) {
                Err(Error::Io(err)) if err.kind() == ErrorKind::ConnectionRefused => {}
                opened => return opened,
            }
        }
        self.open_in(&self.dir)
    }

    fn open_in(&self, dir: &Path) -> Result<UnixStream> {
        let path = trusted_socket(dir, self.socket, self.uid)?;
        let stream = connect(&path, self.timeout)?;
        stream.set_read_timeout(self.timeout)?;
        stream.set_write_timeout(self.timeout)?;
        Ok(stream)
    }
}

fn connect(path: &Path, timeout: Option<Duration>) -> io::Result<UnixStream> {
    let socket = rustix::net::socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    let address = SocketAddrUnix::new(path)?;
    let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));
    loop {
        let left = deadline.map(|deadline| {
            let left = deadline.saturating_duration_since(Instant::now());
            Duration::from_micros(u64::try_from(left.as_micros()).unwrap_or(u64::MAX))
        });
        if left.is_some_and(|left| left.is_zero()) {
            return Err(ErrorKind::TimedOut.into());
        }
        set_socket_timeout(&socket, Timeout::Send, left)?;
        match rustix::net::connect(&socket, &address) {
            Ok(()) => return Ok(UnixStream::from(socket)),
            Err(rustix::io::Errno::INTR) => {}
            Err(rustix::io::Errno::AGAIN) => return Err(ErrorKind::TimedOut.into()),
            Err(err) => return Err(err.into()),
        }
    }
}

fn closed(err: &Error) -> bool {
    matches!(
        err,
        Error::Io(io) if matches!(
            io.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionReset
                | ErrorKind::ConnectionAborted
                | ErrorKind::NotConnected
                | ErrorKind::UnexpectedEof
        )
    )
}

fn trusted_socket(dir: &Path, name: &str, uid: u32) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.is_dir() || meta.uid() != uid {
        return Err(Error::Untrusted("socket directory"));
    }
    if meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0 {
        return Err(Error::Untrusted("socket directory writable by others"));
    }
    let path = dir.join(name);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.file_type().is_socket() || meta.uid() != uid {
        return Err(Error::Untrusted("socket"));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::mpsc;

    #[test]
    fn a_connect_waits_no_longer_than_the_timeout() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("pipe");
        let listener = UnixListener::bind(&path).unwrap();
        rustix::net::listen(&listener, 0).unwrap();
        let _queued = UnixStream::connect(&path).unwrap();
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let mut link = Link::new(dir.path(), "pipe", uid);
        link.set_timeout(Some(Duration::from_millis(300))).unwrap();
        let (done, waited) = mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let result = link.request(true, |_| Ok(()), |_| Ok(()));
            let _ = done.send((result, start.elapsed()));
        });
        let (result, elapsed) = waited
            .recv_timeout(Duration::from_secs(10))
            .expect("the connect waited past the timeout");
        let err = result.unwrap_err();
        assert!(
            matches!(&err, Error::Io(io) if io.kind() == ErrorKind::TimedOut),
            "{err:?}"
        );
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        drop(listener);
    }
}
