// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::ffi::c_int;
use std::path::Path;
use std::time::Duration;

use truenas_dsd_client::{Client, Error, Key, Range, Refusal};

use crate::entry::{Grp, Passwd};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    NotFound,
    Again,
    TooSmall,
    NoMemory,
    Unavailable(c_int),
}

impl From<Error> for Failure {
    fn from(err: Error) -> Failure {
        let unavailable = Failure::Unavailable(err.errno());
        match err {
            Error::TooLong => Failure::NotFound,
            Error::Refused { refusal, .. } => match refusal {
                Refusal::Unavailable | Refusal::Stopping | Refusal::Unasked => Failure::Again,
                Refusal::Ambiguous | Refusal::Unconfirmed => Failure::NotFound,
                Refusal::BadVersion
                | Refusal::BadRequest
                | Refusal::BadArgument
                | Refusal::Failed
                | Refusal::TooLarge => unavailable,
            },
            _ => unavailable,
        }
    }
}

pub(crate) struct Page<T> {
    pub(crate) entries: Vec<T>,
    pub(crate) next: Option<String>,
}

pub(crate) fn user(socket: &Path, key: Key<'_>) -> Result<Passwd, Failure> {
    match Client::new(socket, TIMEOUT).user(key)? {
        Some(user) => Ok(Passwd::from(&user)),
        None => Err(Failure::NotFound),
    }
}

pub(crate) fn group(socket: &Path, key: Key<'_>) -> Result<Grp, Failure> {
    match Client::new(socket, TIMEOUT).group(key)? {
        Some(group) => Ok(Grp::from(&group)),
        None => Err(Failure::NotFound),
    }
}

pub(crate) fn gids(socket: &Path, name: &str) -> Result<Vec<u32>, Failure> {
    Client::new(socket, TIMEOUT)
        .user_gids(Key::Name(name))?
        .ok_or(Failure::NotFound)
}

fn range(after: &str) -> Range<'_> {
    Range {
        after,
        ..Range::default()
    }
}

fn owned<'a, E, T: From<&'a E>>(page: &'a truenas_dsd_client::Page<'_, E>) -> Page<T> {
    Page {
        entries: page.entries.iter().map(T::from).collect(),
        next: page.next.map(str::to_owned),
    }
}

pub(crate) fn users(socket: &Path, after: &str) -> Result<Page<Passwd>, Failure> {
    Ok(owned(&Client::new(socket, TIMEOUT).users(range(after))?))
}

pub(crate) fn groups(socket: &Path, after: &str) -> Result<Page<Grp>, Failure> {
    Ok(owned(&Client::new(socket, TIMEOUT).groups(range(after))?))
}

#[cfg(test)]
mod tests {
    use std::io;

    use libc::{ECONNREFUSED, EINVAL, EIO, EMSGSIZE, ENOENT, EPROTO, EPROTONOSUPPORT, ETIMEDOUT};

    use super::*;

    fn refused(refusal: Refusal) -> Failure {
        Failure::from(Error::Refused {
            refusal,
            reason: String::new(),
        })
    }

    /// The table in the crate doc.
    #[test]
    fn what_a_failure_of_the_client_is() {
        for refusal in [Refusal::Unavailable, Refusal::Stopping, Refusal::Unasked] {
            assert_eq!(refused(refusal), Failure::Again, "{refusal:?}");
        }
        for refusal in [Refusal::Ambiguous, Refusal::Unconfirmed] {
            assert_eq!(refused(refusal), Failure::NotFound, "{refusal:?}");
        }
        assert_eq!(
            refused(Refusal::BadVersion),
            Failure::Unavailable(EPROTONOSUPPORT)
        );
        assert_eq!(refused(Refusal::BadRequest), Failure::Unavailable(EPROTO));
        assert_eq!(refused(Refusal::BadArgument), Failure::Unavailable(EINVAL));
        assert_eq!(refused(Refusal::Failed), Failure::Unavailable(EIO));
        assert_eq!(refused(Refusal::TooLarge), Failure::Unavailable(EMSGSIZE));
        for errno in [ENOENT, ECONNREFUSED, ETIMEDOUT] {
            let err = Error::Io(io::Error::from_raw_os_error(errno));
            assert_eq!(Failure::from(err), Failure::Unavailable(errno));
        }
        let other = Error::Io(io::Error::other("no errno"));
        assert_eq!(Failure::from(other), Failure::Unavailable(EIO));
        assert_eq!(Failure::from(Error::TooLong), Failure::NotFound);
        assert_eq!(
            Failure::from(Error::Version(2)),
            Failure::Unavailable(EPROTONOSUPPORT)
        );
        let malformed = Error::Malformed(String::new());
        assert_eq!(Failure::from(malformed), Failure::Unavailable(EPROTO));
    }
}
