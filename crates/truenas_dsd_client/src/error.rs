// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::{error, fmt, io};

use libc::{EAGAIN, EINVAL, EIO, EMSGSIZE, ENOTUNIQ, EPROTO, EPROTONOSUPPORT};
use rustix::io::Errno;

use crate::wire::Refusal;

/// This crate's result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a call gave no answer. A user or a group that no domain has is not one of these, but `Ok(None)`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The connection failed, or the call took longer than the client's timeout, which is
    /// [`TimedOut`](io::ErrorKind::TimedOut).
    Io(io::Error),
    /// The request takes more than [`REQUEST_MAX`](crate::wire::REQUEST_MAX) bytes and was not sent.
    TooLong,
    /// The daemon speaks this version of the protocol, which is not the crate's.
    Version(u32),
    /// The reply is not one that the protocol has for the request, for this reason.
    Malformed(String),
    /// The daemon refused the request.
    Refused {
        /// Why it did.
        refusal: Refusal,
        /// The same in a line for a person to read.
        reason: String,
    },
}

impl Error {
    /// The errno that stands for the error. That of [`Io`](Error::Io) is the failure's own, and `EIO` where
    /// the failure has none.
    pub fn errno(&self) -> i32 {
        match self {
            Error::Io(err) => err.raw_os_error().unwrap_or(EIO),
            Error::TooLong => EINVAL,
            Error::Version(_) => EPROTONOSUPPORT,
            Error::Malformed(_) => EPROTO,
            Error::Refused { refusal, .. } => match refusal {
                Refusal::BadVersion => EPROTONOSUPPORT,
                Refusal::BadRequest => EPROTO,
                Refusal::BadArgument => EINVAL,
                Refusal::Unavailable | Refusal::Stopping | Refusal::Unasked => EAGAIN,
                Refusal::Ambiguous | Refusal::Unconfirmed => ENOTUNIQ,
                Refusal::Failed => EIO,
                Refusal::TooLarge => EMSGSIZE,
            },
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "the daemon's socket: {err}"),
            Error::TooLong => f.write_str("the request is longer than the daemon takes"),
            Error::Version(version) => write!(f, "the daemon speaks version {version} of the protocol"),
            Error::Malformed(why) => write!(f, "the daemon's reply is malformed: {why}"),
            Error::Refused { reason, .. } => f.write_str(reason),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<Errno> for Error {
    fn from(errno: Errno) -> Error {
        Error::Io(errno.into())
    }
}
