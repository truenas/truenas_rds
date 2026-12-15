// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::{error, fmt, io};

/// This crate's result type.
pub type Result<T> = std::result::Result<T, Error>;

/// A failure to get an answer from a daemon.
///
/// A lookup that finds nothing is not one of these: it is `Ok(None)`.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A system call failed: connecting, sending, or receiving.
    Io(io::Error),
    /// The socket, or the directory holding it, is not the daemon's: the
    /// wrong kind of file, owned by another user, or a directory that
    /// another user may write to.
    Untrusted(&'static str),
    /// The daemon speaks another protocol version, this one.
    Version(u32),
    /// The daemon answered that the request failed, with nothing more.
    Failed,
    /// The daemon answered that the request failed, and why.
    Status(Status),
    /// An argument cannot be sent: too long for its field, or holding a
    /// byte the field's framing reserves.
    Argument(&'static str),
    /// The reply is shorter than its layout, or holds a value that cannot
    /// be represented.
    Malformed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "daemon socket: {err}"),
            Error::Untrusted(what) => {
                write!(f, "not the daemon's socket: {what}")
            }
            Error::Version(version) => {
                write!(f, "the daemon speaks protocol version {version}")
            }
            Error::Failed => f.write_str("the daemon refused the request"),
            Error::Status(status) => {
                write!(f, "the daemon refused the request: {status}")
            }
            Error::Argument(what) => write!(f, "argument: {what}"),
            Error::Malformed(what) => write!(f, "malformed reply: {what}"),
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

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Error {
        Error::Io(err)
    }
}

/// Why a daemon refused a request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// winbindd's NT status: its code, its name, and its message.
    Nt {
        /// The 32-bit status code.
        code: u32,
        /// The status by name, as `NT_STATUS_ACCESS_DENIED`.
        name: String,
        /// The message for a person.
        message: String,
    },
    /// sssd's errno.
    Errno(u32),
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Status::Nt { code, name, .. } if !name.is_empty() => {
                write!(f, "{name} ({code:#010x})")
            }
            Status::Nt { code, .. } => write!(f, "status {code:#010x}"),
            Status::Errno(errno) => write!(f, "errno {errno}"),
        }
    }
}
