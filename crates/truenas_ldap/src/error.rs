// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::message::ResultCode;
use std::fmt;

/// A result of this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// What went wrong.
#[derive(Debug)]
pub enum Error {
    /// Bytes from the peer that do not decode as the protocol defines them.
    Malformed(&'static str),
    /// A request or a value that this crate will not send.
    Refused(&'static str),
    /// A filter, a DN or a schema description in its string form that does not parse, with the byte offset
    /// where it stops.
    Syntax {
        /// What was being parsed.
        what: &'static str,
        /// The offset of the first byte that does not fit.
        at: usize,
    },
    /// A request that the connection's state does not allow now, such as an operation during a bind.
    State(&'static str),
    /// The server ended a step that needs success with another result.
    Server {
        /// The result code.
        code: ResultCode,
        /// The diagnostic message, decoded lossily.
        message: String,
    },
    /// A GSSAPI call failed.
    Gss(truenas_gssapi::Error),
    /// The transport failed, as a connect, a send or the client's ring can.
    #[cfg(feature = "client")]
    Io(std::io::Error),
    /// The TLS handshake failed, as it does for a certificate that is not trusted.
    #[cfg(feature = "client")]
    Tls(truenas_ktls::Error),
    /// The connection closed for the reason given.
    #[cfg(feature = "client")]
    Closed(truenas_ros::net::CloseReason),
    /// The addresses of the host to connect to could not be had.
    #[cfg(feature = "client")]
    Resolve(truenas_dns::Error),
}

impl Error {
    /// The result code of [`Error::Server`], and `None` for any other error.
    pub fn code(&self) -> Option<ResultCode> {
        match self {
            Error::Server { code, .. } => Some(*code),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "malformed LDAP data: {what}"),
            Error::Refused(why) => write!(f, "LDAP request refused: {why}"),
            Error::Syntax { what, at } => write!(f, "{what} does not parse at byte {at}"),
            Error::State(why) => write!(f, "LDAP connection state: {why}"),
            Error::Server { code, message } if message.is_empty() => write!(f, "LDAP server: {code}"),
            Error::Server { code, message } => write!(f, "LDAP server: {code}: {message}"),
            Error::Gss(err) => write!(f, "LDAP SASL: {err}"),
            #[cfg(feature = "client")]
            Error::Io(err) => write!(f, "LDAP transport: {err}"),
            #[cfg(feature = "client")]
            Error::Tls(err) => write!(f, "LDAP TLS: {err}"),
            #[cfg(feature = "client")]
            Error::Closed(reason) => write!(f, "LDAP connection closed: {reason:?}"),
            #[cfg(feature = "client")]
            Error::Resolve(err) => write!(f, "LDAP host lookup: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Gss(err) => Some(err),
            #[cfg(feature = "client")]
            Error::Io(err) => Some(err),
            #[cfg(feature = "client")]
            Error::Tls(err) => Some(err),
            #[cfg(feature = "client")]
            Error::Resolve(err) => Some(err),
            _ => None,
        }
    }
}

impl From<truenas_gssapi::Error> for Error {
    fn from(err: truenas_gssapi::Error) -> Error {
        Error::Gss(err)
    }
}

#[cfg(feature = "client")]
impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Error {
        Error::Io(err)
    }
}

#[cfg(feature = "client")]
impl From<truenas_dns::Error> for Error {
    fn from(err: truenas_dns::Error) -> Error {
        Error::Resolve(err)
    }
}
