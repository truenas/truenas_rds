// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::{error, fmt, io};

/// This crate's result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation on the domain failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A system call failed.
    Io(io::Error),
    /// The DNS lookup failed.
    Dns(truenas_dns::Error),
    /// The directory refused the operation, or the connection failed.
    Ldap(truenas_ldap::Error),
    /// An argument was refused before anything was sent.
    Invalid(&'static str),
    /// A reply that does not decode.
    Malformed(&'static str),
    /// The directory gave no value of the attribute named, which was asked
    /// for.
    Missing(&'static str),
    /// No domain controller answered as asked.
    NoDomainController,
    /// No domain controller answered as asked, and one answered that it holds no such account as the search
    /// named, which [MS-NRPC] 3.5.4.3.1 reports as ERROR_NO_SUCH_USER.
    UnknownAccount,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "{err}"),
            Error::Dns(err) => write!(f, "{err}"),
            Error::Ldap(err) => write!(f, "{err}"),
            Error::Invalid(why) => write!(f, "refused: {why}"),
            Error::Malformed(why) => write!(f, "malformed: {why}"),
            Error::Missing(attribute) => {
                write!(f, "the directory gave no {attribute}")
            }
            Error::NoDomainController => f.write_str("no domain controller answered as asked"),
            Error::UnknownAccount => f.write_str("no domain controller holds the account asked for"),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            Error::Dns(err) => Some(err),
            Error::Ldap(err) => Some(err),
            _ => None,
        }
    }
}

impl From<truenas_rds_common::sid::Error> for Error {
    fn from(err: truenas_rds_common::sid::Error) -> Error {
        Error::Malformed(err.what())
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Error {
        Error::Io(err)
    }
}

impl From<truenas_dns::Error> for Error {
    fn from(err: truenas_dns::Error) -> Error {
        Error::Dns(err)
    }
}

impl From<truenas_ldap::Error> for Error {
    fn from(err: truenas_ldap::Error) -> Error {
        Error::Ldap(err)
    }
}

pub(crate) fn codec(err: truenas_ldap::Error) -> Error {
    match err {
        truenas_ldap::Error::Malformed(why) => Error::Malformed(why),
        err => Error::Ldap(err),
    }
}
