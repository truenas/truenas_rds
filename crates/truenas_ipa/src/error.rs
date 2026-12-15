// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;

/// The result of an operation on the domain.
pub type Result<T> = std::result::Result<T, Error>;

/// Why an operation on the domain failed.
#[derive(Debug)]
pub enum Error {
    /// The directory refused the operation or the connection failed. A
    /// refusal for lack of rights is `LDAP_INSUFFICIENT_ACCESS`.
    Ldap(truenas_ldap::Error),
    /// libkrb5 failed to write keys into a key table.
    Krb5(truenas_krb5::Error),
    /// An argument was refused before anything was sent.
    Invalid(String),
    /// An entry the operation needs is not in the directory.
    NotFound(String),
    /// The directory answered with data that IPA does not write.
    Malformed(String),
    /// The host is one of the domain's IPA servers, which IPA's commands do
    /// not let be disabled.
    IpaServer(String),
}

impl Error {
    /// The LDAP error if this is a refusal by the directory or a failure of
    /// the connection.
    pub fn ldap(&self) -> Option<&truenas_ldap::Error> {
        match self {
            Error::Ldap(err) => Some(err),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Ldap(err) => write!(f, "{err}"),
            Error::Krb5(err) => write!(f, "{err}"),
            Error::Invalid(why) => write!(f, "refused: {why}"),
            Error::NotFound(what) => write!(f, "not found: {what}"),
            Error::Malformed(why) => write!(f, "malformed: {why}"),
            Error::IpaServer(fqdn) => {
                write!(f, "refused: {fqdn} is an IPA server")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Ldap(err) => Some(err),
            Error::Krb5(err) => Some(err),
            _ => None,
        }
    }
}

impl From<truenas_ldap::Error> for Error {
    fn from(err: truenas_ldap::Error) -> Error {
        Error::Ldap(err)
    }
}

impl From<truenas_krb5::Error> for Error {
    fn from(err: truenas_krb5::Error) -> Error {
        Error::Krb5(err)
    }
}
