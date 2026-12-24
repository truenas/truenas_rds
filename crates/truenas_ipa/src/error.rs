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
    /// An HTTP request was refused before it was sent, or a response did not
    /// parse.
    Http(truenas_rds_common::http::Error),
    /// The server answered a call to its API with a status other than
    /// success.
    Status {
        /// The answer's status code, which is not of the Successful 2xx class (RFC 9110 §15.3).
        status: u16,
        /// The reason phrase, which may be empty and which RFC 9112 §4 has a client not rely on.
        reason: String,
    },
    /// Reaching the server's API failed, in looking up its name, in the
    /// connection, in TLS or in Negotiate's GSS-API context, each of which
    /// the client stack of `truenas_ldap` reports.
    Https(truenas_ldap::Error),
    /// A command of the API failed, with the `error` that its answer held.
    Api {
        /// The `code` of the answer's `error`, or `None` where it is missing or not an integer.
        code: Option<i64>,
        /// The error's name, such as `NotFound`.
        name: String,
        /// The `message` of the answer's `error`, or empty where it is missing or not a string.
        message: String,
    },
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
            Error::Http(err) => write!(f, "{err}"),
            Error::Https(err) => write!(f, "the API: {err}"),
            Error::Status { status, reason } => write!(f, "the API answered {status} {reason}"),
            Error::Api { code, name, message } => match code {
                Some(code) => write!(f, "the API's {name} ({code}): {message}"),
                None => write!(f, "the API's {name}: {message}"),
            },
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Ldap(err) => Some(err),
            Error::Krb5(err) => Some(err),
            Error::Http(err) => Some(err),
            Error::Https(err) => Some(err),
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
