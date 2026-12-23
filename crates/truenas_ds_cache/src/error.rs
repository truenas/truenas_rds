// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;
use std::path::PathBuf;

/// A failure of the cache.
#[derive(Debug)]
pub enum Error {
    /// The configuration file says something the cache cannot use.
    Config {
        /// The section at fault.
        section: Option<String>,
        /// The option at fault.
        option: Option<String>,
        /// What is wrong with it.
        reason: String,
    },
    /// Reading or parsing a configuration file failed.
    File(truenas_ros::Error),
    /// A directory refused a request or could not be reached.
    Ldap(truenas_ldap::Error),
    /// Getting a ticket from a key table failed.
    Kerberos(truenas_krb5::Error),
    /// Finding a domain's servers failed.
    Locate(String),
    /// The cache of lookups that the host's processes share could not be opened.
    Lookups(String),
    /// The joined domain's trusts, or the domains of its forest, could not be read.
    Trusts(String),
    /// A certificate that maps to no one, and why: it is no X.509 certificate, or it is not for logging on.
    Certificate(&'static str),
    /// Text that is not a UUID in the form of RFC 4122 §3.
    Uuid(String),
    /// The store refused a read or a write.
    Store(truenas_mdb::Error),
    /// The store holds no build, a build of another version of this crate, or a record whose fields do
    /// not hold what the record's definition says.
    Record(&'static str),
    /// A record does not encode as XDR, or a record in the store does not decode as XDR.
    Xdr(truenas_xdr::Error),
    /// A lookup by name that disregards case found no entry of that exact name, and two or more whose
    /// names differ from it in case alone.
    Ambiguous {
        /// The name asked for.
        name: String,
        /// The names found.
        matches: Vec<String>,
    },
    /// A directory holds an entry that the cache cannot map as the domain's daemon would.
    Mapping {
        /// The domain.
        domain: String,
        /// The entry's name or DN.
        entry: String,
        /// What cannot be mapped.
        reason: String,
    },
    /// Two entries of a domain hold one name, uid, gid, SID or UUID, so the cache cannot map both. An
    /// account deleted and made again under its name before the next check for removals gives this.
    Shared {
        /// The domain.
        domain: String,
        /// The second entry's name or DN.
        entry: String,
        /// What it shares, and with which entry.
        reason: String,
    },
    /// After a build, the domain's daemon answered for an entry other than the cache does. The build
    /// was not kept.
    Verify {
        /// The domain.
        domain: String,
        /// The entry's name.
        name: String,
        /// What differs, as `field: cache vs daemon`.
        difference: String,
    },
    /// A read met a continuation reference to the URI, RFC 4511 §4.5.3, which names a server that holds
    /// entries the read would miss. The cache follows none.
    Referred(String),
    /// The configuration asks for something this version does not do yet.
    Unsupported(String),
    /// No worker thread of the loop's pool took the blocking step named.
    Busy(&'static str),
    /// Another build of the cache at the path is under way.
    Building(PathBuf),
    /// The file that a build holds locked could not be opened or locked.
    Lock(std::io::Error),
}

impl Error {
    pub(crate) fn config(section: Option<&str>, option: Option<&str>, reason: impl Into<String>) -> Error {
        Error::Config {
            section: section.map(str::to_owned),
            option: option.map(str::to_owned),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config {
                section,
                option,
                reason,
            } => {
                write!(f, "configuration")?;
                if let Some(section) = section {
                    write!(f, " [{section}]")?;
                }
                if let Some(option) = option {
                    write!(f, " {option}")?;
                }
                write!(f, ": {reason}")
            }
            Error::File(err) => write!(f, "configuration file: {err}"),
            Error::Ldap(err) => write!(f, "directory: {err}"),
            Error::Kerberos(err) => write!(f, "kerberos: {err}"),
            Error::Locate(what) => write!(f, "locating servers: {what}"),
            Error::Lookups(what) => write!(f, "{what}"),
            Error::Trusts(what) => write!(f, "reading trusts: {what}"),
            Error::Certificate(why) => write!(f, "a certificate that maps to no one: {why}"),
            Error::Uuid(text) => write!(f, "{text:?} is not a UUID"),
            Error::Store(err) => write!(f, "store: {err}"),
            Error::Record(what) => write!(f, "store record: {what}"),
            Error::Xdr(err) => write!(f, "store record: {err}"),
            Error::Ambiguous { name, matches } => write!(
                f,
                "{name}: the names {} differ from it in case alone",
                matches.join(", ")
            ),
            Error::Mapping {
                domain,
                entry,
                reason,
            }
            | Error::Shared {
                domain,
                entry,
                reason,
            } => write!(f, "{domain}: {entry}: {reason}"),
            Error::Referred(uri) => write!(f, "a read met a continuation reference to {uri}"),
            Error::Verify {
                domain,
                name,
                difference,
            } => write!(
                f,
                "{domain}: {name}: the cache and the daemon differ in {difference}"
            ),
            Error::Unsupported(what) => write!(f, "not supported yet: {what}"),
            Error::Busy(what) => write!(f, "no worker thread took {what}"),
            Error::Building(path) => {
                write!(f, "another build of the cache at {} is under way", path.display())
            }
            Error::Lock(err) => write!(f, "the lock of a build: {err}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<truenas_ros::Error> for Error {
    fn from(err: truenas_ros::Error) -> Error {
        Error::File(err)
    }
}

impl From<truenas_ldap::Error> for Error {
    fn from(err: truenas_ldap::Error) -> Error {
        Error::Ldap(err)
    }
}

impl From<truenas_krb5::Error> for Error {
    fn from(err: truenas_krb5::Error) -> Error {
        Error::Kerberos(err)
    }
}

impl From<truenas_mdb::Error> for Error {
    fn from(err: truenas_mdb::Error) -> Error {
        Error::Store(err)
    }
}

impl From<truenas_xdr::Error> for Error {
    fn from(err: truenas_xdr::Error) -> Error {
        Error::Xdr(err)
    }
}

/// The result of a cache operation.
pub type Result<T> = std::result::Result<T, Error>;
