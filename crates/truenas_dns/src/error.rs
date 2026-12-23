// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::net::SocketAddr;
use std::{error, fmt, io};

/// This crate's result type.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a lookup failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A system call failed.
    Io(io::Error),
    /// A name that this crate will not send.
    Name(&'static str),
    /// A message that does not decode.
    Malformed(&'static str),
    /// Something that this crate does not implement yet.
    Unsupported(&'static str),
    /// None of the names asked exists.
    NxDomain {
        /// The names asked, in their order.
        qnames: Vec<String>,
    },
    /// The name exists and holds no records of the type asked for.
    NoAnswer {
        /// The name that was asked.
        qname: String,
    },
    /// No nameserver is left to ask. The failures are in the order that they came, and there are none
    /// where no nameserver is configured.
    NoNameservers {
        /// Each nameserver's failure.
        errors: Vec<ServerError>,
    },
    /// The query's time ran out.
    Timeout {
        /// The failures that came before.
        errors: Vec<ServerError>,
    },
    /// The cache could not be opened, read or written.
    #[cfg(feature = "cache")]
    Cache(truenas_mdb::Error),
    /// The server answered an update with this response code, RFC 2136 §2.2.
    Rejected {
        /// The response code.
        rcode: u8,
    },
    /// The server refused a key or a signature with this error of RFC 2930 §2.6 or RFC 8945 §5.
    Refused {
        /// The TKEY or TSIG error.
        error: u16,
    },
    /// An answer to a signed message whose signature is missing or does not verify.
    Unverified(&'static str),
    /// GSS-API failed to set up or use the key of a signed update.
    #[cfg(feature = "update")]
    Gss(truenas_gssapi::Error),
}

/// One nameserver's failure of a query.
#[derive(Debug)]
pub struct ServerError {
    /// The nameserver.
    pub server: SocketAddr,
    /// Whether the query went over TCP.
    pub tcp: bool,
    /// How it failed.
    pub failure: Failure,
}

/// How a nameserver failed a query.
#[derive(Debug)]
#[non_exhaustive]
pub enum Failure {
    /// It answered with a response code other than success or a name that does not exist.
    Rcode(u8),
    /// Its reply cannot be taken.
    Malformed(&'static str),
    /// It could not be reached, or its connection ended first.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "DNS: {err}"),
            Error::Name(why) => write!(f, "DNS name refused: {why}"),
            Error::Malformed(why) => write!(f, "malformed DNS message: {why}"),
            Error::Unsupported(what) => write!(f, "{what} is not implemented"),
            Error::NxDomain { qnames } => write!(f, "no such name: {}", qnames.join(", ")),
            Error::NoAnswer { qname } => write!(f, "{qname} has no records of the type asked for"),
            Error::NoNameservers { errors } if errors.is_empty() => {
                f.write_str("no nameserver is configured")
            }
            Error::NoNameservers { errors } => write!(f, "every nameserver failed: {}", Trace(errors)),
            Error::Timeout { errors } if errors.is_empty() => f.write_str("no nameserver answered in time"),
            Error::Timeout { errors } => write!(f, "no nameserver answered in time: {}", Trace(errors)),
            #[cfg(feature = "cache")]
            Error::Cache(err) => write!(f, "the cache of lookups: {err}"),
            Error::Rejected { rcode } => write!(f, "the server answered the update with code {rcode}"),
            Error::Refused { error } => write!(
                f,
                "the server refused the key or the signature with error {error}"
            ),
            Error::Unverified(why) => write!(f, "an answer that is not verified: {why}"),
            #[cfg(feature = "update")]
            Error::Gss(err) => write!(f, "GSS-API: {err}"),
        }
    }
}

struct Trace<'a>(&'a [ServerError]);

impl fmt::Display for Trace<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, error) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let over = if self.tcp { "TCP" } else { "UDP" };
        match &self.failure {
            Failure::Rcode(rcode) => write!(f, "{} over {over} answered code {rcode}", self.server),
            Failure::Malformed(why) => write!(f, "{} over {over} sent {why}", self.server),
            Failure::Io(err) => write!(f, "{} over {over}: {err}", self.server),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            #[cfg(feature = "cache")]
            Error::Cache(err) => Some(err),
            #[cfg(feature = "update")]
            Error::Gss(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Error {
        Error::Io(err)
    }
}
