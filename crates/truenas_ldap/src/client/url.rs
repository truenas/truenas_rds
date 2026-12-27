// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::error::{Error, Result};
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

/// Where a connection goes. An IPv6 address in a URL is written in brackets, as RFC 3986 §3.2.2 has it, so
/// the first colon of a host without them begins the port.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Url {
    /// `ldap://host:port`, over TCP, on port 389 unless one is given.
    Ldap {
        /// The host name or address, without the brackets of an IPv6 literal.
        host: String,
        /// The port, 389 unless the URL gives one.
        port: u16,
    },
    /// `ldaps://host:port`, over TLS from the start, on port 636 unless one is given.
    Ldaps {
        /// The host name or address, without the brackets of an IPv6 literal.
        host: String,
        /// The port, 636 unless the URL gives one.
        port: u16,
    },
    /// `ldapi://path`, over a Unix socket whose path is percent-encoded in the URL.
    Ldapi {
        /// The socket's path.
        path: PathBuf,
    },
}

impl Url {
    /// The host a TLS certificate and a Kerberos service name are checked against, which an `ldapi://` URL
    /// has none of.
    pub fn host(&self) -> Option<&str> {
        match self {
            Url::Ldap { host, .. } | Url::Ldaps { host, .. } => Some(host),
            Url::Ldapi { .. } => None,
        }
    }
}

impl std::str::FromStr for Url {
    type Err = Error;

    fn from_str(url: &str) -> Result<Url> {
        let syntax = |at| Error::Syntax {
            what: "an LDAP URL",
            at,
        };
        let (scheme, rest) = url.split_once("://").ok_or(syntax(0))?;
        let start = scheme.len() + 3;
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..end];
        match scheme.to_ascii_lowercase().as_str() {
            "ldap" | "ldaps" => {
                let (host, port) = host_port(authority, start)?;
                let ldaps = scheme.eq_ignore_ascii_case("ldaps");
                let port = port.unwrap_or(if ldaps { 636 } else { 389 });
                Ok(if ldaps {
                    Url::Ldaps { host, port }
                } else {
                    Url::Ldap { host, port }
                })
            }
            "ldapi" => {
                let path = percent_decode(authority, start)?;
                if path.is_empty() {
                    return Err(syntax(start));
                }
                Ok(Url::Ldapi {
                    path: PathBuf::from(OsString::from_vec(path)),
                })
            }
            _ => Err(syntax(0)),
        }
    }
}

fn host_port(authority: &str, start: usize) -> Result<(String, Option<u16>)> {
    let syntax = |at| Error::Syntax {
        what: "an LDAP URL",
        at,
    };
    let (host, port) = if let Some(literal) = authority.strip_prefix('[') {
        let close = literal.find(']').ok_or(syntax(start))?;
        let host = &literal[..close];
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(syntax(start + 1));
        }
        match &literal[close + 1..] {
            "" => (host, None),
            rest => (
                host,
                Some(rest.strip_prefix(':').ok_or(syntax(start + close + 2))?),
            ),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() {
        return Err(syntax(start));
    }
    let port = match port {
        None => None,
        Some(port) => Some(
            Some(port)
                .filter(|port| port.bytes().all(|digit| digit.is_ascii_digit()))
                .and_then(|port| port.parse::<u16>().ok())
                .filter(|port| *port != 0)
                .ok_or(syntax(start + authority.len() - port.len()))?,
        ),
    };
    Ok((host.to_owned(), port))
}

fn percent_decode(text: &str, start: usize) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes
                .get(i + 1..i + 3)
                .filter(|pair| pair.iter().all(u8::is_ascii_hexdigit))
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or(Error::Syntax {
                    what: "an LDAP URL",
                    at: start + i,
                })?;
            out.push(pair);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(url: &str) -> Result<Url> {
        url.parse()
    }

    /// RFC 4516 §2 and RFC 3986 §3.2.2.
    #[test]
    fn rfc4516_2_host_and_port() {
        assert_eq!(
            parse("ldap://dc.example.com").unwrap(),
            Url::Ldap {
                host: "dc.example.com".into(),
                port: 389
            }
        );
        assert_eq!(
            parse("LDAPS://dc.example.com/dc=example,dc=com?cn").unwrap(),
            Url::Ldaps {
                host: "dc.example.com".into(),
                port: 636
            }
        );
        assert_eq!(
            parse("ldap://192.0.2.1:3268").unwrap(),
            Url::Ldap {
                host: "192.0.2.1".into(),
                port: 3268
            }
        );
        assert_eq!(
            parse("ldaps://[2001:db8::1]:3269").unwrap(),
            Url::Ldaps {
                host: "2001:db8::1".into(),
                port: 3269
            }
        );
        assert_eq!(
            parse("ldaps://[2001:db8::1]").unwrap(),
            Url::Ldaps {
                host: "2001:db8::1".into(),
                port: 636
            }
        );
    }

    /// RFC 3986 §2.1.
    #[test]
    fn ldapi_takes_a_percent_encoded_path() {
        assert_eq!(
            parse("ldapi://%2Frun%2Fslapd%2Fldapi").unwrap(),
            Url::Ldapi {
                path: "/run/slapd/ldapi".into()
            }
        );
        assert_eq!(parse("ldapi://%2Frun%2Fldapi").unwrap().host(), None);
    }

    /// RFC 3986 §2.1: a percent-encoded octet is `%` and two hexadecimal digits, so a sign is no digit.
    #[test]
    fn rfc3986_2_1_a_percent_encoding_is_two_hexadecimal_digits() {
        for url in ["ldapi://a%+f", "ldapi://a%+2b", "ldapi://a%-1"] {
            match parse(url) {
                Err(Error::Syntax { at, .. }) => assert_eq!(at, 9, "{url}"),
                other => panic!("{url}: {other:?}"),
            }
        }
        assert_eq!(
            parse("ldapi://a%2f%2Bb").unwrap(),
            Url::Ldapi { path: "a/+b".into() }
        );
    }

    /// RFC 3986 §3.2.2, which writes an IPv6 address in brackets.
    #[test]
    fn rfc3986_3_2_2_an_ipv6_address_needs_its_brackets() {
        for (url, stop) in [
            ("ldap://fd00::10", 12),
            ("ldaps://2001:db8::1:636", 13),
            ("ldap://::1", 7),
            ("ldap://dc:389:389", 10),
        ] {
            match parse(url) {
                Err(Error::Syntax { at, .. }) => assert_eq!(at, stop, "{url}"),
                other => panic!("{url}: {other:?}"),
            }
        }
    }

    /// RFC 3986 §3.2.3: a port is decimal digits alone, so a sign is no part of one.
    #[test]
    fn rfc3986_3_2_3_a_port_is_digits_alone() {
        for (url, stop) in [
            ("ldap://dc:+389", 10),
            ("ldaps://dc:+636", 11),
            ("ldap://[2001:db8::1]:+389", 21),
        ] {
            match parse(url) {
                Err(Error::Syntax { at, .. }) => assert_eq!(at, stop, "{url}"),
                other => panic!("{url}: {other:?}"),
            }
        }
    }

    #[test]
    fn what_does_not_parse_is_refused_where_it_stops() {
        let at = |url| match parse(url) {
            Err(Error::Syntax { at, .. }) => at,
            other => panic!("{url}: {other:?}"),
        };
        assert_eq!(at("dc.example.com"), 0);
        assert_eq!(at("http://dc.example.com"), 0);
        assert_eq!(at("ldap://"), 7);
        assert_eq!(at("ldap://:389"), 7);
        assert_eq!(at("ldap://dc:0"), 10);
        assert_eq!(at("ldap://dc:65536"), 10);
        assert_eq!(at("ldap://dc:x"), 10);
        assert_eq!(at("ldapi://"), 8);
        assert_eq!(at("ldapi://%2"), 8);
        assert_eq!(at("ldapi://a%zz"), 9);
        assert_eq!(at("ldap://[2001:db8::1"), 7);
        assert_eq!(at("ldap://[dc.example.com]"), 8);
    }
}
