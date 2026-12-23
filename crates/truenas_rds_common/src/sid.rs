// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The security identifier of [MS-DTYP] 2.4.2, in its packet representation of 2.4.2.2 and its string format
//! of 2.4.2.1.
//!
//! The string format is read as the grammar of 2.4.2.1 gives it, with three readings. The grammar's quoted
//! strings match in either case, as RFC 5234 §2.3 has every ABNF string do. A SID of no sub-authorities is
//! taken, because the well-known SIDs of 2.4.2.4 include `S-1-5`. A number written in a form that the
//! grammar's notes rule out is refused, so the strings of one SID differ only in the case of `S`, of `x` and
//! of hexadecimal digits, and a SID is compared as a `Sid` rather than as a string.

use std::fmt;
use std::str::FromStr;

/// Why bytes or text are not a [`Sid`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    what: &'static str,
    at: usize,
}

impl Error {
    /// What is wrong with the bytes or the text.
    pub fn what(&self) -> &'static str {
        self.what
    }

    /// The offset in the bytes where it is wrong, or 0 for text.
    pub fn offset(&self) -> usize {
        self.at
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.what)
    }
}

impl std::error::Error for Error {}

/// A security identifier, [MS-DTYP] 2.4.2: an identifier authority of 48 bits and up to 15 sub-authorities,
/// under revision 1.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid {
    authority: [u8; 6],
    sub_authorities: Vec<u32>,
}

impl Sid {
    /// The most sub-authorities that a SID holds, [MS-DTYP] 2.4.2.2.
    pub const MAX_SUB_AUTHORITIES: usize = 15;

    /// The SID of `authority` and `sub_authorities`, or `None` where the authority takes more than 48 bits or
    /// there are more than 15 sub-authorities.
    pub fn new(authority: u64, sub_authorities: &[u32]) -> Option<Sid> {
        if authority >> 48 != 0 || sub_authorities.len() > Sid::MAX_SUB_AUTHORITIES {
            return None;
        }
        let mut bytes = [0; 6];
        bytes.copy_from_slice(&authority.to_be_bytes()[2..]);
        Some(Sid {
            authority: bytes,
            sub_authorities: sub_authorities.to_vec(),
        })
    }

    /// Read the packet representation of [MS-DTYP] 2.4.2.2, which must be all of `bytes`: a revision of 1,
    /// the count of sub-authorities, the identifier authority's six bytes with the most significant first,
    /// and each sub-authority little-endian.
    pub fn from_bytes(bytes: &[u8]) -> Result<Sid, Error> {
        let [revision, count, rest @ ..] = bytes else {
            return Err(Error {
                what: "a SID shorter than its header",
                at: 0,
            });
        };
        if *revision != 1 {
            return Err(Error {
                what: "a SID whose revision is not 1",
                at: 0,
            });
        }
        let count = usize::from(*count);
        if count > Sid::MAX_SUB_AUTHORITIES {
            return Err(Error {
                what: "a SID of more than 15 sub-authorities",
                at: 1,
            });
        }
        if rest.len() != 6 + 4 * count {
            return Err(Error {
                what: "a SID whose length is not that of its sub-authorities",
                at: 2,
            });
        }
        let (authority, subs) = rest.split_at(6);
        Ok(Sid {
            authority: authority.try_into().expect("six bytes"),
            sub_authorities: subs
                .as_chunks::<4>()
                .0
                .iter()
                .map(|sub| u32::from_le_bytes(*sub))
                .collect(),
        })
    }

    /// The packet representation that [`Sid::from_bytes`] reads.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 4 * self.sub_authorities.len());
        out.push(1);
        out.push(self.sub_authorities.len() as u8);
        out.extend_from_slice(&self.authority);
        for sub in &self.sub_authorities {
            out.extend_from_slice(&sub.to_le_bytes());
        }
        out
    }

    /// The identifier authority.
    pub fn authority(&self) -> u64 {
        let mut bytes = [0; 8];
        bytes[2..].copy_from_slice(&self.authority);
        u64::from_be_bytes(bytes)
    }

    /// The sub-authorities, in order.
    pub fn sub_authorities(&self) -> &[u32] {
        &self.sub_authorities
    }

    /// The last sub-authority, which for an account is its relative identifier in its domain.
    pub fn rid(&self) -> Option<u32> {
        self.sub_authorities.last().copied()
    }

    /// The SID without its last sub-authority, which for an account is the SID of its domain.
    pub fn domain(&self) -> Option<Sid> {
        let (_, domain) = self.sub_authorities.split_last()?;
        Some(Sid {
            authority: self.authority,
            sub_authorities: domain.to_vec(),
        })
    }

    /// The SID of the relative identifier `rid` in the domain that this SID names, or `None` where this SID
    /// already holds 15 sub-authorities.
    pub fn with_rid(&self, rid: u32) -> Option<Sid> {
        if self.sub_authorities.len() == Sid::MAX_SUB_AUTHORITIES {
            return None;
        }
        let mut sid = self.clone();
        sid.sub_authorities.push(rid);
        Some(sid)
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let authority = self.authority();
        if authority >> 32 == 0 {
            write!(f, "S-1-{authority}")?;
        } else {
            write!(f, "S-1-0x{authority:012X}")?;
        }
        for sub in &self.sub_authorities {
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sid({self})")
    }
}

impl FromStr for Sid {
    type Err = Error;

    fn from_str(text: &str) -> Result<Sid, Error> {
        let refused = |what| Error { what, at: 0 };
        let rest = prefixed(text, "S-1-").ok_or_else(|| refused("text that does not begin S-1-"))?;
        let mut parts = rest.split('-');
        let authority = parts.next().unwrap_or_default();
        let authority = match prefixed(authority, "0x") {
            Some(hex) => {
                if hex.len() != 12 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(refused(
                        "an identifier authority in hexadecimal that is not twelve digits",
                    ));
                }
                let value = u64::from_str_radix(hex, 16).map_err(|_| refused("an identifier authority"))?;
                if value >> 32 == 0 {
                    return Err(refused(
                        "an identifier authority below 2^32 written in hexadecimal",
                    ));
                }
                value
            }
            None => u64::from(decimal(authority).ok_or_else(|| refused("an identifier authority"))?),
        };
        let subs = parts
            .map(decimal)
            .collect::<Option<Vec<u32>>>()
            .ok_or_else(|| refused("a sub-authority"))?;
        Sid::new(authority, &subs).ok_or_else(|| refused("a SID of more than 15 sub-authorities"))
    }
}

fn prefixed<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &text[prefix.len()..])
}

fn decimal(text: &str) -> Option<u32> {
    let valid = !text.is_empty()
        && text.len() <= 10
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    valid.then(|| text.parse().ok()).flatten()
}
