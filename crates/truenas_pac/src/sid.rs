// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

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
    /// and each sub-authority little-endian, as a PAC carries them.
    pub fn from_bytes(bytes: &[u8]) -> Result<Sid> {
        let [revision, count, rest @ ..] = bytes else {
            return Err(Error::new("a SID shorter than its header", 0));
        };
        if *revision != 1 {
            return Err(Error::new("a SID whose revision is not 1", 0));
        }
        let count = usize::from(*count);
        if count > Sid::MAX_SUB_AUTHORITIES {
            return Err(Error::new("a SID of more than 15 sub-authorities", 1));
        }
        if rest.len() != 6 + 4 * count {
            return Err(Error::new(
                "a SID whose length is not that of its sub-authorities",
                2,
            ));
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

    pub(crate) fn from_parts(authority: [u8; 6], sub_authorities: Vec<u32>) -> Sid {
        Sid {
            authority,
            sub_authorities,
        }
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

    fn from_str(text: &str) -> Result<Sid> {
        let refused = |what| Error::new(what, 0);
        let rest = text
            .strip_prefix("S-1-")
            .ok_or_else(|| refused("text that does not begin S-1-"))?;
        let mut parts = rest.split('-');
        let authority = parts.next().unwrap_or_default();
        let authority = match authority.strip_prefix("0x") {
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
        if subs.is_empty() {
            return Err(refused("a SID without sub-authorities"));
        }
        Sid::new(authority, &subs).ok_or_else(|| refused("a SID of more than 15 sub-authorities"))
    }
}

fn decimal(text: &str) -> Option<u32> {
    let valid = !text.is_empty()
        && text.len() <= 10
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    valid.then(|| text.parse().ok()).flatten()
}
