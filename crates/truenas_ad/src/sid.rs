// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

const MAX_SUBAUTHORITIES: usize = 15;

const REVISION: u8 = 1;

const AUTHORITY_LEN: usize = 6;
const MAX_AUTHORITY: u64 = (1 << (8 * AUTHORITY_LEN)) - 1;

const PREFIX: &str = "S-1-";
const HEX: &str = "0x";

/// A security identifier: a revision of 1, an authority and up to 15
/// subauthorities.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid {
    authority: u64,
    subauthorities: Vec<u32>,
}

impl Sid {
    /// Read the binary form of [MS-DTYP] 2.4.2.2. That is the revision
    /// byte, the count of subauthorities, the authority in six bytes
    /// big-endian, and each subauthority in four bytes little-endian. The
    /// bytes must end where the count says.
    pub fn from_bytes(bytes: &[u8]) -> Result<Sid> {
        let [revision, count, authority @ ..] = bytes else {
            return Err(Error::Malformed("a SID cut short"));
        };
        if *revision != REVISION {
            return Err(Error::Malformed("a SID of another revision"));
        }
        let count = usize::from(*count);
        if count > MAX_SUBAUTHORITIES {
            return Err(Error::Malformed("a SID of more than 15 subauthorities"));
        }
        if authority.len() != AUTHORITY_LEN + size_of::<u32>() * count {
            return Err(Error::Malformed("a SID of the wrong length"));
        }
        let (authority, rest) = authority.split_at(AUTHORITY_LEN);
        Ok(Sid {
            authority: authority
                .iter()
                .fold(0, |value, byte| value << u8::BITS | u64::from(*byte)),
            subauthorities: rest
                .as_chunks::<{ size_of::<u32>() }>()
                .0
                .iter()
                .map(|sub| u32::from_le_bytes(*sub))
                .collect(),
        })
    }

    /// The binary form of [MS-DTYP] 2.4.2.2.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = vec![REVISION, self.subauthorities.len() as u8];
        let authority = self.authority.to_be_bytes();
        bytes.extend_from_slice(&authority[authority.len() - AUTHORITY_LEN..]);
        for sub in &self.subauthorities {
            bytes.extend_from_slice(&sub.to_le_bytes());
        }
        bytes
    }

    /// The last subauthority, which is the relative id within a domain.
    pub fn rid(&self) -> Option<u32> {
        self.subauthorities.last().copied()
    }

    /// The SID without its last subauthority, which for an account is its
    /// domain's SID.
    pub fn domain(&self) -> Option<Sid> {
        let (_, domain) = self.subauthorities.split_last()?;
        Some(Sid {
            authority: self.authority,
            subauthorities: domain.to_vec(),
        })
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match u32::try_from(self.authority) {
            Ok(authority) => write!(f, "{PREFIX}{authority}")?,
            Err(_) => write!(
                f,
                "{PREFIX}{HEX}{:0digits$X}",
                self.authority,
                digits = 2 * AUTHORITY_LEN
            )?,
        }
        for sub in &self.subauthorities {
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}

impl FromStr for Sid {
    type Err = Error;

    fn from_str(text: &str) -> Result<Sid> {
        let refused = || Error::Malformed("a SID's text");
        let rest = text
            .get(..PREFIX.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
            .map(|_| &text[PREFIX.len()..])
            .ok_or_else(refused)?;
        let mut parts = rest.split('-');
        let authority = parts.next().ok_or_else(refused)?;
        let authority = match authority.strip_prefix(HEX) {
            Some(hex) => u64::from_str_radix(hex, 16).map_err(|_| refused())?,
            None => authority.parse().map_err(|_| refused())?,
        };
        if authority > MAX_AUTHORITY {
            return Err(refused());
        }
        let subauthorities = parts
            .map(|part| part.parse::<u32>().map_err(|_| refused()))
            .collect::<Result<Vec<u32>>>()?;
        if subauthorities.len() > MAX_SUBAUTHORITIES {
            return Err(refused());
        }
        Ok(Sid {
            authority,
            subauthorities,
        })
    }
}
