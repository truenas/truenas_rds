// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// A passwd entry. The password field is not kept: it is a placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passwd {
    /// The login name.
    pub name: String,
    /// The user id.
    pub uid: u32,
    /// The primary group id.
    pub gid: u32,
    /// The GECOS field.
    pub gecos: String,
    /// The home directory.
    pub dir: String,
    /// The login shell.
    pub shell: String,
}

/// A group entry. The password field is not kept: it is a placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The group name.
    pub name: String,
    /// The group id.
    pub gid: u32,
    /// The members the daemon lists, which may be none for a group that
    /// has some.
    pub members: Vec<String>,
}

const MAX_SUBAUTHORITIES: usize = 15;

/// A security identifier, held in its string form: `S-1-`, the identifier
/// authority, then up to fifteen subauthorities.
///
/// Parsing renders the canonical form, so two spellings of one SID compare
/// equal: numbers without leading zeros, and an authority of 2^32 or more
/// as `0x` and twelve hex digits.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sid(String);

impl Sid {
    /// The string form.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for Sid {
    type Err = Error;

    fn from_str(s: &str) -> Result<Sid> {
        const BAD: Error = Error::Argument("not a SID");
        let rest = s.strip_prefix("S-1-").ok_or(BAD)?;
        let mut parts = rest.split('-');
        let authority = parts.next().ok_or(BAD)?;
        let authority = match authority.strip_prefix("0x") {
            Some(hex) => hex_number(hex),
            None => number(authority),
        }
        .filter(|a| *a < 1 << 48)
        .ok_or(BAD)?;
        let mut out = if authority < 1 << 32 {
            format!("S-1-{authority}")
        } else {
            format!("S-1-0x{authority:012x}")
        };
        let mut count = 0;
        for part in parts {
            let sub = number(part).and_then(|n| u32::try_from(n).ok()).ok_or(BAD)?;
            count += 1;
            if count > MAX_SUBAUTHORITIES {
                return Err(BAD);
            }
            out.push('-');
            out.push_str(&sub.to_string());
        }
        Ok(Sid(out))
    }
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn hex_number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// What kind of id a SID maps to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdKind {
    /// A user id.
    Uid,
    /// A group id.
    Gid,
    /// One number that is both a user id and a group id.
    Both,
}

/// A user or group id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UnixId {
    /// Which kind of id it is.
    pub kind: IdKind,
    /// The id.
    pub id: u32,
}

impl UnixId {
    /// The user id `uid`.
    pub fn uid(uid: u32) -> UnixId {
        UnixId {
            kind: IdKind::Uid,
            id: uid,
        }
    }

    /// The group id `gid`.
    pub fn gid(gid: u32) -> UnixId {
        UnixId {
            kind: IdKind::Gid,
            id: gid,
        }
    }
}

pub(crate) fn identity(bytes: &[u8], what: &'static str) -> Result<String> {
    match std::str::from_utf8(bytes) {
        Ok(s) if !s.is_empty() => Ok(s.to_owned()),
        _ => Err(Error::Malformed(what)),
    }
}

pub(crate) fn descriptive(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
