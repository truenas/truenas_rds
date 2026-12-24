// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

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

pub use truenas_rds_common::sid::Sid;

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
    /// The number, a uid or a gid as `kind` says.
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
