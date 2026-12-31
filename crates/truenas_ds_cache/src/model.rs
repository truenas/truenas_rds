// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;
use std::str::FromStr;

use truenas_rds_common::sid::Sid;

use crate::error::Error;

/// A user, as its domain's daemon gives it to NSS, with the directory's display name and identifiers
/// beside it. A [`Snapshot`](crate::Snapshot) gives one whose texts are `&str` and borrow from the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct User<T = String> {
    /// The DNS name of the user's domain.
    pub domain: T,
    /// The name, as the daemon writes it.
    pub name: T,
    /// The uid, which the idmap gives in an Active Directory domain and the directory gives in the others.
    pub uid: u32,
    /// The primary group's gid.
    pub gid: u32,
    /// The GECOS field, as the daemon gives it.
    pub gecos: T,
    /// The home directory, which is the domain's `homedir` unless the domain takes the directory's own.
    pub home: T,
    /// The login shell, which is the domain's `shell` unless the domain takes the directory's own.
    pub shell: T,
    /// The name the directory gives for display. winbindd leaves it out of GECOS.
    pub display_name: Option<T>,
    /// The principal that the KDC issues the user's tickets in, where the directory names one. A FreeIPA
    /// user's is its `krbCanonicalName`, or else its `krbPrincipalName` where that has one value. An Active
    /// Directory user's is its `sAMAccountName` at the realm of its domain. A generic LDAP user has none.
    pub principal: Option<T>,
    /// The identifiers the directory gives the entry.
    pub identity: Identity,
}

impl From<User<&str>> for User {
    fn from(user: User<&str>) -> User {
        User {
            domain: user.domain.to_owned(),
            name: user.name.to_owned(),
            uid: user.uid,
            gid: user.gid,
            gecos: user.gecos.to_owned(),
            home: user.home.to_owned(),
            shell: user.shell.to_owned(),
            display_name: user.display_name.map(str::to_owned),
            principal: user.principal.map(str::to_owned),
            identity: user.identity,
        }
    }
}

/// A group, as its domain's daemon gives it to NSS, with the directory's identifiers beside it. A
/// [`Snapshot`](crate::Snapshot) gives one whose texts are `&str` and borrow from the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group<T = String> {
    /// The DNS name of the group's domain.
    pub domain: T,
    /// The name, as the daemon writes it.
    pub name: T,
    /// The gid, which the idmap gives in an Active Directory domain and the directory gives in the others.
    pub gid: u32,
    /// The members' names, as the daemon writes them, sorted.
    pub members: Vec<T>,
    /// The identifiers the directory gives the entry.
    pub identity: Identity,
}

impl From<Group<&str>> for Group {
    fn from(group: Group<&str>) -> Group {
        Group {
            domain: group.domain.to_owned(),
            name: group.name.to_owned(),
            gid: group.gid,
            members: group.members.into_iter().map(str::to_owned).collect(),
            identity: group.identity,
        }
    }
}

/// The identifiers of an entry, as its kind of directory has them: its SID, where it has one, and the
/// identifier that a rename keeps, where it has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identity {
    /// An Active Directory entry, which always has both.
    Ad {
        /// `objectSid`.
        sid: Sid,
        /// `objectGUID`, as the DC gives it: the GUID of [MS-DTYP] 2.3.4 with its first three fields
        /// little-endian.
        guid: [u8; 16],
        /// `sIDHistory`, the SIDs that the entry held in the domains that it was migrated from. Only the SIDs
        /// of accounts are kept, and an entry of a domain that a trust reaches keeps only those that the
        /// trust lets across, as [MS-PAC] 4.1.2.2 filters them.
        history: Vec<Sid>,
    },
    /// A FreeIPA entry.
    Ipa {
        /// `ipaUniqueID`, as IPA writes it.
        unique_id: Option<String>,
        /// `ipaNTSecurityIdentifier`.
        sid: Option<Sid>,
    },
    /// An entry of a generic LDAP directory.
    Ldap {
        /// `entryUUID`, RFC 4530, in the byte order of RFC 4122 §4.1.2.
        entry_uuid: Option<[u8; 16]>,
    },
}

impl Identity {
    /// The SID, where the entry has one.
    pub fn sid(&self) -> Option<&Sid> {
        match self {
            Identity::Ad { sid, .. } => Some(sid),
            Identity::Ipa { sid, .. } => sid.as_ref(),
            Identity::Ldap { .. } => None,
        }
    }

    /// The SIDs of the entry's history, which an Active Directory entry migrated from another domain has.
    pub fn history(&self) -> &[Sid] {
        match self {
            Identity::Ad { history, .. } => history,
            Identity::Ipa { .. } | Identity::Ldap { .. } => &[],
        }
    }

    /// The UUID that the directory gives the entry, where it gives one: an Active Directory entry's
    /// `objectGUID`, a FreeIPA entry's `ipaUniqueID` where that is the text of a UUID, and a generic LDAP
    /// entry's `entryUUID`.
    pub fn uuid(&self) -> Option<Uuid> {
        match self {
            Identity::Ad { guid, .. } => Some(Uuid::from_guid(*guid)),
            Identity::Ipa { unique_id, .. } => unique_id.as_deref()?.parse().ok(),
            Identity::Ldap { entry_uuid } => entry_uuid.map(Uuid::from_bytes),
        }
    }
}

/// A UUID, held in the byte order of RFC 4122 §4.1.2, which is the order of its text. An Active Directory
/// GUID is one too, since the string form of [MS-DTYP] 2.3.4.3 is the UUID's text of RFC 4122 §3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Uuid([u8; 16]);

const HYPHENS: [usize; 4] = [8, 13, 18, 23];

impl Uuid {
    /// The UUID whose bytes are `bytes`, in the order of RFC 4122 §4.1.2.
    pub fn from_bytes(bytes: [u8; 16]) -> Uuid {
        Uuid(bytes)
    }

    /// The UUID of `guid`, a GUID as a packet carries it, which is how a DC gives an `objectGUID`. The first
    /// three of its fields are little-endian, [MS-DTYP] 2.3.4.2, where the UUID's are big-endian.
    pub fn from_guid(guid: [u8; 16]) -> Uuid {
        let mut bytes = guid;
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        Uuid(bytes)
    }

    /// The bytes, in the order of RFC 4122 §4.1.2.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl FromStr for Uuid {
    type Err = Error;

    fn from_str(text: &str) -> Result<Uuid, Error> {
        let refused = || Error::Uuid(text.to_owned());
        let bytes = text.as_bytes();
        if bytes.len() != 36 {
            return Err(refused());
        }
        let mut digits = Vec::with_capacity(32);
        for (at, byte) in bytes.iter().enumerate() {
            if HYPHENS.contains(&at) {
                if *byte != b'-' {
                    return Err(refused());
                }
            } else {
                digits.push(char::from(*byte).to_digit(16).ok_or_else(refused)? as u8);
            }
        }
        let mut uuid = [0; 16];
        for (byte, [high, low]) in uuid.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = high << 4 | low;
        }
        Ok(Uuid(uuid))
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = [b'-'; 36];
        let digits = (0..text.len()).filter(|at| !HYPHENS.contains(at));
        let nibbles = self.0.iter().flat_map(|byte| [byte >> 4, byte & 0xf]);
        for (at, nibble) in digits.zip(nibbles) {
            text[at] = b"0123456789abcdef"[usize::from(nibble)];
        }
        f.write_str(std::str::from_utf8(&text).expect("a UUID's text is ASCII"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4122 §3 and RFC 4122 §4.1.2.
    const EXAMPLE: [u8; 16] = [
        0xf8, 0x1d, 0x4f, 0xae, 0x7d, 0xec, 0x11, 0xd0, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e, 0x6b, 0xf6,
    ];

    /// RFC 4122 §3 and RFC 4122 §4.1.2.
    #[test]
    fn the_text_of_a_uuid() {
        let uuid: Uuid = "f81d4fae-7dec-11d0-a765-00a0c91e6bf6".parse().unwrap();
        assert_eq!(uuid.as_bytes(), &EXAMPLE);
        assert_eq!(
            "F81D4FAE-7DEC-11D0-A765-00A0C91E6BF6".parse::<Uuid>().unwrap(),
            uuid
        );
        assert_eq!(uuid.to_string(), "f81d4fae-7dec-11d0-a765-00a0c91e6bf6");
        for refused in [
            "",
            "f81d4fae-7dec-11d0-a765-00a0c91e6bf",
            "f81d4fae-7dec-11d0-a765-00a0c91e6bf60",
            "f81d4fae7-dec-11d0-a765-00a0c91e6bf6",
            "f81d4fae-7dec-11d0-a765+00a0c91e6bf6",
            "+81d4fae-7dec-11d0-a765-00a0c91e6bf6",
            "g81d4fae-7dec-11d0-a765-00a0c91e6bf6",
            "f81d4fae-7dec-11d0-a765-00a0c91e6b\u{e9}",
            "{f81d4fae-7dec-11d0-a765-00a0c91e6bf6}",
        ] {
            assert!(
                matches!(refused.parse::<Uuid>(), Err(Error::Uuid(_))),
                "{refused}"
            );
        }
    }

    /// [MS-DTYP] 2.3.4.2 and [MS-DTYP] 2.3.4.3 and RFC 4122 §3.
    #[test]
    fn a_guid_is_the_uuid_of_its_string() {
        let packet = [
            0xae, 0x4f, 0x1d, 0xf8, 0xec, 0x7d, 0xd0, 0x11, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e, 0x6b, 0xf6,
        ];
        assert_eq!(Uuid::from_guid(packet).as_bytes(), &EXAMPLE);
        assert_eq!(
            Uuid::from_guid(packet).to_string(),
            "f81d4fae-7dec-11d0-a765-00a0c91e6bf6"
        );
    }

    #[test]
    fn the_uuid_of_each_kind_of_entry() {
        let packet = [
            0xae, 0x4f, 0x1d, 0xf8, 0xec, 0x7d, 0xd0, 0x11, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e, 0x6b, 0xf6,
        ];
        let example = Some(Uuid::from_bytes(EXAMPLE));
        let ad = Identity::Ad {
            sid: "S-1-5-21-1-2-3-1104".parse().unwrap(),
            guid: packet,
            history: Vec::new(),
        };
        assert_eq!(ad.uuid(), example);
        let ipa = |unique_id: Option<&str>| Identity::Ipa {
            unique_id: unique_id.map(str::to_owned),
            sid: None,
        };
        assert_eq!(ipa(Some("f81d4fae-7dec-11d0-a765-00a0c91e6bf6")).uuid(), example);
        assert_eq!(ipa(Some("autogenerate")).uuid(), None);
        assert_eq!(ipa(None).uuid(), None);
        assert_eq!(
            Identity::Ldap {
                entry_uuid: Some(EXAMPLE)
            }
            .uuid(),
            example
        );
        assert_eq!(Identity::Ldap { entry_uuid: None }.uuid(), None);
    }
}
