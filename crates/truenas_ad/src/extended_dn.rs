// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The extended DN of [MS-ADTS] 3.1.1.3.4.1.5, which a DC gives for every DN of a search's response when the
//! search carries `LDAP_SERVER_EXTENDED_DN_OID`.
//!
//! [`control`] sends the control without its value, which a DC takes as a `Flag` of 0. The DC then gives an
//! object's `objectGUID` and `objectSid` as the hexadecimal of their binary forms, as
//! `<GUID=guid>;<SID=sid>;dn`, or as `<GUID=guid>;dn` for an object without a SID. A DN of a linked
//! attribute such as `member` carries the GUID of the object that it names, which stays the same when the
//! object is renamed or moved, so the GUID names the object where the DN may have gone to another.

use std::borrow::Cow;

use truenas_ldap::Control;

use crate::Sid;

/// The OID of `LDAP_SERVER_EXTENDED_DN_OID`.
pub const OID: &str = "1.2.840.113556.1.4.529";

/// The control without its value. It is critical, so a server that does not know it refuses the search
/// rather than give DNs without their GUIDs.
pub fn control() -> Control<'static> {
    Control {
        oid: Cow::Borrowed(OID),
        critical: true,
        value: None,
    }
}

/// A DN in the extended form that [`control`] asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedDn<'a> {
    /// The object's `objectGUID`, in the order of the bytes of its binary form.
    pub guid: [u8; 16],
    /// The object's `objectSid`, where it has one.
    pub sid: Option<Sid>,
    /// The object's DN.
    pub dn: &'a str,
}

impl<'a> ExtendedDn<'a> {
    /// The extended DN that `text` is, or `None` where it is not one in the hexadecimal form.
    pub fn parse(text: &'a str) -> Option<ExtendedDn<'a>> {
        let (guid, rest) = text.strip_prefix("<GUID=")?.split_once(">;")?;
        let guid = hex(guid)?.try_into().ok()?;
        let (sid, dn) = match rest.strip_prefix("<SID=") {
            Some(tail) => {
                let (sid, dn) = tail.split_once(">;")?;
                (Some(Sid::from_bytes(&hex(sid)?).ok()?), dn)
            }
            None => (None, rest),
        };
        Some(ExtendedDn { guid, sid, dn })
    }
}

fn hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).ok())
        .collect()
}
