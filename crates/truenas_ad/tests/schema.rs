// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [MS-ADTS] 3.1.1.2.2.2.

use std::collections::HashSet;
use std::str::FromStr;

use truenas_ad::Sid;
use truenas_ad::schema::{self, ATTRIBUTES, Guid, Integer, LargeInteger, Octets, SidString, UnicodeString};
use truenas_ldap::syntax::Syntax;
use truenas_ldap::{Attribute, Entry, Error};

/// [MS-DTYP] 2.4.2.2.
const SID: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 0x04, 0, 0,
];

/// [MS-ADTS] 3.1.1.2.2.2.
#[test]
fn attribute_syntaxes() {
    assert_eq!(Integer::OID, "2.5.5.9");
    assert_eq!(LargeInteger::OID, "2.5.5.16");
    assert_eq!(UnicodeString::OID, "2.5.5.12");
    assert_eq!(SidString::OID, "2.5.5.17");
    assert_eq!(Guid::OID, "2.5.5.10");
    assert_eq!(Octets::OID, "2.5.5.10");
}

/// RFC 2252 §6.16 and [MS-ADTS] 3.1.1.2.2.2.
#[test]
fn integers() {
    assert_eq!(Integer::decode(b"512").unwrap(), 512);
    assert_eq!(
        Integer::decode(b"-2147483646").unwrap().cast_unsigned(),
        0x8000_0002
    );
    assert_eq!(Integer::decode(b"2147483647").unwrap(), i32::MAX);
    for refused in ["2147483648", "-2147483649", "0512", "+1", ""] {
        assert!(
            matches!(Integer::decode(refused.as_bytes()), Err(Error::Malformed(_))),
            "{refused:?}"
        );
    }
}

#[test]
fn large_integers() {
    assert_eq!(LargeInteger::decode(b"9223372036854775807").unwrap(), i64::MAX);
    assert_eq!(
        LargeInteger::decode(b"134117280000000000").unwrap(),
        134_117_280_000_000_000
    );
    assert_eq!(LargeInteger::decode(b"0").unwrap(), 0);
    assert!(LargeInteger::decode(b"9223372036854775808").is_err());
}

/// RFC 2252 §6.10.
#[test]
fn unicode_strings() {
    assert_eq!(UnicodeString::decode("Zoë".as_bytes()).unwrap(), "Zoë");
    assert!(UnicodeString::decode(b"\xff").is_err());
    assert!(UnicodeString::decode(b"").is_err());
}

/// [MS-ADTS] 3.1.1.2.2.2.7.
#[test]
fn sids_and_guids() {
    let sid = SidString::decode(&SID).unwrap();
    assert_eq!(sid, Sid::from_str("S-1-5-21-1-2-3-1104").unwrap());
    assert!(SidString::decode(&SID[..27]).is_err());
    assert!(SidString::decode(b"S-1-5-21-1-2-3-1104").is_err());

    let guid: [u8; 16] = core::array::from_fn(|i| i as u8);
    assert_eq!(Guid::decode(&guid).unwrap(), guid);
    assert!(Guid::decode(&guid[..15]).is_err());
    assert!(Guid::decode(&[0; 17]).is_err());
}

/// [MS-ADA1], [MS-ADA2] and [MS-ADA3].
#[test]
fn the_table() {
    let mut names = HashSet::new();
    for (name, _) in ATTRIBUTES {
        assert!(names.insert(name.to_ascii_lowercase()), "{name} twice");
    }
    for row in [
        ("accountExpires", "2.5.5.16"),
        ("msDS-AdditionalDnsHostName", "2.5.5.12"),
        ("dNSHostName", "2.5.5.12"),
        ("dnsRoot", "2.5.5.12"),
        ("msDS-TrustForestTrustInfo", "2.5.5.10"),
        ("nETBIOSName", "2.5.5.12"),
        ("groupType", "2.5.5.9"),
        ("msDS-KeyVersionNumber", "2.5.5.9"),
        ("msDS-SupportedEncryptionTypes", "2.5.5.9"),
        ("operatingSystem", "2.5.5.12"),
        ("operatingSystemVersion", "2.5.5.12"),
        ("servicePrincipalName", "2.5.5.12"),
        ("unicodePwd", "2.5.5.10"),
        ("objectGUID", "2.5.5.10"),
        ("objectSid", "2.5.5.17"),
        ("pwdLastSet", "2.5.5.16"),
        ("sAMAccountName", "2.5.5.12"),
        ("sIDHistory", "2.5.5.17"),
        ("tokenGroups", "2.5.5.17"),
        ("userAccountControl", "2.5.5.9"),
    ] {
        assert!(ATTRIBUTES.contains(&row), "{row:?}");
    }
    let entry = Entry {
        dn: "CN=g,CN=Users,DC=ad,DC=test".into(),
        attributes: vec![
            Attribute {
                name: "groupType".into(),
                values: vec![b"-2147483646".to_vec()],
            },
            Attribute {
                name: "objectSid".into(),
                values: vec![SID.to_vec()],
            },
        ],
    };
    assert_eq!(schema::GROUP_TYPE.first(&entry).unwrap(), Some(-2_147_483_646));
    assert_eq!(
        schema::OBJECT_SID.first(&entry).unwrap().unwrap().rid(),
        Some(1104)
    );
    assert_eq!(schema::OBJECT_GUID.first(&entry).unwrap(), None);
}
