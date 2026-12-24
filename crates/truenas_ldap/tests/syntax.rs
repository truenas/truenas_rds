// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4517 §3.3.

use truenas_ldap::syntax::{
    AttributeType, DirectoryString, DistinguishedName, GeneralizedTime, Ia5String, Integer, OctetString, Oid,
    Syntax,
};
use truenas_ldap::{Attribute, Entry, Error};

/// RFC 4517 §3.3.
#[test]
fn oids() {
    assert_eq!(DistinguishedName::OID, "1.3.6.1.4.1.1466.115.121.1.12");
    assert_eq!(DirectoryString::OID, "1.3.6.1.4.1.1466.115.121.1.15");
    assert_eq!(GeneralizedTime::OID, "1.3.6.1.4.1.1466.115.121.1.24");
    assert_eq!(Ia5String::OID, "1.3.6.1.4.1.1466.115.121.1.26");
    assert_eq!(Integer::OID, "1.3.6.1.4.1.1466.115.121.1.27");
    assert_eq!(Oid::OID, "1.3.6.1.4.1.1466.115.121.1.38");
    assert_eq!(OctetString::OID, "1.3.6.1.4.1.1466.115.121.1.40");
}

/// RFC 4517 §3.3.6.
#[test]
fn directory_string() {
    assert_eq!(DirectoryString::decode("Grüße".as_bytes()).unwrap(), "Grüße");
    for refused in [&b""[..], b"\xff", b"a\xc3"] {
        assert!(
            matches!(DirectoryString::decode(refused), Err(Error::Malformed(_))),
            "{refused:?}"
        );
    }
}

/// RFC 4517 §3.3.15.
#[test]
fn ia5_string() {
    assert_eq!(
        Ia5String::decode(b"host/a.example@EXAMPLE").unwrap(),
        "host/a.example@EXAMPLE"
    );
    assert_eq!(Ia5String::decode(b"").unwrap(), "");
    assert!(matches!(
        Ia5String::decode(b"caf\xc3\xa9"),
        Err(Error::Malformed(_))
    ));
}

/// RFC 4517 §3.3.16.
#[test]
fn integer() {
    for (text, value) in [
        ("0", 0),
        ("7", 7),
        ("1000", 1000),
        ("-1", -1),
        ("-2147483646", -2_147_483_646),
        ("9223372036854775807", i64::MAX),
        ("-9223372036854775808", i64::MIN),
    ] {
        assert_eq!(Integer::decode(text.as_bytes()).unwrap(), value, "{text}");
    }
    for refused in [
        "",
        "-",
        "-0",
        "007",
        "+5",
        " 5",
        "5 ",
        "1e3",
        "0x10",
        "9223372036854775808",
    ] {
        assert!(
            matches!(Integer::decode(refused.as_bytes()), Err(Error::Malformed(_))),
            "{refused:?}"
        );
    }
}

/// RFC 4517 §3.3.13.
#[test]
fn generalized_time() {
    for text in [
        // RFC 4517 §3.3.13.
        "199412161032Z",
        "199412160532-0500",
        "2026010100Z",
        "20260101000000Z",
        "20260101000060Z",
        "20260101000000.5Z",
        "202601010000,25Z",
        "2026123123.5+01",
    ] {
        assert_eq!(GeneralizedTime::decode(text.as_bytes()).unwrap(), text);
    }
    for refused in [
        "",
        "20260101000000",
        "20261301000000Z",
        "20260001000000Z",
        "20260132000000Z",
        "20260100000000Z",
        "20260101240000Z",
        "20260101006000Z",
        "20260101000061Z",
        "20260101000000.Z",
        "20260101000000+2400",
        "20260101000000+0160",
        "20260101000000+1",
        "2026010100z",
        "2026010100Z ",
        "202601010Z",
    ] {
        assert!(
            matches!(
                GeneralizedTime::decode(refused.as_bytes()),
                Err(Error::Malformed(_))
            ),
            "{refused:?}"
        );
    }
}

/// RFC 4517 §3.3.9 and RFC 4514, whose §3 lets a reader take a DN that a server sent with a backslash
/// before a character that needs no escape.
#[test]
fn distinguished_name() {
    let dn = "UID=jsmith,DC=example,DC=net";
    assert_eq!(DistinguishedName::decode(dn.as_bytes()).unwrap(), dn);
    assert_eq!(DistinguishedName::decode(b"").unwrap(), "");
    let escaped = r"CN=NAS1,OU=Lab\?,DC=ad,DC=test";
    assert_eq!(DistinguishedName::decode(escaped.as_bytes()).unwrap(), escaped);
    assert!(matches!(
        DistinguishedName::decode(b"\xff=a"),
        Err(Error::Malformed(_))
    ));
    assert!(DistinguishedName::decode(b"not a dn").is_err());
}

/// RFC 4517 §3.3.26, with its examples, and the `oid` of RFC 4512 §1.4, which is a `descr` or a `numericoid`.
#[test]
fn oid() {
    for oid in ["1.2.3.4", "cn", "0.0", "a-1"] {
        assert_eq!(Oid::decode(oid.as_bytes()).unwrap(), oid);
    }
    for refused in [
        &b""[..],
        b"1",
        b"1.",
        b".1",
        b"01.2",
        b"1..2",
        b"1.2a",
        b"-cn",
        b"c n",
        b"c_n",
        b"\xff",
    ] {
        assert!(
            matches!(Oid::decode(refused), Err(Error::Malformed(_))),
            "{refused:?}"
        );
    }
}

/// RFC 4517 §3.3.25.
#[test]
fn octet_strings() {
    assert_eq!(OctetString::decode(&[0, 0xff]).unwrap(), [0, 0xff]);
}

#[test]
fn attribute_types() {
    const UID_NUMBER: AttributeType<Integer> = AttributeType::new("uidNumber");
    const MEMBER: AttributeType<DistinguishedName> = AttributeType::new("member");
    let entry = Entry {
        dn: "cn=a,dc=example".into(),
        attributes: vec![
            Attribute {
                name: "cn".into(),
                values: vec![b"7".to_vec()],
            },
            Attribute {
                name: "UIDNUMBER".into(),
                values: vec![b"1000".to_vec(), b"1001".to_vec()],
            },
            Attribute {
                name: "gidNumber".into(),
                values: vec![b"x".to_vec()],
            },
        ],
    };
    assert_eq!(UID_NUMBER.name(), "uidNumber");
    assert_eq!(UID_NUMBER.first(&entry).unwrap(), Some(1000));
    assert_eq!(UID_NUMBER.values(&entry).unwrap(), [1000, 1001]);
    assert_eq!(MEMBER.first(&entry).unwrap(), None);
    assert!(MEMBER.values(&entry).unwrap().is_empty());
    let gid_number = AttributeType::<Integer>::new("gidNumber");
    assert!(gid_number.first(&entry).is_err());
    assert!(gid_number.values(&entry).is_err());
}

#[test]
fn nothing_panics() {
    let mut values: Vec<Vec<u8>> = vec![Vec::new()];
    for first in 0..=u8::MAX {
        values.push(vec![first]);
        for second in [b'0', b'9', b'Z', b'-', b'.', b'=', 0x80, 0xff] {
            values.push(vec![first, second]);
        }
    }
    for valid in [
        "199412160532-0500",
        "20260101000000.5Z",
        "-9223372036854775808",
        "UID=a,DC=b",
    ] {
        for end in 0..valid.len() {
            values.push(valid.as_bytes()[..end].to_vec());
        }
    }
    for value in &values {
        let _ = DirectoryString::decode(value);
        let _ = Ia5String::decode(value);
        let _ = Integer::decode(value);
        let _ = GeneralizedTime::decode(value);
        let _ = DistinguishedName::decode(value);
        let _ = Oid::decode(value);
    }
}
