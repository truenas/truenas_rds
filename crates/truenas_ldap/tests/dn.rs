// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4514 §4 and §2.4 and §3.

use std::borrow::Cow;
use truenas_ldap::Error;
use truenas_ldap::dn::{AttributeValue, Dn, Rdn, escape};

fn ava<'a>(attribute: &'a str, value: &'a [u8]) -> AttributeValue<'a> {
    AttributeValue {
        attribute: Cow::Borrowed(attribute),
        value: Cow::Borrowed(value),
        ber: false,
    }
}

fn rdn<'a>(values: Vec<AttributeValue<'a>>) -> Rdn<'a> {
    Rdn { values }
}

fn parse(s: &str) -> Dn<'_> {
    Dn::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn refused(s: &str) {
    match Dn::parse(s) {
        Err(Error::Syntax { .. }) => {}
        other => panic!("{s:?}: expected a syntax error, got {other:?}"),
    }
}

/// RFC 4514 §4.
#[test]
fn s4_examples_of_rdns() {
    let dn = parse("UID=jsmith,DC=example,DC=net");
    let want = vec![
        rdn(vec![ava("UID", b"jsmith")]),
        rdn(vec![ava("DC", b"example")]),
        rdn(vec![ava("DC", b"net")]),
    ];
    assert_eq!(dn.rdns, want);
    assert_eq!(dn.to_string(), "UID=jsmith,DC=example,DC=net");

    let dn = parse("OU=Sales+CN=J.  Smith,DC=example,DC=net");
    let want = vec![
        rdn(vec![ava("OU", b"Sales"), ava("CN", b"J.  Smith")]),
        rdn(vec![ava("DC", b"example")]),
        rdn(vec![ava("DC", b"net")]),
    ];
    assert_eq!(dn.rdns, want);
    assert_eq!(dn.to_string(), "OU=Sales+CN=J.  Smith,DC=example,DC=net");
}

/// RFC 4514 §4.
#[test]
fn s4_examples_of_values() {
    let dn = parse(r#"CN=James \"Jim\" Smith\, III,DC=example,DC=net"#);
    assert_eq!(dn.rdns[0], rdn(vec![ava("CN", br#"James "Jim" Smith, III"#)]));
    assert_eq!(
        dn.to_string(),
        r#"CN=James \"Jim\" Smith\, III,DC=example,DC=net"#
    );

    let dn = parse(r"CN=Before\0dAfter,DC=example,DC=net");
    assert_eq!(dn.rdns[0], rdn(vec![ava("CN", b"Before\rAfter")]));
    assert_eq!(dn.to_string(), r"CN=Before\0DAfter,DC=example,DC=net");

    let dn = parse("1.3.6.1.4.1.1466.0=#04024869");
    let ber = AttributeValue {
        attribute: Cow::Borrowed("1.3.6.1.4.1.1466.0"),
        value: Cow::Borrowed(&[0x04, 0x02, 0x48, 0x69]),
        ber: true,
    };
    assert_eq!(dn.rdns, vec![rdn(vec![ber])]);
    assert_eq!(dn.to_string(), "1.3.6.1.4.1.1466.0=#04024869");

    let dn = parse(r"CN=Lu\C4\8Di\C4\87");
    assert_eq!(dn.rdns, vec![rdn(vec![ava("CN", "Lučić".as_bytes())])]);
    assert_eq!(dn.to_string(), "CN=Lučić");
}

/// RFC 4514 §2.4.
#[test]
fn s2_4_escape() {
    assert_eq!(escape(b" #x"), r"\ #x");
    assert_eq!(escape(b"#x"), r"\#x");
    assert_eq!(escape(b"x "), r"x\ ");
    assert_eq!(escape(b" "), r"\ ");
    assert_eq!(escape(br#"a,b+c"d\e;f<g>h"#), r#"a\,b\+c\"d\\e\;f\<g\>h"#);
    assert_eq!(escape(b"a=b#c"), "a=b#c");
    assert_eq!(escape(b"\0"), r"\00");
    assert_eq!(escape(&[0xff]), r"\FF");
    assert_eq!(escape("Lučić".as_bytes()), "Lučić");
    for value in [
        &b",CN=admin"[..],
        b" x ",
        b"#",
        br"\",
        b"a\nb",
        &[0xc3, 0x28],
        b"",
        b"plain",
    ] {
        let s = format!("CN={},DC=x", escape(value));
        let dn = parse(&s);
        assert_eq!(dn.rdns.len(), 2, "{s}");
        assert_eq!(&*dn.rdns[0].values[0].value, value, "{s}");
    }
}

/// RFC 4514 §3.
#[test]
fn s3_structure() {
    assert!(parse("").rdns.is_empty());
    assert_eq!(parse("CN=").rdns, vec![rdn(vec![ava("CN", b"")])]);
    assert_eq!(parse("CN=a=b").rdns, vec![rdn(vec![ava("CN", b"a=b")])]);
    refused("CN=x,");
    refused(",CN=x");
    refused("CN");
    refused("CN=x, DC=y");
    refused("CN=x+");
    refused("=x");
}

/// RFC 4514 §3.
#[test]
fn s3_values() {
    assert_eq!(parse(r"CN=\ x\ ").rdns, vec![rdn(vec![ava("CN", b" x ")])]);
    assert_eq!(parse(r"CN=\#x").rdns, vec![rdn(vec![ava("CN", b"#x")])]);
    refused("CN= x");
    refused("CN=x ");
    refused(r#"CN=a"b"#);
    refused("CN=a;b");
    refused("CN=a<b");
    refused("CN=a>b");
    refused("CN=a\0b");
    refused(r"CN=a\zz");
    refused(r"CN=a\");
    refused(r"CN=a\4");
}

/// RFC 4514 §3.
#[test]
fn s3_types_and_ber_values() {
    refused("CN=#");
    refused("CN=#0");
    refused("CN=#zz");
    refused("1CN=x");
    refused("C N=x");
    refused("01.2=x");
    assert_eq!(
        parse("2.5.4.3=#0400").rdns[0].values[0].value.as_ref(),
        &[0x04, 0x00]
    );
}

/// RFC 4514 §3, which lets a reader take forms other than its own, for a DN that a server sent with a
/// backslash before a character that needs no escape.
#[test]
fn s3_a_received_dn_may_escape_any_character() {
    let received = r"CN=NAS1,OU=Lab\?,DC=ad,DC=test";
    refused(received);
    let dn = Dn::parse_received(received).unwrap();
    let want = vec![
        rdn(vec![ava("CN", b"NAS1")]),
        rdn(vec![ava("OU", b"Lab?")]),
        rdn(vec![ava("DC", b"ad")]),
        rdn(vec![ava("DC", b"test")]),
    ];
    assert_eq!(dn.rdns, want);
    assert_eq!(dn.to_string(), "CN=NAS1,OU=Lab?,DC=ad,DC=test");
    let escaped = Dn::parse_received("CN=\\é\\z\\2C\\,").unwrap();
    assert_eq!(escaped.rdns, vec![rdn(vec![ava("CN", "éz,,".as_bytes())])]);
    for refused in [r"CN=a\4", r"CN=a\4z", r"CN=a\", "CN=a\\\0", "CN= x", "CN=a;b"] {
        assert!(
            matches!(Dn::parse_received(refused), Err(Error::Syntax { .. })),
            "{refused:?}"
        );
    }
}
