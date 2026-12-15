// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4515 §4 and §3 and RFC 4511 §4.5.1.7.

use std::borrow::Cow;
use truenas_ldap::Error;
use truenas_ldap::ber::Reader;
use truenas_ldap::filter::{Extensible, Filter, MAX_DEPTH, Substrings, escape};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn b(s: &str) -> Cow<'_, str> {
    Cow::Borrowed(s)
}

fn v(s: &[u8]) -> Cow<'_, [u8]> {
    Cow::Borrowed(s)
}

fn eq<'a>(attr: &'a str, value: &'a [u8]) -> Filter<'a> {
    Filter::Equality(b(attr), v(value))
}

fn parse(s: &str) -> Filter<'_> {
    Filter::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
}

fn refused(s: &str) {
    match Filter::parse(s) {
        Err(Error::Syntax { .. }) => {}
        other => panic!("{s}: expected a syntax error, got {other:?}"),
    }
}

fn ber(filter: &Filter<'_>, bytes: &str) {
    let bytes = hex(bytes);
    assert_eq!(filter.node().encode(), bytes, "encoding of {filter}");
    let mut r = Reader::new(&bytes);
    assert_eq!(&Filter::decode(&mut r).unwrap(), filter, "decoding");
    assert!(r.is_empty());
}

/// RFC 4515 §4 and RFC 4511 §4.5.1.7.
#[test]
fn s4_examples_of_the_basic_forms() {
    let babs = parse("(cn=Babs Jensen)");
    assert_eq!(babs, eq("cn", b"Babs Jensen"));
    ber(&babs, "a3 11 04 02 63 6e 04 0b 42 61 62 73 20 4a 65 6e 73 65 6e");

    let not = parse("(!(cn=Tim Howes))");
    assert_eq!(not, Filter::Not(Box::new(eq("cn", b"Tim Howes"))));
    ber(&not, "a2 11 a3 0f 04 02 63 6e 04 09 54 69 6d 20 48 6f 77 65 73");

    let nested = parse("(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))");
    let babs_j = Filter::Substrings(Substrings {
        attribute: b("cn"),
        initial: Some(v(b"Babs J")),
        any: vec![],
        last: None,
    });
    assert_eq!(
        nested,
        Filter::And(vec![
            eq("objectClass", b"Person"),
            Filter::Or(vec![eq("sn", b"Jensen"), babs_j])
        ])
    );

    let univ = parse("(o=univ*of*mich*)");
    let want = Filter::Substrings(Substrings {
        attribute: b("o"),
        initial: Some(v(b"univ")),
        any: vec![v(b"of"), v(b"mich")],
        last: None,
    });
    assert_eq!(univ, want);
    ber(
        &univ,
        "a4 15 04 01 6f 30 10 80 04 75 6e 69 76 81 02 6f 66 81 04 6d 69 63 68",
    );

    let empty = parse("(seeAlso=)");
    assert_eq!(empty, eq("seeAlso", b""));
    ber(&empty, "a3 0b 04 07 73 65 65 41 6c 73 6f 04 00");
}

/// RFC 4515 §4 and RFC 4511 §4.5.1.7.7.
#[test]
fn s4_examples_of_extensible_matching() {
    let ext = |rule, attribute, value, dn_attributes| {
        Filter::Extensible(Extensible {
            rule,
            attribute,
            value: v(value),
            dn_attributes,
        })
    };
    let fred = parse("(cn:caseExactMatch:=Fred Flintstone)");
    assert_eq!(
        fred,
        ext(
            Some(b("caseExactMatch")),
            Some(b("cn")),
            b"Fred Flintstone",
            false
        )
    );
    ber(
        &fred,
        "a9 25 81 0e 63 61 73 65 45 78 61 63 74 4d 61 74 63 68 82 02 63 6e 83 0f 46 72 65 64 20 46 6c 69 6e \
            74 73 74 6f 6e 65",
    );
    assert_eq!(
        parse("(cn:=Betty Rubble)"),
        ext(None, Some(b("cn")), b"Betty Rubble", false)
    );
    let barney = parse("(sn:dn:2.4.6.8.10:=Barney Rubble)");
    assert_eq!(
        barney,
        ext(Some(b("2.4.6.8.10")), Some(b("sn")), b"Barney Rubble", true)
    );
    ber(
        &barney,
        "a9 22 81 0a 32 2e 34 2e 36 2e 38 2e 31 30 82 02 73 6e 83 0d 42 61 72 6e 65 79 20 52 75 62 62 6c 65 \
            84 01 ff",
    );
    assert_eq!(
        parse("(o:dn:=Ace Industry)"),
        ext(None, Some(b("o")), b"Ace Industry", true)
    );
    assert_eq!(
        parse("(:1.2.3:=Wilma Flintstone)"),
        ext(Some(b("1.2.3")), None, b"Wilma Flintstone", false)
    );
    let dino = parse("(:DN:2.4.6.8.10:=Dino)");
    assert_eq!(dino, ext(Some(b("2.4.6.8.10")), None, b"Dino", true));
    ber(
        &dino,
        "a9 15 81 0a 32 2e 34 2e 36 2e 38 2e 31 30 83 04 44 69 6e 6f 84 01 ff",
    );
}

/// RFC 4515 §4 and §3.
#[test]
fn s4_examples_of_escaping() {
    assert_eq!(
        parse(r"(o=Parens R Us \28for all your parenthetical needs\29)"),
        eq("o", b"Parens R Us (for all your parenthetical needs)")
    );
    let star = parse(r"(cn=*\2A*)");
    assert_eq!(
        star,
        Filter::Substrings(Substrings {
            attribute: b("cn"),
            initial: None,
            any: vec![v(b"*")],
            last: None
        })
    );
    assert_eq!(parse(r"(filename=C:\5cMyFile)"), eq("filename", br"C:\MyFile"));
    let bin = parse(r"(bin=\00\00\00\04)");
    assert_eq!(bin, eq("bin", &[0, 0, 0, 4]));
    ber(&bin, "a3 0b 04 03 62 69 6e 04 04 00 00 00 04");
    assert_eq!(parse(r"(sn=Lu\c4\8di\c4\87)"), eq("sn", "Lučić".as_bytes()));
    assert_eq!(
        parse(r"(1.3.6.1.4.1.1466.0=\04\02\48\69)"),
        eq("1.3.6.1.4.1.1466.0", &[0x04, 0x02, 0x48, 0x69])
    );
}

/// RFC 4515 §3.
#[test]
fn s3_escape_round_trips() {
    assert_eq!(
        escape(b"Parens R Us (for all your parenthetical needs)"),
        r"Parens R Us \28for all your parenthetical needs\29"
    );
    assert_eq!(escape(br"C:\MyFile"), r"C:\5cMyFile");
    assert_eq!(escape(&[0, 0, 0, 4]), r"\00\00\00\04");
    assert_eq!(escape(b"a*b"), r"a\2ab");
    assert_eq!(escape(&[0xff, b'x']), r"\ffx");
    assert_eq!(escape("Lučić".as_bytes()), "Lučić");
    for value in [
        &b"*)(uid=*"[..],
        b"\\",
        b"\x00",
        &[0xc3, 0x28],
        "Lučić".as_bytes(),
        b"plain",
    ] {
        let filter = format!("(cn={})", escape(value));
        assert_eq!(Filter::parse(&filter).unwrap(), eq("cn", value), "{filter}");
    }
}

/// RFC 4515 §3.
#[test]
fn s3_display_writes_the_string_form() {
    for s in [
        "(cn=Babs Jensen)",
        "(!(cn=Tim Howes))",
        "(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
        "(o=univ*of*mich*)",
        "(seeAlso=)",
        "(cn:caseExactMatch:=Fred Flintstone)",
        "(cn:=Betty Rubble)",
        "(sn:dn:2.4.6.8.10:=Barney Rubble)",
        "(o:dn:=Ace Industry)",
        "(:1.2.3:=Wilma Flintstone)",
        r"(filename=C:\5cMyFile)",
        r"(bin=\00\00\00\04)",
        "(cn>=a)",
        "(cn<=a)",
        "(cn~=a)",
        "(cn=*)",
    ] {
        assert_eq!(parse(s).to_string(), s);
    }
    assert_eq!(
        parse(r"(1.3.6.1.4.1.1466.0=\04\02\48\69)").to_string(),
        r"(1.3.6.1.4.1.1466.0=\04\02Hi)"
    );
}

/// RFC 4515 §3.
#[test]
fn s3_parentheses_and_lists() {
    refused("cn=x");
    refused("(cn=x");
    refused("(cn=x))");
    refused("(&)");
    refused("(|)");
    refused("(!)");
    refused("(&(cn=x)");
    refused("");
}

/// RFC 4515 §3.
#[test]
fn s3_values() {
    refused(r"(cn=a\2)");
    refused(r"(cn=a\zz)");
    refused(r"(cn=a\)");
    refused("(cn=(x))");
    refused("(cn=a\0b)");
    refused("(cn>=a*)");
}

/// RFC 4515 §3 and RFC 4512 §2.5.
#[test]
fn s3_attribute_descriptions() {
    assert_eq!(parse("(cn;lang-en=x)"), eq("cn;lang-en", b"x"));
    assert_eq!(parse("(2.5.4.3=x)"), eq("2.5.4.3", b"x"));
    refused("(=x)");
    refused("(1cn=x)");
    refused("(cn;=x)");
    refused("(c n=x)");
    refused("(2.5;=x)");
    refused("(01.2=x)");
    refused("(:=x)");
    refused("(cn:1.2.3x:=x)");
    refused("(cn:dn:a:b:=x)");
}

#[test]
fn nesting_is_limited() {
    let deep = |n: usize| format!("{}(cn=x){}", "(!".repeat(n), ")".repeat(n));
    assert!(Filter::parse(&deep(MAX_DEPTH)).is_ok());
    refused(&deep(MAX_DEPTH + 1));
    let mut bytes = hex("a3 06 04 02 63 6e 04 00");
    for _ in 0..=MAX_DEPTH + 1 {
        let mut outer = vec![0xa2];
        outer.extend(length(bytes.len()));
        outer.extend(bytes);
        bytes = outer;
    }
    assert!(matches!(
        Filter::decode(&mut Reader::new(&bytes)),
        Err(Error::Malformed(_))
    ));
}

fn length(len: usize) -> Vec<u8> {
    match len {
        0..0x80 => vec![len as u8],
        0x80..0x100 => vec![0x81, len as u8],
        _ => vec![0x82, (len >> 8) as u8, len as u8],
    }
}

/// RFC 4511 §4.5.1.7.
#[test]
fn rfc4511_4_5_1_7_decoding_rules() {
    let malformed = |bytes: &str| {
        let bytes = hex(bytes);
        assert!(
            matches!(Filter::decode(&mut Reader::new(&bytes)), Err(Error::Malformed(_))),
            "{bytes:02x?}"
        );
    };
    malformed("a0 00");
    malformed("a1 00");
    malformed("a4 0a 04 01 6f 30 05 82 01 61 81 00");
    malformed("a4 0a 04 01 6f 30 05 81 01 61 80 00");
    malformed("a4 05 04 01 6f 30 00");
    malformed("a9 03 83 01 61");
    malformed("aa 00");
}
