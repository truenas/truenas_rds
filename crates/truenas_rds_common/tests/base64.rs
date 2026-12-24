// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! RFC 4648.

use truenas_rds_common::base64::{decode, encode};

/// RFC 4648 §10.
#[test]
fn rfc4648_10_the_test_vectors() {
    for (bytes, text) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(encode(bytes.as_bytes()), text);
        assert_eq!(
            decode(text.as_bytes()).as_deref(),
            Some(bytes.as_bytes()),
            "{text}"
        );
    }
}

/// RFC 4648 §4: the last two characters of the alphabet stand for 62 and 63.
#[test]
fn rfc4648_4_the_alphabet() {
    assert_eq!(encode(&[0xfb, 0xff, 0xbf]), "+/+/");
    assert_eq!(decode(b"+/+/").as_deref(), Some(&[0xfb, 0xff, 0xbf][..]));
    let every: Vec<u8> = (0..=u8::MAX).collect();
    assert_eq!(
        decode(encode(&every).as_bytes()).as_deref(),
        Some(every.as_slice())
    );
}

/// RFC 4648 §3.3 and §3.5: a character outside the alphabet, padding before the end or short of a multiple of
/// four characters, and bits that pad the last character set, are each refused.
#[test]
fn rfc4648_3_what_is_not_canonical() {
    for text in [
        "Zg", "Zg=", "Zg=a", "Zg==Zm8=", "====", "Z===", "Zm9\n", " Zm9", "Zm-v", "Zm_v", "Zh==", "Zm9=",
    ] {
        assert_eq!(decode(text.as_bytes()), None, "{text}");
    }
}
