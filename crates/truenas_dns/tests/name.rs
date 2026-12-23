// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! RFC 1035 §2.3.4 and RFC 2782.

use truenas_dns::name::{is_plain_label, is_plain_name};

/// RFC 1035 §2.3.4.
#[test]
fn a_label() {
    assert!(is_plain_label("dc-1"));
    assert!(is_plain_label(&"a".repeat(63)));
    assert!(!is_plain_label(&"a".repeat(64)));
    for refused in ["", "a.b", "a b", "é", "a*", "a\\b", "a/b", "a:b"] {
        assert!(!is_plain_label(refused), "{refused:?}");
    }
}

/// RFC 2782.
#[test]
fn an_underscore() {
    assert!(is_plain_label("_ldap"));
    assert!(is_plain_name("_ldap._tcp.dc._msdcs.ad.example"));
    assert!(is_plain_name("dc_1.ad-1.example"));
}

/// RFC 1035 §2.3.4.
#[test]
fn a_name() {
    let longest = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(longest.len(), 253);
    assert!(is_plain_name(&longest));
    assert!(!is_plain_name(&format!("{longest}d")));
    for refused in ["", ".", "a..b", "a.", ".a", "a.b."] {
        assert!(!is_plain_name(refused), "{refused:?}");
    }
}
