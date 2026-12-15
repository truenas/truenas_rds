// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 2696 and RFC 3062 and RFC 4532.

use std::borrow::Cow;
use truenas_ldap::Error;
use truenas_ldap::extended::{
    PAGED_RESULTS, PagedResults, PasswordModify, Secret, password_modify_result, who_am_i_result,
};
use truenas_ldap::message::{Control, ExtendedResponse, LdapResult, ResultCode};

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

fn response(code: ResultCode, value: Option<&[u8]>) -> ExtendedResponse<'_> {
    ExtendedResponse {
        result: LdapResult::new(code),
        name: None,
        value: value.map(Cow::Borrowed),
    }
}

/// RFC 2696 §2.
#[test]
fn rfc2696_2_control_value() {
    let first = PagedResults {
        size: 100,
        cookie: Cow::Borrowed(&[]),
    }
    .control(true);
    assert_eq!(first.oid, PAGED_RESULTS);
    assert!(first.critical);
    assert_eq!(first.value.as_deref(), Some(&hex("30 05 02 01 64 04 00")[..]));
    let next = PagedResults {
        size: 100,
        cookie: Cow::Borrowed(&[1, 2, 3]),
    }
    .control(false);
    assert_eq!(
        next.value.as_deref(),
        Some(&hex("30 08 02 01 64 04 03 01 02 03")[..])
    );
}

/// RFC 2696 §3.
#[test]
fn rfc2696_3_response_value() {
    let value = hex("30 08 02 01 00 04 03 01 02 03");
    let controls = [Control {
        oid: Cow::Borrowed(PAGED_RESULTS),
        critical: false,
        value: Some(Cow::Borrowed(&value)),
    }];
    let paged = PagedResults::find(&controls).unwrap().unwrap();
    assert_eq!(
        paged,
        PagedResults {
            size: 0,
            cookie: Cow::Borrowed(&[1, 2, 3])
        }
    );
    let last = hex("30 06 02 02 30 39 04 00");
    let last = PagedResults::decode(&last).unwrap();
    assert_eq!(last.size, 12345);
    assert!(last.cookie.is_empty());
    assert!(PagedResults::find(&[]).is_none());
    for bad in [
        "30 05 02 01 ff 04 00",
        "30 03 02 01 00",
        "30 05 02 01 00 04 00 00",
        "04 00",
    ] {
        assert!(
            matches!(PagedResults::decode(&hex(bad)), Err(Error::Malformed(_))),
            "{bad}"
        );
    }
}

/// RFC 3062 §2.1.
#[test]
fn rfc3062_2_1_request_value() {
    let all = PasswordModify {
        user: Some(b"uid=x"),
        old: Some(b"a"),
        new: Some(b"b"),
    };
    assert_eq!(
        all.value().unwrap().as_bytes(),
        hex("30 0d 80 05 75 69 64 3d 78 81 01 61 82 01 62")
    );
    let new_only = PasswordModify {
        new: Some(b"b"),
        ..PasswordModify::default()
    };
    assert_eq!(new_only.value().unwrap().as_bytes(), hex("30 03 82 01 62"));
    assert!(PasswordModify::default().value().is_none());
    assert_eq!(
        format!("{all:?}"),
        r#"PasswordModify { user: Some("uid=x"), old: Some(".."), new: Some("..") }"#
    );
}

/// RFC 3062 §2.2.
#[test]
fn rfc3062_2_2_response_value() {
    let value = hex("30 05 80 03 78 79 7a");
    let generated = password_modify_result(&response(ResultCode::SUCCESS, Some(&value)))
        .unwrap()
        .unwrap();
    assert_eq!(generated.as_bytes(), b"xyz");
    assert_eq!(format!("{generated:?}"), "Secret(3 bytes)");
    assert!(
        password_modify_result(&response(ResultCode::SUCCESS, None))
            .unwrap()
            .is_none()
    );
    let empty = hex("30 00");
    assert!(
        password_modify_result(&response(ResultCode::SUCCESS, Some(&empty)))
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        password_modify_result(&response(ResultCode::UNWILLING_TO_PERFORM, None)),
        Err(Error::Server {
            code: ResultCode::UNWILLING_TO_PERFORM,
            ..
        })
    ));
    let bad = hex("04 03 78 79 7a");
    assert!(matches!(
        password_modify_result(&response(ResultCode::SUCCESS, Some(&bad))),
        Err(Error::Malformed(_))
    ));
}

/// RFC 4532 §2.2.
#[test]
fn rfc4532_2_2_response_value() {
    assert_eq!(
        who_am_i_result(&response(ResultCode::SUCCESS, Some(b"dn:cn=x")))
            .unwrap()
            .as_deref(),
        Some("dn:cn=x")
    );
    assert_eq!(
        who_am_i_result(&response(ResultCode::SUCCESS, Some(b""))).unwrap(),
        None
    );
    assert_eq!(
        who_am_i_result(&response(ResultCode::SUCCESS, None)).unwrap(),
        None
    );
    assert!(who_am_i_result(&response(ResultCode::OPERATIONS_ERROR, None)).is_err());
}

#[test]
fn secrets_print_their_length() {
    let secret = Secret::new(b"hunter2".to_vec());
    assert_eq!(format!("{secret:?}"), "Secret(7 bytes)");
    assert_eq!(secret.as_bytes(), b"hunter2");
}
