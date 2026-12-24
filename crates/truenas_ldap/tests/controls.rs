// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 2891, draft-ietf-ldapext-ldapv3-vlv-09, draft-masarati-ldap-deref-00, RFC 4533 and
//! draft-behera-ldap-password-policy-11.

use std::borrow::Cow;

use truenas_ldap::controls::{
    DEREF, DerefRes, DerefSpec, PasswordPolicy, PolicyError, PolicyWarning, SORT_REQUEST, SYNC_REQUEST,
    SortKey, SortResult, SyncDone, SyncInfo, SyncMode, SyncRequest, SyncState, SyncStateKind, VLV_REQUEST,
    VlvRequest, VlvResponse, VlvTarget, deref, password_policy, sort,
};
use truenas_ldap::{Control, Error, PartialAttribute, ResultCode};
use truenas_testkit::tlv;

fn control(oid: &str, value: &[u8]) -> Control<'static> {
    Control {
        oid: Cow::Owned(oid.to_owned()),
        critical: false,
        value: Some(Cow::Owned(value.to_vec())),
    }
}

const UUID: [u8; 16] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
];

/// RFC 2891 §1.1: a reverse order of FALSE is its DEFAULT and is left out.
#[test]
fn rfc2891_1_1_the_sort_key_list() {
    let keys = [
        SortKey {
            attribute: "cn".into(),
            ordering_rule: None,
            reverse: false,
        },
        SortKey {
            attribute: "sn".into(),
            ordering_rule: Some("caseIgnoreOrderingMatch".into()),
            reverse: true,
        },
    ];
    let request = sort(&keys, true).unwrap();
    assert_eq!((request.oid.as_ref(), request.critical), (SORT_REQUEST, true));
    let mut second = tlv(0x04, b"sn");
    second.extend(tlv(0x80, b"caseIgnoreOrderingMatch"));
    // reverseOrder [1] TRUE.
    second.extend([0x81, 0x01, 0xff]);
    let want = tlv(0x30, &[tlv(0x30, &tlv(0x04, b"cn")), tlv(0x30, &second)].concat());
    assert_eq!(request.value.as_deref(), Some(want.as_slice()));
    assert!(matches!(sort(&[], false), Err(Error::Refused(_))));
}

/// RFC 2891 §1.2.
#[test]
fn rfc2891_1_2_the_sort_result() {
    let success = [0x30, 0x03, 0x0a, 0x01, 0x00];
    assert_eq!(
        SortResult::decode(&success).unwrap(),
        SortResult {
            result: ResultCode(0),
            attribute: None,
        }
    );
    // noSuchAttribute (16) about `cn`.
    let unknown = [0x30, 0x07, 0x0a, 0x01, 0x10, 0x80, 0x02, b'c', b'n'];
    let controls = [control("1.2.840.113556.1.4.474", &unknown)];
    assert_eq!(
        SortResult::find(&controls).unwrap().unwrap(),
        SortResult {
            result: ResultCode(16),
            attribute: Some("cn".into()),
        }
    );
    assert!(SortResult::find(&[]).is_none());
}

/// draft-ietf-ldapext-ldapv3-vlv-09 §6.1: a target by offset, and one by a value with a context.
#[test]
fn vlv_6_1_the_request() {
    let by_offset = VlvRequest {
        before: 0,
        after: 19,
        target: VlvTarget::ByOffset {
            offset: 1,
            content_count: 0,
        },
        context: None,
    };
    let request = by_offset.control(true).unwrap();
    assert_eq!((request.oid.as_ref(), request.critical), (VLV_REQUEST, true));
    #[rustfmt::skip]
    let want: &[u8] = &[
        // beforeCount 0 and afterCount 19, then byOffset [0] with offset 1 and contentCount 0.
        0x30, 0x0e, 0x02, 0x01, 0x00, 0x02, 0x01, 0x13,
        0xa0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00,
    ];
    assert_eq!(request.value.as_deref(), Some(want));
    let by_value = VlvRequest {
        before: 5,
        after: 5,
        target: VlvTarget::GreaterThanOrEqual(Cow::Borrowed(b"m")),
        context: Some(Cow::Borrowed(b"ctx")),
    };
    #[rustfmt::skip]
    let want: &[u8] = &[
        // beforeCount 5 and afterCount 5, greaterThanOrEqual [1] `m`, then the contextID `ctx`.
        0x30, 0x0e, 0x02, 0x01, 0x05, 0x02, 0x01, 0x05, 0x81, 0x01, b'm', 0x04, 0x03, b'c', b't', b'x',
    ];
    assert_eq!(by_value.control(false).unwrap().value.as_deref(), Some(want));
    for refused in [
        VlvRequest {
            before: -1,
            ..by_offset.clone()
        },
        VlvRequest {
            after: -1,
            ..by_offset.clone()
        },
        VlvRequest {
            target: VlvTarget::ByOffset {
                offset: 0,
                content_count: 0,
            },
            ..by_offset.clone()
        },
        VlvRequest {
            target: VlvTarget::ByOffset {
                offset: 1,
                content_count: -1,
            },
            ..by_offset.clone()
        },
    ] {
        assert!(
            matches!(refused.control(false), Err(Error::Refused(_))),
            "{refused:?}"
        );
    }
}

/// draft-ietf-ldapext-ldapv3-vlv-09 §6.2.
#[test]
fn vlv_6_2_the_response() {
    // targetPosition 1, contentCount 100, success and an empty contextID.
    let value = [
        0x30, 0x0b, 0x02, 0x01, 0x01, 0x02, 0x01, 0x64, 0x0a, 0x01, 0x00, 0x04, 0x00,
    ];
    assert_eq!(
        VlvResponse::decode(&value).unwrap(),
        VlvResponse {
            target_position: 1,
            content_count: 100,
            result: ResultCode(0),
            context: Some(Cow::Borrowed(b"")),
        }
    );
    // offsetRangeError (61) and no contextID.
    let range = [0x30, 0x09, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x0a, 0x01, 0x3d];
    let controls = [control("2.16.840.1.113730.3.4.10", &range)];
    let response = VlvResponse::find(&controls).unwrap().unwrap();
    assert_eq!((response.result, response.context), (ResultCode(61), None));
    let negative = [0x30, 0x09, 0x02, 0x01, 0xff, 0x02, 0x01, 0x00, 0x0a, 0x01, 0x00];
    assert!(matches!(VlvResponse::decode(&negative), Err(Error::Malformed(_))));
}

/// draft-masarati-ldap-deref-00 §2.2 and the request of §3, `{ member, uid }`.
#[test]
fn deref_2_2_the_request() {
    let specs = [DerefSpec {
        attribute: "member".into(),
        attributes: vec!["uid".into()],
    }];
    let request = deref(&specs, true).unwrap();
    assert_eq!((request.oid.as_ref(), request.critical), (DEREF, true));
    let spec = [tlv(0x04, b"member"), tlv(0x30, &tlv(0x04, b"uid"))].concat();
    assert_eq!(
        request.value.as_deref(),
        Some(tlv(0x30, &tlv(0x30, &spec)).as_slice())
    );
    let twice = [specs[0].clone(), specs[0].clone()];
    assert!(matches!(deref(&twice, false), Err(Error::Refused(_))));
    let nothing = [DerefSpec {
        attributes: Vec::new(),
        ..specs[0].clone()
    }];
    assert!(matches!(deref(&nothing, false), Err(Error::Refused(_))));
    let none = deref(&[], false).unwrap();
    assert_eq!(none.value.as_deref(), Some(&[0x30, 0x00][..]));
}

/// draft-masarati-ldap-deref-00 §2.3 and the response of §3, with a third value whose entry gives nothing.
#[test]
fn deref_2_3_the_response() {
    let res = |dn: &str, uid: Option<&str>| {
        let mut fields = [tlv(0x04, b"member"), tlv(0x04, dn.as_bytes())].concat();
        if let Some(uid) = uid {
            let attribute = [tlv(0x04, b"uid"), tlv(0x31, &tlv(0x04, uid.as_bytes()))].concat();
            fields.extend(tlv(0xa0, &tlv(0x30, &attribute)));
        }
        tlv(0x30, &fields)
    };
    let howard = "cn=Howard Chu,ou=people,dc=example,dc=org";
    let ando = "cn=Pierangelo Masarati,ou=people,dc=example,dc=org";
    let gone = "cn=Gone,ou=people,dc=example,dc=org";
    let value = tlv(
        0x30,
        &[res(howard, Some("hyc")), res(ando, Some("ando")), res(gone, None)].concat(),
    );
    let controls = [control(DEREF, &value)];
    let found = DerefRes::find(&controls).unwrap().unwrap();
    let want = |dn: &'static str, uid: Option<&'static str>| DerefRes {
        attribute: "member".into(),
        dn: dn.into(),
        values: uid
            .map(|uid| PartialAttribute {
                name: "uid".into(),
                values: vec![Cow::Borrowed(uid.as_bytes())],
            })
            .into_iter()
            .collect(),
    };
    assert_eq!(
        found,
        [
            want(howard, Some("hyc")),
            want(ando, Some("ando")),
            want(gone, None)
        ]
    );
}

/// RFC 4533 §2.2: a reload hint of FALSE is its DEFAULT and is left out.
#[test]
fn rfc4533_2_2_the_sync_request() {
    let persist = SyncRequest {
        mode: SyncMode::RefreshAndPersist,
        cookie: Some(Cow::Borrowed(b"c")),
        reload_hint: true,
    };
    let request = persist.control(true);
    assert_eq!((request.oid.as_ref(), request.critical), (SYNC_REQUEST, true));
    // refreshAndPersist (3), the cookie `c` and reloadHint TRUE.
    let want = [0x30, 0x09, 0x0a, 0x01, 0x03, 0x04, 0x01, b'c', 0x01, 0x01, 0xff];
    assert_eq!(request.value.as_deref(), Some(&want[..]));
    let once = SyncRequest {
        mode: SyncMode::RefreshOnly,
        cookie: None,
        reload_hint: false,
    };
    // refreshOnly (1).
    assert_eq!(
        once.control(false).value.as_deref(),
        Some(&[0x30, 0x03, 0x0a, 0x01, 0x01][..])
    );
}

/// RFC 4533 §2.3.
#[test]
fn rfc4533_2_3_the_sync_state() {
    let state = |kind: u8, cookie: &[u8]| {
        let mut fields = [tlv(0x0a, &[kind]), tlv(0x04, &UUID)].concat();
        if !cookie.is_empty() {
            fields.extend(tlv(0x04, cookie));
        }
        tlv(0x30, &fields)
    };
    for (kind, want) in [
        (0, SyncStateKind::Present),
        (1, SyncStateKind::Add),
        (2, SyncStateKind::Modify),
        (3, SyncStateKind::Delete),
    ] {
        let value = state(kind, b"");
        let decoded = SyncState::decode(&value).unwrap();
        assert_eq!(
            (decoded.state, decoded.entry_uuid, decoded.cookie),
            (want, UUID, None)
        );
    }
    let controls = [control("1.3.6.1.4.1.4203.1.9.1.2", &state(1, b"c"))];
    let with_cookie = SyncState::find(&controls).unwrap().unwrap();
    assert_eq!(with_cookie.cookie.as_deref(), Some(&b"c"[..]));
    assert!(matches!(
        SyncState::decode(&state(4, b"")),
        Err(Error::Malformed(_))
    ));
    let short = tlv(0x30, &[tlv(0x0a, &[1]), tlv(0x04, &UUID[..15])].concat());
    assert!(matches!(SyncState::decode(&short), Err(Error::Malformed(_))));
}

/// RFC 4533 §2.4: refreshDeletes is FALSE by DEFAULT.
#[test]
fn rfc4533_2_4_the_sync_done() {
    let value = [0x30, 0x06, 0x04, 0x01, b'c', 0x01, 0x01, 0xff];
    let controls = [control("1.3.6.1.4.1.4203.1.9.1.3", &value)];
    assert_eq!(
        SyncDone::find(&controls).unwrap().unwrap(),
        SyncDone {
            cookie: Some(Cow::Borrowed(b"c")),
            refresh_deletes: true,
        }
    );
    assert_eq!(
        SyncDone::decode(&[0x30, 0x00]).unwrap(),
        SyncDone {
            cookie: None,
            refresh_deletes: false,
        }
    );
}

/// RFC 4533 §2.5: each choice of the syncInfoValue, where refreshDone is TRUE and refreshDeletes FALSE by
/// DEFAULT.
#[test]
fn rfc4533_2_5_the_sync_info_message() {
    assert_eq!(
        SyncInfo::decode(&[0x80, 0x01, b'c']).unwrap(),
        SyncInfo::NewCookie(Cow::Borrowed(b"c"))
    );
    assert_eq!(
        SyncInfo::decode(&[0xa1, 0x00]).unwrap(),
        SyncInfo::RefreshDelete {
            cookie: None,
            done: true,
        }
    );
    assert_eq!(
        SyncInfo::decode(&[0xa2, 0x06, 0x04, 0x01, b'c', 0x01, 0x01, 0x00]).unwrap(),
        SyncInfo::RefreshPresent {
            cookie: Some(Cow::Borrowed(b"c")),
            done: false,
        }
    );
    let set = [tlv(0x01, &[0xff]), tlv(0x31, &tlv(0x04, &UUID))].concat();
    assert_eq!(
        SyncInfo::decode(&tlv(0xa3, &set)).unwrap(),
        SyncInfo::IdSet {
            cookie: None,
            refresh_deletes: true,
            uuids: vec![UUID],
        }
    );
    assert!(matches!(
        SyncInfo::decode(&[0x84, 0x00]),
        Err(Error::Malformed(_))
    ));
}

/// draft-behera-ldap-password-policy-11 §6.1: the request control has no value.
#[test]
fn ppolicy_6_1_the_request() {
    let control = password_policy(false);
    assert_eq!(control.oid, "1.3.6.1.4.1.42.2.27.8.5.1");
    assert!(!control.critical);
    assert_eq!(control.value, None);
    assert!(password_policy(true).critical);
}

/// draft-behera-ldap-password-policy-11 §6.2: a warning is the CHOICE under `[0]`, and an error is the
/// ENUMERATED under `[1]`.
#[test]
fn ppolicy_6_2_the_response() {
    let decoded = |value: &[u8]| PasswordPolicy::decode(value).unwrap();
    // graceAuthNsRemaining 2.
    assert_eq!(
        decoded(&[0x30, 0x05, 0xa0, 0x03, 0x81, 0x01, 0x02]),
        PasswordPolicy {
            warning: Some(PolicyWarning::GraceAuthNsRemaining(2)),
            error: None,
        }
    );
    // timeBeforeExpiration 3600.
    assert_eq!(
        decoded(&[0x30, 0x06, 0xa0, 0x04, 0x80, 0x02, 0x0e, 0x10]),
        PasswordPolicy {
            warning: Some(PolicyWarning::TimeBeforeExpiration(3600)),
            error: None,
        }
    );
    // passwordExpired.
    assert_eq!(
        decoded(&[0x30, 0x03, 0x81, 0x01, 0x00]),
        PasswordPolicy {
            warning: None,
            error: Some(PolicyError::PasswordExpired),
        }
    );
    // timeBeforeExpiration 3600 and changeAfterReset.
    assert_eq!(
        decoded(&[0x30, 0x09, 0xa0, 0x04, 0x80, 0x02, 0x0e, 0x10, 0x81, 0x01, 0x02]),
        PasswordPolicy {
            warning: Some(PolicyWarning::TimeBeforeExpiration(3600)),
            error: Some(PolicyError::ChangeAfterReset),
        }
    );
    assert_eq!(decoded(&[0x30, 0x00]), PasswordPolicy::default());
    let named = [
        PolicyError::PasswordExpired,
        PolicyError::AccountLocked,
        PolicyError::ChangeAfterReset,
        PolicyError::PasswordModNotAllowed,
        PolicyError::MustSupplyOldPassword,
        PolicyError::InsufficientPasswordQuality,
        PolicyError::PasswordTooShort,
        PolicyError::PasswordTooYoung,
        PolicyError::PasswordInHistory,
        PolicyError::PasswordTooLong,
        PolicyError::Other(10),
    ];
    for (value, error) in named.into_iter().enumerate() {
        let encoded = [0x30, 0x03, 0x81, 0x01, value as u8];
        assert_eq!(decoded(&encoded).error, Some(error), "{value}");
    }
    let controls = [control(
        "1.3.6.1.4.1.42.2.27.8.5.1",
        &[0x30, 0x03, 0x81, 0x01, 0x01],
    )];
    assert_eq!(
        PasswordPolicy::find(&controls).unwrap().unwrap().error,
        Some(PolicyError::AccountLocked)
    );
    assert!(PasswordPolicy::find(&[]).is_none());
}

/// draft-behera-ldap-password-policy-11 §6.2: a warning of neither kind or of both, a count below 0, an
/// error below 0 and a value that is not a SEQUENCE are refused.
#[test]
fn ppolicy_6_2_refusals() {
    for value in [
        &[0x30, 0x05, 0xa0, 0x03, 0x82, 0x01, 0x02][..],
        &[0x30, 0x08, 0xa0, 0x06, 0x80, 0x01, 0x01, 0x81, 0x01, 0x01],
        &[0x30, 0x05, 0xa0, 0x03, 0x81, 0x01, 0xff],
        &[0x30, 0x05, 0xa0, 0x03, 0x80, 0x01, 0xff],
        &[0x30, 0x03, 0x81, 0x01, 0xff],
        &[0x31, 0x00],
    ] {
        assert!(
            matches!(PasswordPolicy::decode(value), Err(Error::Malformed(_))),
            "{value:02x?}"
        );
    }
}
