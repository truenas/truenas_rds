// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4511 §4 and Appendix B and §5.1 and RFC 4532 §2.

use std::borrow::Cow;
use truenas_ldap::message::{
    AddRequest, Authentication, BindRequest, BindResponse, Change, CompareRequest, Control, DerefAliases,
    ExtendedRequest, ExtendedResponse, IntermediateResponse, LdapResult, Message, ModifyDnRequest,
    ModifyOperation, ModifyRequest, Op, PartialAttribute, ResultCode, Scope, SearchRequest,
    SearchResultEntry,
};
use truenas_ldap::{Error, Filter, extended};
use truenas_testkit::hex;

fn b(s: &str) -> Cow<'_, str> {
    Cow::Borrowed(s)
}

fn v(s: &[u8]) -> Cow<'_, [u8]> {
    Cow::Borrowed(s)
}

fn both_ways(message: Message<'_>, bytes: &str) {
    let bytes = hex(bytes);
    assert_eq!(message.encode(), bytes, "encoding of {message:?}");
    assert_eq!(Message::decode(&bytes).unwrap(), message, "decoding");
}

fn malformed(bytes: &str) {
    let decoded = hex(bytes);
    match Message::decode(&decoded) {
        Err(Error::Malformed(_)) => {}
        other => panic!("{bytes}: expected Malformed, got {other:?}"),
    }
}

/// RFC 4511 §4.2 and §4.2.2.
#[test]
fn s4_2_simple_bind_request() {
    let message = Message {
        id: 1,
        op: Op::BindRequest(BindRequest {
            version: 3,
            name: b("cn=admin"),
            auth: Authentication::Simple(v(b"secret")),
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 1a 02 01 01 60 15 02 01 03 04 08 63 6e 3d 61 64 6d 69 6e 80 06 73 65 63 72 65 74",
    );
}

/// RFC 4513 §5.2.1.3.
#[test]
fn rfc4513_5_2_1_3_absent_and_empty_credentials() {
    let sasl = |credentials| Message {
        id: 2,
        op: Op::BindRequest(BindRequest {
            version: 3,
            name: b(""),
            auth: Authentication::Sasl {
                mechanism: b("GSSAPI"),
                credentials,
            },
        }),
        controls: vec![],
    };
    both_ways(
        sasl(None),
        "30 14 02 01 02 60 0f 02 01 03 04 00 a3 08 04 06 47 53 53 41 50 49",
    );
    both_ways(
        sasl(Some(v(b""))),
        "30 16 02 01 02 60 11 02 01 03 04 00 a3 0a 04 06 47 53 53 41 50 49 04 00",
    );
}

/// RFC 4511 §4.2.2.
#[test]
fn s4_2_2_bind_response() {
    let response = |creds| Message {
        id: 2,
        op: Op::BindResponse(BindResponse {
            result: LdapResult::new(ResultCode::SASL_BIND_IN_PROGRESS),
            server_sasl_creds: creds,
        }),
        controls: vec![],
    };
    both_ways(
        response(Some(v(&[1, 2, 3]))),
        "30 11 02 01 02 61 0c 0a 01 0e 04 00 04 00 87 03 01 02 03",
    );
    both_ways(
        response(Some(v(&[]))),
        "30 0e 02 01 02 61 09 0a 01 0e 04 00 04 00 87 00",
    );
    both_ways(response(None), "30 0c 02 01 02 61 07 0a 01 0e 04 00 04 00");
}

/// RFC 4511 §4.3.
#[test]
fn s4_3_unbind() {
    both_ways(
        Message {
            id: 3,
            op: Op::UnbindRequest,
            controls: vec![],
        },
        "30 05 02 01 03 42 00",
    );
    malformed("30 06 02 01 03 42 01 00");
}

/// RFC 4511 §4.5.1.
#[test]
fn s4_5_1_search_request() {
    let message = Message {
        id: 4,
        op: Op::SearchRequest(SearchRequest {
            base: b("dc=example,dc=com"),
            scope: Scope::Subtree,
            deref: DerefAliases::Never,
            size_limit: 0,
            time_limit: 0,
            types_only: false,
            filter: Filter::present("objectClass"),
            attributes: vec![b("cn")],
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 3a 02 01 04 63 35 04 11 64 63 3d 65 78 61 6d 70 6c 65 2c 64 63 3d 63 6f 6d 0a 01 02 0a 01 00 \
         02 01 00 02 01 00 01 01 00 87 0b 6f 62 6a 65 63 74 43 6c 61 73 73 30 04 04 02 63 6e",
    );
}

/// RFC 4511 §4.5.2.
#[test]
fn s4_5_2_entry_and_done() {
    let entry = Message {
        id: 4,
        op: Op::SearchResultEntry(SearchResultEntry {
            dn: b("cn=x"),
            attributes: vec![PartialAttribute {
                name: b("cn"),
                values: vec![v(b"x")],
            }],
        }),
        controls: vec![],
    };
    both_ways(
        entry,
        "30 18 02 01 04 64 13 04 04 63 6e 3d 78 30 0b 30 09 04 02 63 6e 31 03 04 01 78",
    );
    let done = Message {
        id: 4,
        op: Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS)),
        controls: vec![],
    };
    both_ways(done, "30 0c 02 01 04 65 07 0a 01 00 04 00 04 00");
}

/// RFC 4511 §4.5.3.
#[test]
fn s4_5_3_reference() {
    let message = Message {
        id: 4,
        op: Op::SearchResultReference(vec![b("ldap://h/")]),
        controls: vec![],
    };
    both_ways(message, "30 10 02 01 04 73 0b 04 09 6c 64 61 70 3a 2f 2f 68 2f");
    malformed("30 05 02 01 04 73 00");
}

/// RFC 4533 §3.3.2 and §3.4.2: a reference that a synchronization reports gone comes with no URIs and a Sync
/// State Control of delete, while RFC 4511 §4.5.3 holds every other reference to one URI at least.
#[test]
fn rfc4533_3_4_2_a_reference_with_no_uris() {
    let state = hex("30 15 0a 01 03 04 10 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f");
    let message = Message {
        id: 1,
        op: Op::SearchResultReference(vec![]),
        controls: vec![Control {
            oid: b("1.3.6.1.4.1.4203.1.9.1.2"),
            critical: false,
            value: Some(v(&state)),
        }],
    };
    both_ways(
        message,
        "30 3c 02 01 01 73 00 a0 35 30 33 \
         04 18 31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 34 32 30 33 2e 31 2e 39 2e 31 2e 32 \
         04 17 30 15 0a 01 03 04 10 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f",
    );
    malformed("30 05 02 01 01 73 00");
    malformed("30 13 02 01 01 73 00 a0 0c 30 0a 04 08 31 2e 32 2e 33 2e 34 35");
}

/// RFC 4511 §4.1.9 and §4.1.10.
#[test]
fn s4_1_9_result_with_referral() {
    let result = LdapResult {
        referral: vec![b("ldap://h/")],
        ..LdapResult::new(ResultCode::REFERRAL)
    };
    let message = Message {
        id: 5,
        op: Op::ModifyResponse(result),
        controls: vec![],
    };
    both_ways(
        message,
        "30 19 02 01 05 67 14 0a 01 0a 04 00 04 00 a3 0b 04 09 6c 64 61 70 3a 2f 2f 68 2f",
    );
    malformed("30 0e 02 01 05 67 09 0a 01 0a 04 00 04 00 a3 00");
}

/// RFC 4511 §4.6.
#[test]
fn s4_6_modify_request() {
    let message = Message {
        id: 10,
        op: Op::ModifyRequest(ModifyRequest {
            dn: b("cn=x"),
            changes: vec![Change {
                operation: ModifyOperation::Replace,
                modification: PartialAttribute {
                    name: b("cn"),
                    values: vec![v(b"y")],
                },
            }],
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 1d 02 01 0a 66 18 04 04 63 6e 3d 78 30 10 30 0e 0a 01 02 30 09 04 02 63 6e 31 03 04 01 79",
    );
}

/// RFC 4511 §4.7.
#[test]
fn s4_7_add_request() {
    let message = Message {
        id: 11,
        op: Op::AddRequest(AddRequest {
            dn: b("cn=x"),
            attributes: vec![PartialAttribute {
                name: b("objectClass"),
                values: vec![v(b"top")],
            }],
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 23 02 01 0b 68 1e 04 04 63 6e 3d 78 30 16 30 14 04 0b 6f 62 6a 65 63 74 43 6c 61 73 73 31 05 04 \
            03 74 6f 70",
    );
    malformed(
        "30 1e 02 01 0b 68 19 04 04 63 6e 3d 78 30 11 30 0f 04 0b 6f 62 6a 65 63 74 43 6c 61 73 73 31 00",
    );
}

/// RFC 4511 §4.8.
#[test]
fn s4_8_delete_request() {
    both_ways(
        Message {
            id: 6,
            op: Op::DelRequest(b("cn=x")),
            controls: vec![],
        },
        "30 09 02 01 06 4a 04 63 6e 3d 78",
    );
}

/// RFC 4511 §5.1 and §4.9.
#[test]
fn s4_9_modify_dn_request() {
    let message = Message {
        id: 8,
        op: Op::ModifyDnRequest(ModifyDnRequest {
            dn: b("cn=x"),
            new_rdn: b("cn=y"),
            delete_old_rdn: true,
            new_superior: Some(b("o=z")),
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 19 02 01 08 6c 14 04 04 63 6e 3d 78 04 04 63 6e 3d 79 01 01 ff 80 03 6f 3d 7a",
    );
}

/// RFC 4511 §4.10.
#[test]
fn s4_10_compare_request() {
    let message = Message {
        id: 9,
        op: Op::CompareRequest(CompareRequest {
            dn: b("cn=x"),
            attribute: b("cn"),
            value: v(b"x"),
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 14 02 01 09 6e 0f 04 04 63 6e 3d 78 30 07 04 02 63 6e 04 01 78",
    );
}

/// RFC 4511 §4.11.
#[test]
fn s4_11_abandon_request() {
    both_ways(
        Message {
            id: 7,
            op: Op::AbandonRequest(5),
            controls: vec![],
        },
        "30 06 02 01 07 50 01 05",
    );
}

/// RFC 4532 §2.1 and §2.2.
#[test]
fn rfc4532_2_who_am_i_examples() {
    both_ways(
        Message {
            id: 2,
            op: Op::ExtendedRequest(extended::who_am_i()),
            controls: vec![],
        },
        "30 1e 02 01 02 77 19 80 17 31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 34 32 30 33 2e 31 2e 31 31 2e 33",
    );
    let bytes = hex(
        "30 21 02 01 02 78 1c 0a 01 00 04 00 04 00 8b 13 75 3a 78 78 79 79 7a 40 45 58 41 4d 50 4c 45 2e 4e \
         45 54",
    );
    let Op::ExtendedResponse(resp) = Message::decode(&bytes).unwrap().op else {
        panic!("not an extended response")
    };
    assert_eq!(resp.name, None);
    assert_eq!(
        extended::who_am_i_result(&resp).unwrap().as_deref(),
        Some("u:xxyyz@EXAMPLE.NET")
    );
}

/// RFC 4511 §4.4.1.
#[test]
fn s4_4_1_notice_of_disconnection() {
    let message = Message {
        id: 0,
        op: Op::ExtendedResponse(ExtendedResponse {
            result: LdapResult::new(ResultCode::UNAVAILABLE),
            name: Some(b(extended::NOTICE_OF_DISCONNECTION)),
            value: None,
        }),
        controls: vec![],
    };
    both_ways(
        message,
        "30 24 02 01 00 78 1f 0a 01 34 04 00 04 00 8a 16 31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e \
            32 30 30 33 36",
    );
}

/// RFC 4511 §4.13.
#[test]
fn s4_13_intermediate_response() {
    let message = Message {
        id: 12,
        op: Op::IntermediateResponse(IntermediateResponse {
            name: Some(b("1.2.3")),
            value: Some(v(&[9])),
        }),
        controls: vec![],
    };
    both_ways(message, "30 0f 02 01 0c 79 0a 80 05 31 2e 32 2e 33 81 01 09");
}

/// RFC 4511 §4.12.
#[test]
fn s4_12_extended_request() {
    let message = Message {
        id: 13,
        op: Op::ExtendedRequest(ExtendedRequest {
            name: b("1.2.3"),
            value: Some(v(&[0x30, 0x00])),
        }),
        controls: vec![],
    };
    both_ways(message, "30 10 02 01 0d 77 0b 80 05 31 2e 32 2e 33 81 02 30 00");
}

/// RFC 4511 §4.1.11 and §5.1.
#[test]
fn s4_1_11_controls() {
    let message = Message {
        id: 6,
        op: Op::DelRequest(b("cn=x")),
        controls: vec![
            Control {
                oid: b("1.2.3"),
                critical: true,
                value: None,
            },
            Control {
                oid: b("1.2.4"),
                critical: false,
                value: Some(v(&[0x30, 0x00])),
            },
        ],
    };
    both_ways(
        message,
        "30 24 02 01 06 4a 04 63 6e 3d 78 a0 19 30 0a 04 05 31 2e 32 2e 33 01 01 ff 30 0b 04 05 31 2e 32 2e \
            34 04 02 30 00",
    );
}

/// RFC 4511 §5.1.
#[test]
fn s5_1_long_form_lengths_decode() {
    let minimal_bytes = hex("30 0c 02 01 04 65 07 0a 01 00 04 00 04 00");
    let minimal = Message::decode(&minimal_bytes).unwrap();
    let padded = hex("30 84 00 00 00 10 02 01 04 65 84 00 00 00 07 0a 01 00 04 00 04 00");
    assert_eq!(Message::decode(&padded).unwrap(), minimal);
}

/// RFC 4511 §5.1.
#[test]
fn s5_1_indefinite_length_is_refused() {
    assert!(truenas_ldap::ber::peek_header(&hex("30 80")).is_err());
    assert!(truenas_ldap::ber::peek_header(&hex("30 85 00 00 00 00 01")).is_err());
    malformed("30 80 02 01 04 65 07 0a 01 00 04 00 04 00 00 00");
    malformed("30 85 00 00 00 00 0c 02 01 04 65 07 0a 01 00 04 00 04 00");
}

/// RFC 4511 §5.1 and X.690 §8.2.2.
#[test]
fn x690_8_2_2_any_nonzero_boolean_is_true() {
    let message_bytes = hex("30 15 02 01 06 4a 04 63 6e 3d 78 a0 0a 30 08 04 03 31 2e 32 01 01 01");
    let message = Message::decode(&message_bytes).unwrap();
    assert!(message.controls[0].critical);
}

/// RFC 4511 §4.
#[test]
fn s4_trailing_unknown_components_are_ignored() {
    let done = Message {
        id: 4,
        op: Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS)),
        controls: vec![],
    };
    let extended_bytes = hex("30 0f 02 01 04 65 0a 0a 01 00 04 00 04 00 8f 01 00");
    let extended = Message::decode(&extended_bytes).unwrap();
    assert_eq!(extended, done);
    let after_bytes = hex("30 0f 02 01 04 65 07 0a 01 00 04 00 04 00 81 01 00");
    let after = Message::decode(&after_bytes).unwrap();
    assert_eq!(after, done);
}

/// RFC 4511 §4.1.1.1.
#[test]
fn s4_1_1_1_message_id_range() {
    malformed("30 0c 02 01 ff 65 07 0a 01 00 04 00 04 00");
    malformed("30 10 02 05 00 80 00 00 00 65 07 0a 01 00 04 00 04 00");
    let top_bytes = hex("30 0f 02 04 7f ff ff ff 65 07 0a 01 00 04 00 04 00");
    let top = Message::decode(&top_bytes).unwrap();
    assert_eq!(top.id, i32::MAX);
}

/// RFC 4511 §4.1.1.
#[test]
fn s4_1_1_exactly_one_message() {
    malformed("30 0c 02 01 04 65 07 0a 01 00 04 00 04 00 00");
    malformed("30 05 02 01 04 51 00");
    malformed("30 0c 02 01 04 65 07 0a 01 00 04 00 04");
}

/// RFC 4511 §4.1.9.
#[test]
fn s4_1_9_unknown_result_code_decodes() {
    let message_bytes = hex("30 0d 02 01 04 65 08 0a 02 10 00 04 00 04 00");
    let message = Message::decode(&message_bytes).unwrap();
    let Op::SearchResultDone(result) = message.op else {
        panic!("not a search result done")
    };
    assert_eq!(result.code, ResultCode(4096));
    assert_eq!(result.code.name(), None);
}

/// RFC 4511 §4.1.2.
#[test]
fn s4_1_2_strings() {
    malformed("30 0d 02 01 04 64 08 04 02 ff fe 30 02 30 00");
    let message_bytes = hex("30 0d 02 01 04 65 08 0a 01 00 04 00 04 01 ff");
    let message = Message::decode(&message_bytes).unwrap();
    let Op::SearchResultDone(result) = message.op else {
        panic!("not a search result done")
    };
    assert_eq!(result.diagnostic, "\u{fffd}");
}
