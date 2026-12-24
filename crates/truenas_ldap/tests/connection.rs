// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4511 and RFC 4513.

use std::collections::VecDeque;
use truenas_ldap::sasl::{ContextFlags, GssContext, GssInitiator, GssMechanism, Protection, Step, Unwrapped};
use truenas_ldap::sasl::{RECEIVE_MAX, SPNEGO_SEND_MAX};
use truenas_ldap::{
    ABANDONED_KEPT, Connection, Error, Event, ExtendedRequest, Framing, MESSAGE_MAX, Operation, Response,
    ResultCode,
};
use truenas_testkit::hex;

struct Script {
    steps: VecDeque<(Vec<u8>, Step)>,
    flags: ContextFlags,
}

impl GssInitiator for Script {
    fn step(&mut self, token: &[u8]) -> truenas_ldap::Result<Step> {
        let (expect, step) = self.steps.pop_front().expect("a step the script does not hold");
        assert_eq!(token, expect, "the token given to the context");
        Ok(step)
    }

    fn flags(&self) -> ContextFlags {
        self.flags
    }

    fn into_context(self: Box<Self>) -> truenas_ldap::Result<Box<dyn GssContext>> {
        assert!(self.steps.is_empty(), "a context taken before its script ran out");
        Ok(Box::new(Marked))
    }
}

struct Marked;

impl GssContext for Marked {
    fn wrap(&mut self, confidential: bool, message: &[u8]) -> truenas_ldap::Result<(Vec<u8>, bool)> {
        let mut token = vec![u8::from(confidential)];
        token.extend_from_slice(message);
        Ok((token, confidential))
    }

    fn unwrap(&mut self, token: &[u8]) -> truenas_ldap::Result<Unwrapped> {
        Ok(Unwrapped {
            message: token[1..].to_vec(),
            confidential: token[0] == 1,
            qop: 0,
        })
    }

    fn wrap_size_limit(&self, _: bool, token: u32) -> truenas_ldap::Result<u32> {
        Ok(token - 1)
    }
}

fn script(steps: Vec<(&str, Step)>, flags: ContextFlags) -> Box<Script> {
    Box::new(Script {
        steps: steps
            .into_iter()
            .map(|(input, step)| (hex(input), step))
            .collect(),
        flags,
    })
}

fn sent(conn: &mut Connection) -> Vec<u8> {
    conn.transmit().expect("bytes to send")
}

fn done(conn: &mut Connection) -> (i32, Operation, ResultCode) {
    match conn.poll_event() {
        Some(Event::Done {
            id,
            operation,
            response,
            ..
        }) => (id, operation, response.result().code),
        other => panic!("expected Done, got {other:?}"),
    }
}

const SUCCESS_DONE: &str = "0a 01 00 04 00 04 00";

/// RFC 4511 §4.2 and §4.2.1.
#[test]
fn rfc4511_4_2_1_simple_bind_is_exclusive() {
    let mut conn = Connection::new(false);
    let id = conn.bind_simple("cn=admin", b"secret").unwrap();
    assert_eq!(id, 1);
    assert_eq!(
        sent(&mut conn),
        hex("30 1a 02 01 01 60 15 02 01 03 04 08 63 6e 3d 61 64 6d 69 6e 80 06 73 65 63 72 65 74")
    );
    assert!(matches!(conn.delete("cn=x", &[]), Err(Error::State(_))));
    assert!(matches!(conn.start_tls(), Err(Error::State(_))));
    conn.receive(&hex("30 0c 02 01 01 61 07 0a 01 00 04 00 04 00"))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::Bind, ResultCode::SUCCESS));
    assert_eq!(conn.delete("cn=x", &[]).unwrap(), 2);
}

/// RFC 4511 §4.2.1, under which a bind may change the identity of the session whatever its result, so the
/// session counts the binds that it has begun and not those that it refuses.
#[test]
fn rfc4511_4_2_1_a_session_counts_its_binds() {
    let mut conn = Connection::new(false);
    assert_eq!(conn.binds(), 0);
    conn.bind_simple("cn=admin", b"wrong").unwrap();
    assert_eq!(conn.binds(), 1);
    conn.receive(&hex("30 0c 02 01 01 61 07 0a 01 31 04 00 04 00"))
        .unwrap();
    assert_eq!(
        done(&mut conn),
        (1, Operation::Bind, ResultCode::INVALID_CREDENTIALS)
    );
    assert!(matches!(
        conn.bind_simple("cn=admin", b""),
        Err(Error::Refused(_))
    ));
    assert_eq!(conn.binds(), 1);
    conn.bind_anonymous().unwrap();
    assert_eq!(conn.binds(), 2);
}

/// RFC 4513 §5.1.2.
#[test]
fn rfc4513_5_1_2_empty_password() {
    let mut conn = Connection::new(false);
    assert!(matches!(
        conn.bind_simple("cn=admin", b""),
        Err(Error::Refused(_))
    ));
    assert!(conn.transmit().is_none());
    conn.bind_anonymous().unwrap();
    assert_eq!(sent(&mut conn), hex("30 0c 02 01 01 60 07 02 01 03 04 00 80 00"));
}

/// RFC 4511 §4.12 and RFC 4512 §1.4.
#[test]
fn rfc4511_4_12_an_extended_operation_is_named_by_a_numeric_oid() {
    let mut conn = Connection::new(false);
    for name in ["", "whoami", "1..3", "1.03"] {
        let request = ExtendedRequest {
            name: name.into(),
            value: None,
        };
        assert!(
            matches!(conn.extended(&request, &[]), Err(Error::Refused(_))),
            "{name}"
        );
    }
    assert!(conn.transmit().is_none());
}

/// RFC 4513 §5.1.3.
#[test]
fn rfc4513_5_1_3_empty_name_with_a_password() {
    let mut conn = Connection::new(false);
    assert!(matches!(conn.bind_simple("", b"secret"), Err(Error::Refused(_))));
    assert!(conn.transmit().is_none());
}

#[test]
fn bind_waits_for_operations_in_flight() {
    let mut conn = Connection::new(false);
    conn.delete("cn=x", &[]).unwrap();
    assert!(matches!(
        conn.bind_simple("cn=admin", b"pw"),
        Err(Error::State(_))
    ));
    sent(&mut conn);
    conn.receive(&hex(&format!("30 0c 02 01 01 6b 07 {SUCCESS_DONE}")))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::Delete, ResultCode::SUCCESS));
    conn.bind_simple("cn=admin", b"pw").unwrap();
}

/// RFC 4511 §4.5.2 and §4.5.3.
#[test]
fn rfc4511_4_5_search_events() {
    let mut conn = Connection::new(false);
    let request = truenas_ldap::SearchRequest {
        base: "".into(),
        scope: truenas_ldap::Scope::Base,
        deref: truenas_ldap::DerefAliases::Never,
        size_limit: 0,
        time_limit: 0,
        types_only: false,
        filter: truenas_ldap::Filter::present("objectClass"),
        attributes: vec![],
    };
    let id = conn.search(&request, &[]).unwrap();
    sent(&mut conn);
    conn.receive(&hex(
        "30 18 02 01 01 64 13 04 04 63 6e 3d 78 30 0b 30 09 04 02 63 6e 31 03 04 01 78",
    ))
    .unwrap();
    conn.receive(&hex("30 10 02 01 01 73 0b 04 09 6c 64 61 70 3a 2f 2f 68 2f"))
        .unwrap();
    conn.receive(&hex(&format!("30 0c 02 01 01 65 07 {SUCCESS_DONE}")))
        .unwrap();
    match conn.poll_event() {
        Some(Event::Entry { id: i, entry, .. }) => {
            assert_eq!(i, id);
            assert_eq!(entry.dn, "cn=x");
            assert_eq!(entry.values("CN"), [&b"x"[..]]);
        }
        other => panic!("expected an entry, got {other:?}"),
    }
    match conn.poll_event() {
        Some(Event::Reference { id: i, uris, .. }) => {
            assert_eq!(i, id);
            assert_eq!(uris, ["ldap://h/"]);
        }
        other => panic!("expected a reference, got {other:?}"),
    }
    assert_eq!(done(&mut conn), (id, Operation::Search, ResultCode::SUCCESS));
    assert_eq!(conn.in_flight(), 0);
}

/// RFC 4511 §4.1.1.1.
#[test]
fn rfc4511_4_1_1_1_responses_must_match() {
    let mut conn = Connection::new(false);
    conn.receive(&hex(&format!("30 0c 02 01 05 6b 07 {SUCCESS_DONE}")))
        .unwrap_err();
    assert!(conn.is_closed());
    assert!(matches!(conn.delete("cn=x", &[]), Err(Error::State(_))));

    let mut conn = Connection::new(false);
    conn.delete("cn=x", &[]).unwrap();
    assert!(matches!(
        conn.receive(&hex(&format!("30 0c 02 01 01 67 07 {SUCCESS_DONE}"))),
        Err(Error::Malformed(_))
    ));
    assert!(conn.is_closed());

    let mut conn = Connection::new(false);
    conn.delete("cn=x", &[]).unwrap();
    conn.receive(&hex(&format!("30 0c 02 01 01 6b 07 {SUCCESS_DONE}")))
        .unwrap();
    assert!(
        conn.receive(&hex(&format!("30 0c 02 01 01 6b 07 {SUCCESS_DONE}")))
            .is_err()
    );
}

/// RFC 4511 §4.11.
#[test]
fn rfc4511_4_11_abandon() {
    let mut conn = Connection::new(false);
    let id = conn.delete("cn=x", &[]).unwrap();
    sent(&mut conn);
    conn.abandon(id).unwrap();
    assert_eq!(sent(&mut conn), hex("30 06 02 01 02 50 01 01"));
    conn.receive(&hex(&format!("30 0c 02 01 01 6b 07 {SUCCESS_DONE}")))
        .unwrap();
    assert!(conn.poll_event().is_none());
    assert!(
        conn.receive(&hex(&format!("30 0c 02 01 01 6b 07 {SUCCESS_DONE}")))
            .is_err()
    );

    let mut conn = Connection::new(false);
    assert!(matches!(conn.abandon(7), Err(Error::State(_))));
}

fn base_search() -> truenas_ldap::SearchRequest<'static> {
    truenas_ldap::SearchRequest {
        base: "".into(),
        scope: truenas_ldap::Scope::Base,
        deref: truenas_ldap::DerefAliases::Never,
        size_limit: 0,
        time_limit: 0,
        types_only: false,
        filter: truenas_ldap::Filter::present("objectClass"),
        attributes: vec![],
    }
}

/// RFC 4511 §4.5.2, the searchResEntry of `cn=x` with `cn: x` under the message ID `id`.
fn entry_of(id: u8) -> Vec<u8> {
    hex(&format!(
        "30 18 02 01 {id:02x} 64 13 04 04 63 6e 3d 78 30 0b 30 09 04 02 63 6e 31 03 04 01 78"
    ))
}

/// RFC 4511 §4.2.1: a server ends every operation before it answers a bind, so an entry that comes for a
/// search abandoned before the bind is dropped while the bind waits and is a response to nothing after it.
#[test]
fn rfc4511_4_2_1_an_answered_bind_ends_what_was_abandoned() {
    let mut conn = Connection::new(false);
    let id = conn.search(&base_search(), &[]).unwrap();
    conn.abandon(id).unwrap();
    let bind = conn.bind_simple("cn=x", b"secret").unwrap();
    while conn.transmit().is_some() {}
    conn.receive(&entry_of(1)).unwrap();
    assert!(conn.poll_event().is_none());
    conn.receive(&hex(&format!("30 0c 02 01 {bind:02x} 61 07 {SUCCESS_DONE}")))
        .unwrap();
    assert_eq!(done(&mut conn), (bind, Operation::Bind, ResultCode::SUCCESS));
    assert!(conn.receive(&entry_of(1)).is_err());
}

/// RFC 4511 §4.11: an abandoned search ends with no response, so a session keeps the IDs of the
/// `ABANDONED_KEPT` operations abandoned last and drops the one abandoned before them.
#[test]
fn rfc4511_4_11_abandoned_ids_are_kept_to_a_bound() {
    let mut conn = Connection::new(false);
    let mut ids = Vec::new();
    for _ in 0..=ABANDONED_KEPT {
        let id = conn.search(&base_search(), &[]).unwrap();
        conn.abandon(id).unwrap();
        ids.push(id);
    }
    while conn.transmit().is_some() {}
    assert_eq!(ids[..2], [1, 3]);
    conn.receive(&entry_of(3)).unwrap();
    assert!(conn.poll_event().is_none());
    assert!(conn.receive(&entry_of(1)).is_err());
}

/// RFC 4511 §4.14 and RFC 4513 §3.1.1.
#[test]
fn rfc4513_3_1_1_start_tls_sequencing() {
    let start_tls =
        "30 1d 02 01 02 77 18 80 16 31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 37";
    let mut conn = Connection::new(false);
    conn.delete("cn=x", &[]).unwrap();
    assert!(matches!(conn.start_tls(), Err(Error::State(_))));
    sent(&mut conn);
    conn.receive(&hex(&format!("30 0c 02 01 01 6b 07 {SUCCESS_DONE}")))
        .unwrap();
    done(&mut conn);

    assert_eq!(conn.start_tls().unwrap(), 2);
    assert_eq!(sent(&mut conn), hex(start_tls));
    assert!(matches!(conn.delete("cn=x", &[]), Err(Error::State(_))));
    conn.receive(&hex(&format!("30 0c 02 01 02 78 07 {SUCCESS_DONE}")))
        .unwrap();
    assert_eq!(done(&mut conn), (2, Operation::StartTls, ResultCode::SUCCESS));
    assert!(matches!(conn.delete("cn=x", &[]), Err(Error::State(_))));
    conn.tls_established().unwrap();
    assert!(conn.is_tls());
    assert!(matches!(conn.start_tls(), Err(Error::State(_))));
    conn.delete("cn=x", &[]).unwrap();

    let mut conn = Connection::new(false);
    conn.start_tls().unwrap();
    conn.receive(&hex("30 0c 02 01 01 78 07 0a 01 34 04 00 04 00"))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::StartTls, ResultCode::UNAVAILABLE));
    assert!(!conn.is_tls());
    assert!(matches!(conn.tls_established(), Err(Error::State(_))));
    conn.delete("cn=x", &[]).unwrap();
}

/// RFC 4511 §4.4.
#[test]
fn rfc4511_4_4_unsolicited_notifications() {
    let mut conn = Connection::new(false);
    conn.receive(&hex("30 10 02 01 00 78 0b 0a 01 00 04 00 04 00 8a 02 31 2e"))
        .unwrap();
    assert!(matches!(conn.poll_event(), Some(Event::Unsolicited(_))));
    assert!(!conn.is_closed());
    conn.receive(&hex(
        "30 24 02 01 00 78 1f 0a 01 34 04 00 04 00 8a 16 31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e \
            32 30 30 33 36",
    ))
    .unwrap();
    match conn.poll_event() {
        Some(Event::Disconnected(result)) => assert_eq!(result.code, ResultCode::UNAVAILABLE),
        other => panic!("expected Disconnected, got {other:?}"),
    }
    assert!(conn.is_closed());
}

/// [MS-ADTS] 5.1.1.6, whose Notice of Disconnection has its `responseName` after the `extendedResp` in the
/// LDAPMessage.
#[test]
fn ms_adts_5_1_1_6_a_notice_with_its_name_after_the_response_ends_the_session() {
    let mut conn = Connection::new(false);
    conn.delete("cn=x", &[]).unwrap();
    sent(&mut conn);
    let notice = [
        // LDAPMessage, messageID 0
        "30 2b 02 01 00",
        // extendedResp: unavailable, no matchedDN, the diagnosticMessage "expired"
        "78 0e 0a 01 34 04 00 04 07 65 78 70 69 72 65 64",
        // responseName: 1.3.6.1.4.1.1466.20036
        "8a 16 31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 36",
    ];
    conn.receive(&hex(&notice.join(" "))).unwrap();
    match conn.poll_event() {
        Some(Event::Disconnected(result)) => {
            assert_eq!(result.code, ResultCode::UNAVAILABLE);
            assert_eq!(result.diagnostic, "expired");
        }
        other => panic!("expected Disconnected, got {other:?}"),
    }
    assert!(conn.is_closed());
    assert_eq!(conn.in_flight(), 0);
}

/// RFC 4511 §4.3.
#[test]
fn rfc4511_4_3_unbind() {
    let mut conn = Connection::new(false);
    conn.unbind().unwrap();
    assert_eq!(sent(&mut conn), hex("30 05 02 01 01 42 00"));
    assert!(conn.is_closed());
    assert!(matches!(conn.delete("cn=x", &[]), Err(Error::State(_))));
}

/// RFC 4422 Appendix A and RFC 4513 §5.2.1.3.
#[test]
fn rfc4422_a_external() {
    let mut conn = Connection::new(true);
    conn.bind_external("").unwrap();
    assert_eq!(
        sent(&mut conn),
        hex("30 18 02 01 01 60 13 02 01 03 04 00 a3 0c 04 08 45 58 54 45 52 4e 41 4c 04 00")
    );
    conn.receive(&hex("30 0c 02 01 01 61 07 0a 01 00 04 00 04 00"))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::Bind, ResultCode::SUCCESS));
    assert_eq!(conn.framing(), Framing::Ber);

    let mut conn = Connection::new(true);
    conn.bind_external("dn:cn=x").unwrap();
    sent(&mut conn);
    conn.receive(&hex("30 0c 02 01 01 61 07 0a 01 0e 04 00 04 00"))
        .unwrap();
    assert!(matches!(conn.poll_event(), Some(Event::BindFailed { id: 1, .. })));
    assert!(conn.is_closed());
}

const GSSAPI_STEP_1: &str = "30 18 02 01 01 60 13 02 01 03 04 00 a3 0c 04 06 47 53 53 41 50 49 04 02 60 01";
const GSSAPI_STEP_2: &str = "30 16 02 01 02 60 11 02 01 03 04 00 a3 0a 04 06 47 53 53 41 50 49 04 00";

fn gssapi_through_context(protection: Protection, offer: &str) -> Connection {
    let mut conn = Connection::new(false);
    let initiator = script(
        vec![
            (
                "",
                Step::Continue {
                    token: vec![0x60, 0x01],
                },
            ),
            ("6f 02", Step::Complete { token: vec![] }),
        ],
        ContextFlags::INTEG | ContextFlags::CONF | ContextFlags::MUTUAL,
    );
    conn.bind_gss(GssMechanism::Gssapi, initiator, protection, "")
        .unwrap();
    assert_eq!(sent(&mut conn), hex(GSSAPI_STEP_1));
    conn.receive(&hex("30 10 02 01 01 61 0b 0a 01 0e 04 00 04 00 87 02 6f 02"))
        .unwrap();
    assert_eq!(sent(&mut conn), hex(GSSAPI_STEP_2));
    let offer = hex(offer);
    let mut response = hex("30 00 02 01 02 61 00 0a 01 0e 04 00 04 00 87");
    response.push(offer.len() as u8);
    response.extend(&offer);
    response[1] = (response.len() - 2) as u8;
    response[6] = (response.len() - 7) as u8;
    conn.receive(&response).unwrap();
    conn
}

/// RFC 4752 §3.1 and §3.3 and RFC 4513 §5.2.1.4.
#[test]
fn rfc4752_3_gssapi_layer() {
    let mut conn = gssapi_through_context(Protection::Integrity, "00 06 00 00 0c");
    assert_eq!(
        sent(&mut conn),
        hex("30 1b 02 01 03 60 16 02 01 03 04 00 a3 0f 04 06 47 53 53 41 50 49 04 05 00 02 ff ff ff")
    );
    assert_eq!(conn.framing(), Framing::Ber);
    conn.receive(&hex("30 0c 02 01 03 61 07 0a 01 00 04 00 04 00"))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::Bind, ResultCode::SUCCESS));
    assert_eq!(conn.framing(), Framing::Sasl { max: RECEIVE_MAX });
    assert!(!conn.layer().unwrap().confidential());

    conn.delete("cn=x", &[]).unwrap();
    assert_eq!(
        sent(&mut conn),
        hex("00 00 00 0c 00 30 09 02 01 04 4a 04 63 6e 3d 78")
    );
    conn.receive(&hex("00 30 0c 02 01 04 6b 07")).unwrap();
    assert!(conn.poll_event().is_none());
    conn.receive(&hex(&format!("00 {SUCCESS_DONE}"))).unwrap();
    assert_eq!(done(&mut conn), (4, Operation::Delete, ResultCode::SUCCESS));

    conn.delete("cn=abcdef", &[]).unwrap();
    assert_eq!(
        sent(&mut conn),
        hex("00 00 00 0c 00 30 0e 02 01 05 4a 09 63 6e 3d 61 00 00 00 06 00 62 63 64 65 66")
    );
}

/// RFC 4752 §3.1.
#[test]
fn rfc4752_3_1_bad_offers() {
    for (protection, offer) in [
        (Protection::Integrity, "00 06 00 00"),
        (Protection::Confidentiality, "00 03 00 10 00"),
        (Protection::None, "00 01 00 10 00"),
        (Protection::Integrity, "00 02 00 00 00"),
    ] {
        let mut conn = gssapi_through_context(protection, offer);
        assert!(
            matches!(conn.poll_event(), Some(Event::BindFailed { id: 1, .. })),
            "{protection:?} {offer}"
        );
        assert!(conn.is_closed());
        assert!(conn.transmit().is_none());
    }
}

/// RFC 4752 §3.3.
#[test]
fn rfc4752_3_3_confidentiality() {
    let mut conn = gssapi_through_context(Protection::Confidentiality, "00 04 00 10 00");
    assert_eq!(
        sent(&mut conn),
        hex("30 1b 02 01 03 60 16 02 01 03 04 00 a3 0f 04 06 47 53 53 41 50 49 04 05 00 04 ff ff ff")
    );
    conn.receive(&hex("30 0c 02 01 03 61 07 0a 01 00 04 00 04 00"))
        .unwrap();
    done(&mut conn);
    assert!(conn.layer().unwrap().confidential());
    conn.delete("cn=x", &[]).unwrap();
    assert_eq!(
        sent(&mut conn),
        hex("00 00 00 0c 01 30 09 02 01 04 4a 04 63 6e 3d 78")
    );
    assert!(matches!(
        conn.receive(&hex(&format!("00 30 0c 02 01 04 6b 07 {SUCCESS_DONE}"))),
        Err(Error::Malformed(_))
    ));
    assert!(conn.is_closed());
}

#[test]
fn a_message_under_a_layer_is_bounded() {
    let layered = || {
        let mut conn = gssapi_through_context(Protection::Integrity, "00 06 00 00 0c");
        sent(&mut conn);
        conn.receive(&hex("30 0c 02 01 03 61 07 0a 01 00 04 00 04 00"))
            .unwrap();
        done(&mut conn);
        conn
    };
    let header = |contents: usize| {
        let length = u32::try_from(contents).unwrap().to_be_bytes();
        [&[0x00, 0x30, 0x84][..], &length].concat()
    };
    let mut conn = layered();
    conn.receive(&header(MESSAGE_MAX - 6)).unwrap();
    assert!(!conn.is_closed());
    let mut conn = layered();
    assert!(matches!(
        conn.receive(&header(MESSAGE_MAX - 5)),
        Err(Error::Malformed(_))
    ));
    assert!(conn.is_closed());
}

/// RFC 4513 §5.2.1.4.
#[test]
fn rfc4513_5_2_1_4_no_bind_under_a_layer() {
    let mut conn = gssapi_through_context(Protection::Integrity, "00 02 00 10 00");
    sent(&mut conn);
    conn.receive(&hex("30 0c 02 01 03 61 07 0a 01 00 04 00 04 00"))
        .unwrap();
    done(&mut conn);
    assert!(matches!(conn.bind_simple("cn=x", b"pw"), Err(Error::State(_))));
    assert!(matches!(conn.start_tls(), Err(Error::State(_))));
}

#[test]
fn gss_spnego_layer() {
    let mut conn = Connection::new(false);
    let initiator = script(
        vec![
            ("", Step::Continue { token: vec![0xa0] }),
            ("a1", Step::Complete { token: vec![] }),
        ],
        ContextFlags::INTEG | ContextFlags::MUTUAL,
    );
    conn.bind_gss(GssMechanism::Spnego, initiator, Protection::Integrity, "")
        .unwrap();
    assert_eq!(
        sent(&mut conn),
        hex("30 1b 02 01 01 60 16 02 01 03 04 00 a3 0f 04 0a 47 53 53 2d 53 50 4e 45 47 4f 04 01 a0")
    );
    conn.receive(&hex("30 0f 02 01 01 61 0a 0a 01 00 04 00 04 00 87 01 a1"))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::Bind, ResultCode::SUCCESS));
    assert_eq!(conn.framing(), Framing::Sasl { max: RECEIVE_MAX });
    conn.delete("cn=x", &[]).unwrap();
    assert_eq!(
        sent(&mut conn),
        hex("00 00 00 0c 00 30 09 02 01 02 4a 04 63 6e 3d 78")
    );
    assert_eq!(SPNEGO_SEND_MAX, 65536);

    let mut conn = Connection::new(false);
    let initiator = script(
        vec![
            ("", Step::Continue { token: vec![0xa0] }),
            ("a1", Step::Complete { token: vec![] }),
        ],
        ContextFlags::MUTUAL,
    );
    conn.bind_gss(GssMechanism::Spnego, initiator, Protection::Integrity, "")
        .unwrap();
    sent(&mut conn);
    conn.receive(&hex("30 0f 02 01 01 61 0a 0a 01 00 04 00 04 00 87 01 a1"))
        .unwrap();
    assert!(matches!(conn.poll_event(), Some(Event::BindFailed { .. })));
    assert!(conn.is_closed());
}

/// [MS-ADTS] 5.1.2.1 and RFC 4752 §5.
#[test]
fn layers_and_tls() {
    let one_step = |flags| script(vec![("", Step::Complete { token: vec![0xa0] })], flags);
    let claims = ContextFlags::INTEG | ContextFlags::CONF;
    let mut conn = Connection::new(true);
    assert!(matches!(
        conn.bind_gss(GssMechanism::Spnego, one_step(claims), Protection::Integrity, ""),
        Err(Error::Refused(_))
    ));
    assert!(matches!(
        conn.bind_gss(
            GssMechanism::Spnego,
            one_step(ContextFlags::MUTUAL),
            Protection::None,
            "u:x"
        ),
        Err(Error::Refused(_))
    ));
    assert!(matches!(
        conn.bind_gss(GssMechanism::Spnego, one_step(claims), Protection::None, ""),
        Err(Error::Refused(_))
    ));
    assert!(conn.transmit().is_none());
    conn.bind_gss(
        GssMechanism::Spnego,
        one_step(ContextFlags::MUTUAL),
        Protection::None,
        "",
    )
    .unwrap();
    sent(&mut conn);
    conn.receive(&hex("30 0c 02 01 01 61 07 0a 01 00 04 00 04 00"))
        .unwrap();
    assert_eq!(done(&mut conn), (1, Operation::Bind, ResultCode::SUCCESS));
    assert_eq!(conn.framing(), Framing::Ber);
    assert!(conn.layer().is_none());
}

/// RFC 4513 §5.2.1.2.
#[test]
fn rfc4513_5_2_1_2_bind_failure() {
    let mut conn = Connection::new(false);
    conn.bind_simple("cn=x", b"wrong").unwrap();
    sent(&mut conn);
    conn.receive(&hex("30 0c 02 01 01 61 07 0a 01 31 04 00 04 00"))
        .unwrap();
    match conn.poll_event() {
        Some(Event::Done {
            response: Response::Result(result),
            ..
        }) => {
            assert_eq!(result.code, ResultCode::INVALID_CREDENTIALS)
        }
        other => panic!("expected Done, got {other:?}"),
    }
    conn.delete("cn=x", &[]).unwrap();
}
