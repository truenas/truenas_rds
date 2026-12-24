// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! RFC 1035 §4 and RFC 2782.

use std::net::{Ipv4Addr, Ipv6Addr};
use truenas_testkit::xorshift;

use truenas_dns::message::{self, CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA, TYPE_SRV};
use truenas_dns::{Data, Dnssec, Error, Question, Record, Soa, Srv};

const NAME: &str = "_ldap._tcp.dc._msdcs.example.test";

/// RFC 1035 §3.1.
const NAME_BYTES: &[u8] = b"\x05_ldap\x04_tcp\x02dc\x06_msdcs\x07example\x04test\x00";

/// RFC 1035 §4.1.2.
const SRV_IN: [u8; 4] = [0x00, 0x21, 0x00, 0x01];
const A_IN: [u8; 4] = [0x00, 0x01, 0x00, 0x01];

/// RFC 1035 §4.1.1 and §2.3.4.
const HEADER_LEN: usize = 12;
const LONGEST_LABEL: usize = 63;
const LONGEST_NAME: usize = 255;

/// RFC 1035 §4.1.1.
const FLAGS_HIGH: usize = 2;
const QR: u8 = 0x80;
const TC: u8 = 0x02;

const FIRST_ANSWER: usize = 51;
const A_RECORD: usize = 99;
const AAAA_RECORD: usize = 115;

/// RFC 1035 §4.1.3.
const DATA_LENGTH: usize = 10;

const SEED: u32 = 0x2545_f491;
const ROUNDS: usize = 2000;
const CHANGES: usize = 4;

/// RFC 6891 §6.1.2.
const OPT: [u8; 11] = [0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0];

/// RFC 1035 §4.1.1 and §4.1.2.
#[test]
fn query_layout() {
    let mut expected = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1];
    expected.extend_from_slice(NAME_BYTES);
    expected.extend_from_slice(&SRV_IN);
    expected.extend_from_slice(&OPT);
    assert_eq!(message::query(0x1234, NAME, TYPE_SRV).unwrap(), expected);
    let dotted = format!("{NAME}.");
    assert_eq!(message::query(0x1234, &dotted, TYPE_SRV).unwrap(), expected);
}

/// RFC 4035 §3.2.3 and §3.2.2 and RFC 3225 §3.
#[test]
fn dnssec_bits_of_a_query() {
    let layout = |flags_low: u8, ttl_flags: u8| {
        let mut expected = vec![0x12, 0x34, 0x01, flags_low, 0, 1, 0, 0, 0, 0, 0, 1];
        expected.extend_from_slice(NAME_BYTES);
        expected.extend_from_slice(&SRV_IN);
        expected.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, ttl_flags, 0, 0, 0]);
        expected
    };
    let ask = |dnssec| message::query_with(0x1234, NAME, TYPE_SRV, dnssec).unwrap();
    let dnssec_ok = Dnssec {
        dnssec_ok: true,
        ..Dnssec::default()
    };
    let trust_ad = Dnssec {
        trust_ad: true,
        ..Dnssec::default()
    };
    let checking_disabled = Dnssec {
        checking_disabled: true,
        ..Dnssec::default()
    };
    assert_eq!(ask(Dnssec::default()), layout(0x00, 0x00));
    assert_eq!(ask(dnssec_ok), layout(0x00, 0x80));
    assert_eq!(ask(trust_ad), layout(0x20, 0x00));
    assert_eq!(ask(checking_disabled), layout(0x10, 0x00));
}

/// RFC 1035 §4.1.1 and RFC 6891 §6.2.2.
#[test]
fn query_without_opt() {
    let mut expected = vec![0x12, 0x34, 0x01, 0x20, 0, 1, 0, 0, 0, 0, 0, 0];
    expected.extend_from_slice(NAME_BYTES);
    expected.extend_from_slice(&SRV_IN);
    let trust = Dnssec {
        trust_ad: true,
        ..Dnssec::default()
    };
    assert_eq!(
        message::query_plain(0x1234, NAME, TYPE_SRV, trust).unwrap(),
        expected
    );
}

/// RFC 1035 §4.1.1 and RFC 4035 §3.2.
#[test]
fn header_bits_of_a_reply() {
    let response = message::parse(&reply()).unwrap();
    assert_eq!(response.opcode, message::OPCODE_QUERY);
    assert!(!response.authentic_data && !response.checking_disabled);
    let mut bytes = reply();
    bytes[FLAGS_HIGH] |= 2 << 3;
    bytes[FLAGS_HIGH + 1] |= 0x20 | 0x10;
    let response = message::parse(&bytes).unwrap();
    assert_eq!(response.opcode, 2);
    assert!(response.authentic_data && response.checking_disabled);
}

/// RFC 1035 §2.3.4.
#[test]
fn names_refused() {
    let long_label = "a".repeat(LONGEST_LABEL + 1);
    let long_name = vec!["a".repeat(LONGEST_LABEL); 4].join(".");
    for (name, why) in [
        ("", "an empty name"),
        (".", "an empty name"),
        ("a..b", "an empty label"),
        (long_label.as_str(), "a label of more than 63 bytes"),
        (long_name.as_str(), "a name of more than 255 bytes"),
        ("a b.test", "a label that is not printable ASCII"),
        ("caf\u{e9}.test", "a label that is not printable ASCII"),
    ] {
        match message::query(1, name, TYPE_A) {
            Err(Error::Name(refused)) => assert_eq!(refused, why, "{name:?}"),
            other => panic!("{name:?}: {other:?}"),
        }
    }
    let longest = [vec!["a".repeat(LONGEST_LABEL); 3], vec!["a".repeat(61)]]
        .concat()
        .join(".");
    assert_eq!(
        message::query(1, &longest, TYPE_A).unwrap().len(),
        HEADER_LEN + LONGEST_NAME + A_IN.len() + OPT.len()
    );
}

/// RFC 1035 §4.1.4.
fn reply() -> Vec<u8> {
    let mut bytes = vec![
        // The header. QR, AA, RD and RA are set and the code is 0. One
        // question, two answers and two additional records.
        0x12, 0x34, 0x85, 0x80, 0, 1, 0, 2, 0, 0, 0, 2,
    ];
    // The question's name is at 12, and `example.test` within it at 33.
    bytes.extend_from_slice(NAME_BYTES);
    bytes.extend_from_slice(&SRV_IN);
    // At 51, the first answer. Its owner points to 12. Then type, class,
    // a TTL of 600 and 12 bytes of data: priority 0, weight 100, port 389
    // and the target `dc1`, which starts at 69, and then a pointer to 33.
    bytes.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x02, 0x58, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x64, 0x01,
        0x85, 0x03, b'd', b'c', b'1', 0xc0, 0x21,
    ]);
    // At 75, the second answer: priority 10, weight 0, port 389, `dc2`.
    bytes.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x02, 0x58, 0x00, 0x0c, 0x00, 0x0a, 0x00, 0x00, 0x01,
        0x85, 0x03, b'd', b'c', b'2', 0xc0, 0x21,
    ]);
    // At 99, an A record for the name at 69, `dc1.example.test`, with a
    // TTL of 3600: 192.0.2.10.
    bytes.extend_from_slice(&[
        0xc0, 0x45, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 192, 0, 2, 10,
    ]);
    // At 115, an AAAA record for the same name: 2001:db8::a.
    bytes.extend_from_slice(&[
        0xc0, 0x45, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x10, 0x20, 0x01, 0x0d, 0xb8, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a,
    ]);
    assert_eq!(bytes.len(), 143);
    bytes
}

/// RFC 1035 §4.1 and RFC 2782.
#[test]
fn reply_layout() {
    let response = message::parse(&reply()).unwrap();
    assert_eq!(response.id, 0x1234);
    assert!(!response.truncated);
    assert_eq!(response.rcode, RCODE_NOERROR);
    assert_eq!(
        response.question,
        Some(Question {
            name: NAME.into(),
            qtype: TYPE_SRV,
            qclass: CLASS_IN,
        })
    );
    let srv = |priority, weight, target: &str| Record {
        name: NAME.into(),
        class: CLASS_IN,
        ttl: 600,
        data: Data::Srv(Srv {
            priority,
            weight,
            port: 389,
            target: target.into(),
        }),
    };
    assert_eq!(
        response.answers,
        [srv(0, 100, "dc1.example.test"), srv(10, 0, "dc2.example.test")]
    );
    let address = |data| Record {
        name: "dc1.example.test".into(),
        class: CLASS_IN,
        ttl: 3600,
        data,
    };
    assert_eq!(
        response.additional,
        [
            address(Data::A(Ipv4Addr::new(192, 0, 2, 10))),
            address(Data::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xa))),
        ]
    );
}

/// RFC 1035 §4.1.1.
#[test]
fn truncated_and_missing() {
    let mut cut = reply();
    cut[FLAGS_HIGH] |= TC;
    cut.truncate(FIRST_ANSWER + DATA_LENGTH);
    let response = message::parse(&cut).unwrap();
    assert!(response.truncated);
    assert_eq!(response.question.unwrap().name, NAME);
    assert!(response.answers.is_empty() && response.additional.is_empty());

    let mut missing = vec![0x12, 0x34, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
    missing.extend_from_slice(NAME_BYTES);
    missing.extend_from_slice(&SRV_IN);
    let response = message::parse(&missing).unwrap();
    assert_eq!(response.rcode, RCODE_NXDOMAIN);
    assert!(response.answers.is_empty());
}

/// RFC 1035.
#[test]
fn refusals() {
    let malformed = |bytes: &[u8], why: &str| match message::parse(bytes) {
        Err(Error::Malformed(refused)) => assert_eq!(refused, why),
        other => panic!("{why}: {other:?}"),
    };
    let mut query = reply();
    query[FLAGS_HIGH] &= !QR;
    malformed(&query, "a query, not a response");
    let mut two = reply();
    two[5] = 2;
    malformed(&two, "a reply of more than one question");

    let header = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
    let with_name = |name: &[u8]| -> Vec<u8> {
        let mut bytes = header.to_vec();
        bytes.extend_from_slice(name);
        bytes.extend_from_slice(&A_IN);
        bytes
    };
    malformed(&with_name(&[0xc0, 0x0c]), "a pointer that does not point back");
    malformed(&with_name(&[0xc0, 0x20]), "a pointer that does not point back");
    malformed(&with_name(&[0x40, 0x00]), "a label of an unknown type");
    malformed(&with_name(b"\x03a.b\x00"), "a label not of printable ASCII");
    malformed(&with_name(b"\x03a\x00b\x00"), "a label not of printable ASCII");
    let mut cut = header.to_vec();
    cut.extend_from_slice(b"\x05ab");
    malformed(&cut, "a label cut short");

    let mut long = Vec::new();
    for _ in 0..5 {
        long.push(LONGEST_LABEL as u8);
        long.extend_from_slice(&[b'a'; LONGEST_LABEL]);
    }
    long.push(0);
    malformed(&with_name(&long), "a name of more than 255 bytes");

    let mut bytes = reply();
    bytes[A_RECORD + DATA_LENGTH + 1] = 5;
    bytes.insert(AAAA_RECORD, 0);
    malformed(&bytes, "an A record not of 4 bytes");
    let mut bytes = reply();
    bytes[FIRST_ANSWER + DATA_LENGTH + 1] = 0x0b;
    malformed(&bytes, "record data of the wrong length");
}

/// RFC 1035 §4.1.1, §4.1.3 and §3.4.1 and RFC 3596 §2.2: a reply that holds a changed byte of its ID, of a
/// TTL or of an address still parses, whatever the byte. The reply has an ID of 2 bytes, four TTLs of 4 bytes
/// and addresses of 4 and 16 bytes.
#[test]
fn nothing_panics() {
    let reply = reply();
    let values = [0x00, 0x3f, 0x40, 0x80, 0xc0, 0xc1, 0xff];
    let mut parsed = 0usize;
    for end in 0..reply.len() {
        let _ = message::parse(&reply[..end]);
    }
    for at in 0..reply.len() {
        for value in values {
            let mut bytes = reply.clone();
            bytes[at] = value;
            parsed += usize::from(message::parse(&bytes).is_ok());
        }
    }
    let mut state = SEED;
    for _ in 0..ROUNDS {
        let mut bytes = reply.clone();
        for _ in 0..CHANGES {
            let random = xorshift(&mut state);
            let at = random as usize % bytes.len();
            bytes[at] = random.to_be_bytes()[0];
        }
        parsed += usize::from(message::parse(&bytes).is_ok());
    }
    let floor = (2 + 4 * 4 + 4 + 16) * values.len();
    assert!(parsed >= floor, "{parsed} parsed, fewer than {floor}");
}

/// RFC 1035 §3.2.2 and §3.2.4 and RFC 3596 §2.1 and RFC 2782 and RFC 1035 §4.1.1 and §4.2.
#[test]
fn numbers() {
    assert_eq!((TYPE_A, TYPE_AAAA, TYPE_SRV, CLASS_IN), (1, 28, 33, 1));
    assert_eq!((RCODE_NOERROR, RCODE_NXDOMAIN), (0, 3));
    assert_eq!(truenas_dns::PORT, 53);
}

/// RFC 1035 §3.3.13 and §4.1.4.
fn soa_reply(data_length: u8, extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        // The header: QR, AA, RD and RA, one question and one answer.
        0x12, 0x34, 0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
    ];
    // At 12, the question: `example.test`, TYPE SOA, CLASS IN.
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&[0x00, 0x06, 0x00, 0x01]);
    // At 30, the answer: its owner points to 12, then TYPE SOA, CLASS IN, a TTL of 3600 and the length.
    bytes.extend_from_slice(&[
        0xc0,
        0x0c,
        0x00,
        0x06,
        0x00,
        0x01,
        0x00,
        0x00,
        0x0e,
        0x10,
        0x00,
        data_length,
    ]);
    // MNAME `ns1` and a pointer to 12, then RNAME `hostmaster` and a pointer to 12.
    bytes.extend_from_slice(b"\x03ns1\xc0\x0c\x0ahostmaster\xc0\x0c");
    // SERIAL 2026122301, REFRESH 900, RETRY 600, EXPIRE 86400, MINIMUM 3600.
    bytes.extend_from_slice(&[
        0x78, 0xc4, 0x2c, 0x3d, 0x00, 0x00, 0x03, 0x84, 0x00, 0x00, 0x02, 0x58, 0x00, 0x01, 0x51, 0x80, 0x00,
        0x00, 0x0e, 0x10,
    ]);
    bytes.extend_from_slice(extra);
    bytes
}

/// RFC 1035 §3.3.13.
#[test]
fn an_soa_record() {
    let response = message::parse(&soa_reply(39, &[])).unwrap();
    assert_eq!(
        response.answers,
        [Record {
            name: "example.test".into(),
            class: CLASS_IN,
            ttl: 3600,
            data: Data::Soa(Soa {
                mname: "ns1.example.test".into(),
                rname: "hostmaster.example.test".into(),
                serial: 2_026_122_301,
                refresh: 900,
                retry: 600,
                expire: 86_400,
                minimum: 3600,
            }),
        }]
    );
    assert!(message::parse(&soa_reply(40, &[0])).is_err());
    let mut short = soa_reply(38, &[]);
    short.pop();
    assert!(message::parse(&short).is_err());
}

/// RFC 1035 §8 and §5.1, with the mailbox of §8's example.
#[test]
fn the_mailbox_of_an_soa_record() {
    let reply = |local: &[u8]| {
        let mut bytes = vec![
            // The header: QR, AA, RD and RA, one question and one answer.
            0x12, 0x34, 0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0,
        ];
        // At 12, the question: `ISI.EDU`, TYPE SOA, CLASS IN.
        bytes.extend_from_slice(b"\x03ISI\x03EDU\x00\x00\x06\x00\x01");
        // The answer: its owner points to 12, then TYPE SOA, CLASS IN, a TTL of 3600 and the length.
        bytes.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00]);
        bytes.push((6 + 1 + local.len() + 2 + 20) as u8);
        // MNAME `ns1` and a pointer to 12, then RNAME, its local part as one label and a pointer to 12.
        bytes.extend_from_slice(b"\x03ns1\xc0\x0c");
        bytes.push(local.len() as u8);
        bytes.extend_from_slice(local);
        bytes.extend_from_slice(&[0xc0, 0x0c]);
        // SERIAL 1, REFRESH 2, RETRY 3, EXPIRE 4, MINIMUM 5.
        bytes.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5]);
        message::parse(&bytes).unwrap().answers
    };
    let soa = |rname: &str| Record {
        name: "ISI.EDU".into(),
        class: CLASS_IN,
        ttl: 3600,
        data: Data::Soa(Soa {
            mname: "ns1.ISI.EDU".into(),
            rname: rname.into(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }),
    };
    assert_eq!(reply(b"Action.domains"), [soa(r"Action\.domains.ISI.EDU")]);
    assert_eq!(reply(b"a\\ b"), [soa(r"a\\\032b.ISI.EDU")]);
}

/// RFC 2308 §3 and RFC 1035 §8.
#[test]
fn a_negative_answer_whose_zone_has_a_dotted_mailbox() {
    let mut bytes = vec![
        // The header: QR, AA, RD and RA, the code NXDOMAIN, one question and one authority record.
        0x12, 0x34, 0x85, 0x83, 0, 1, 0, 0, 0, 1, 0, 0,
    ];
    // At 12, the question: `missing.ISI.EDU`, TYPE A, CLASS IN, with `ISI.EDU` at 20.
    bytes.extend_from_slice(b"\x07missing\x03ISI\x03EDU\x00\x00\x01\x00\x01");
    // The zone's SOA: its owner points to 20, then TYPE SOA, CLASS IN, a TTL of 3600 and 43 bytes of data.
    bytes.extend_from_slice(&[
        0xc0, 0x14, 0x00, 0x06, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 43,
    ]);
    // MNAME `ns1` and a pointer to 20, then RNAME `Action.domains` as one label and a pointer to 20.
    bytes.extend_from_slice(b"\x03ns1\xc0\x14\x0eAction.domains\xc0\x14");
    // SERIAL 1, REFRESH 2, RETRY 3, EXPIRE 4, MINIMUM 5.
    bytes.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5]);
    let response = message::parse(&bytes).unwrap();
    assert_eq!(response.rcode, RCODE_NXDOMAIN);
    assert_eq!(response.question.unwrap().name, "missing.ISI.EDU");
    assert!(response.answers.is_empty() && response.additional.is_empty());
}

/// RFC 1035 §3.3.12.
#[test]
fn a_ptr_record() {
    let mut bytes = vec![0x12, 0x34, 0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    // At 12, the question: `example.test`, TYPE PTR, CLASS IN.
    bytes.extend_from_slice(b"\x07example\x04test\x00");
    bytes.extend_from_slice(&[0x00, 0x0c, 0x00, 0x01]);
    // The answer: its owner points to 12, TYPE PTR, CLASS IN, a TTL of 60, then `dc1` and a pointer to 12.
    bytes.extend_from_slice(&[
        0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x06,
    ]);
    bytes.extend_from_slice(b"\x03dc1\xc0\x0c");
    let response = message::parse(&bytes).unwrap();
    assert_eq!(response.answers[0].data, Data::Ptr("dc1.example.test".into()));
    let last = bytes.len() - 7;
    bytes[last] = 0x05;
    assert!(message::parse(&bytes).is_err());
}
