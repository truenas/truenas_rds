// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! RFC 2136 §2 and RFC 2930 §2 and RFC 8945 §4 and RFC 3645 §3.1.1.

use std::net::Ipv4Addr;

use truenas_dns::update::{
    Change, GSS_TSIG, Prerequisite, Tkey, Tsig, answer, mac_input, message, signed, tkey_query,
};
use truenas_dns::{Data, Error, Soa};

const ZONE: &[u8] = &[
    7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0,
];
const HOST: &[u8] = &[
    1, b'a', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 4, b't', b'e', b's', b't', 0,
];
const KEY: &[u8] = &[2, b'k', b'1', 0];

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// RFC 2136 §2.2 and §2.3 and §2.4.
#[test]
fn prerequisites() {
    let host = "a.example.test".to_owned();
    let built = message(
        0x1234,
        "example.test.",
        &[
            Prerequisite::RrsetExists {
                name: host.clone(),
                rtype: 1,
            },
            Prerequisite::RrsetDoesNotExist {
                name: host.clone(),
                rtype: 28,
            },
            Prerequisite::NameInUse(host.clone()),
            Prerequisite::NameNotInUse(host),
        ],
        &[],
    )
    .unwrap();
    let expected = concat(&[
        // ID, then QR 0 and Opcode 5.
        &[0x12, 0x34, 0x28, 0x00],
        // ZOCOUNT 1, PRCOUNT 4, UPCOUNT 0, ADCOUNT 0.
        &[0, 1, 0, 4, 0, 0, 0, 0],
        // ZNAME, ZTYPE SOA, ZCLASS IN.
        ZONE,
        &[0, 6, 0, 1],
        // RRset exists: TYPE A, CLASS ANY, TTL 0, RDLENGTH 0.
        HOST,
        &[0, 1, 0, 0xff, 0, 0, 0, 0, 0, 0],
        // RRset does not exist: TYPE AAAA, CLASS NONE.
        HOST,
        &[0, 28, 0, 0xfe, 0, 0, 0, 0, 0, 0],
        // Name is in use: TYPE ANY, CLASS ANY.
        HOST,
        &[0, 0xff, 0, 0xff, 0, 0, 0, 0, 0, 0],
        // Name is not in use: TYPE ANY, CLASS NONE.
        HOST,
        &[0, 0xff, 0, 0xfe, 0, 0, 0, 0, 0, 0],
    ]);
    assert_eq!(built, expected);
}

/// RFC 2136 §2.5.
#[test]
fn changes() {
    let host = "a.example.test".to_owned();
    let built = message(
        0x1234,
        "example.test",
        &[],
        &[
            Change::Add {
                name: host.clone(),
                ttl: 3600,
                data: Data::A(Ipv4Addr::new(192, 0, 2, 1)),
            },
            Change::DeleteRrset {
                name: host.clone(),
                rtype: 28,
            },
            Change::DeleteName(host.clone()),
            Change::Delete {
                name: host,
                data: Data::A(Ipv4Addr::new(192, 0, 2, 2)),
            },
        ],
    )
    .unwrap();
    let expected = concat(&[
        &[0x12, 0x34, 0x28, 0x00],
        // ZOCOUNT 1, PRCOUNT 0, UPCOUNT 4, ADCOUNT 0.
        &[0, 1, 0, 0, 0, 4, 0, 0],
        ZONE,
        &[0, 6, 0, 1],
        // Add: TYPE A, CLASS IN, TTL 3600, RDLENGTH 4, 192.0.2.1.
        HOST,
        &[0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4, 192, 0, 2, 1],
        // Delete an RRset: TYPE AAAA, CLASS ANY, TTL 0, RDLENGTH 0.
        HOST,
        &[0, 28, 0, 0xff, 0, 0, 0, 0, 0, 0],
        // Delete all RRsets: TYPE ANY, CLASS ANY.
        HOST,
        &[0, 0xff, 0, 0xff, 0, 0, 0, 0, 0, 0],
        // Delete an RR: TYPE A, CLASS NONE, TTL 0, RDLENGTH 4, 192.0.2.2.
        HOST,
        &[0, 1, 0, 0xfe, 0, 0, 0, 0, 0, 4, 192, 0, 2, 2],
    ]);
    assert_eq!(built, expected);
}

/// RFC 2136 §2.5.1 and RFC 1035 §3.3.12.
#[test]
fn record_data_of_names() {
    let built = message(
        1,
        "example.test",
        &[],
        &[Change::Add {
            name: "a.example.test".to_owned(),
            ttl: 60,
            data: Data::Ptr("example.test".to_owned()),
        }],
    )
    .unwrap();
    let expected = concat(&[
        &[0, 1, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0],
        ZONE,
        &[0, 6, 0, 1],
        // TYPE PTR, CLASS IN, TTL 60, RDLENGTH 14, then the name uncompressed.
        HOST,
        &[0, 12, 0, 1, 0, 0, 0, 60, 0, 14],
        ZONE,
    ]);
    assert_eq!(built, expected);
}

/// RFC 2136 §2.5.1 and RFC 1035 §3.3.13, §5.1 and §8.
#[test]
fn record_data_of_an_soa() {
    let built = |rname: &str| {
        let soa = Soa {
            mname: "example.test".to_owned(),
            rname: rname.to_owned(),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        };
        let add = Change::Add {
            name: "example.test".to_owned(),
            ttl: 60,
            data: Data::Soa(soa),
        };
        message(1, "example.test", &[], &[add])
    };
    let expected = |rdlength: u8, local: &[u8]| {
        concat(&[
            &[0, 1, 0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0],
            ZONE,
            &[0, 6, 0, 1],
            // TYPE SOA, CLASS IN, TTL 60, RDLENGTH, then MNAME.
            ZONE,
            &[0, 6, 0, 1, 0, 0, 0, 60, 0, rdlength],
            ZONE,
            // RNAME, its local part as one label.
            local,
            ZONE,
            // SERIAL 1, REFRESH 2, RETRY 3, EXPIRE 4, MINIMUM 5.
            &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5],
        ])
    };
    assert_eq!(
        built(r"Action\.domains.example.test").unwrap(),
        expected(63, b"\x0eAction.domains")
    );
    assert_eq!(
        built(r"a\\\032b.example.test.").unwrap(),
        expected(53, b"\x04a\\ b")
    );
    for (rname, why) in [
        (r"a\", "a backslash that quotes nothing"),
        (r"\12.example.test", "an escape of fewer than three digits"),
        (r"\256.example.test", "an escape of more than 255"),
        ("a b.example.test", "a label that is not printable ASCII"),
        ("a..example.test", "an empty label"),
        (".", "an empty name"),
    ] {
        match built(rname) {
            Err(Error::Name(refused)) => assert_eq!(refused, why, "{rname:?}"),
            other => panic!("{rname:?}: {other:?}"),
        }
    }
}

fn tkey() -> Tkey {
    Tkey {
        algorithm: GSS_TSIG.to_owned(),
        inception: 1_600_000_000,
        expiration: 1_600_086_400,
        mode: 3,
        error: 0,
        key: b"abc".to_vec(),
        other: Vec::new(),
    }
}

const TKEY_DATA: &[u8] = &[
    // Algorithm, gss-tsig.
    8, b'g', b's', b's', b'-', b't', b's', b'i', b'g', 0,
    // Inception 1600000000, Expiration 1600086400.
    0x5f, 0x5e, 0x10, 0x00, 0x5f, 0x5f, 0x61, 0x80,
    // Mode 3, Error 0, Key Size 3, Key Data, Other Size 0.
    0, 3, 0, 0, 0, 3, b'a', b'b', b'c', 0, 0,
];

/// RFC 3645 §3.1.2 and RFC 2930 §2.
#[test]
fn a_tkey_query() {
    let built = tkey_query(0xbeef, "k1", &tkey()).unwrap();
    let expected = concat(&[
        // ID, flags 0, QDCOUNT 1, ANCOUNT 0, NSCOUNT 0, ARCOUNT 1.
        &[0xbe, 0xef, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1],
        // QNAME, QTYPE TKEY, QCLASS ANY.
        KEY,
        &[0, 0xf9, 0, 0xff],
        // NAME, TYPE TKEY, CLASS ANY, TTL 0, RDLENGTH 29.
        KEY,
        &[0, 0xf9, 0, 0xff, 0, 0, 0, 0, 0, 29],
        TKEY_DATA,
    ]);
    assert_eq!(built, expected);
}

/// RFC 2930 §2.
#[test]
fn tkey_data() {
    assert_eq!(Tkey::decode(TKEY_DATA).unwrap(), tkey());
    assert!(Tkey::decode(&TKEY_DATA[..TKEY_DATA.len() - 1]).is_err());
    assert!(Tkey::decode(&[TKEY_DATA, &[0]].concat()).is_err());
}

fn tsig(mac: &[u8]) -> Tsig {
    Tsig {
        algorithm: GSS_TSIG.to_owned(),
        time_signed: 1_600_000_000,
        fudge: 300,
        mac: mac.to_vec(),
        original_id: 0x1234,
        error: 0,
        other: Vec::new(),
    }
}

const VARIABLES: &[u8] = &[
    // NAME k1, CLASS ANY, TTL 0.
    2, b'k', b'1', 0, 0, 0xff, 0, 0, 0, 0, // Algorithm Name gss-tsig.
    8, b'g', b's', b's', b'-', b't', b's', b'i', b'g', 0,
    // Time Signed 1600000000, Fudge 300, Error 0, Other Len 0.
    0, 0, 0x5f, 0x5e, 0x10, 0x00, 0x01, 0x2c, 0, 0, 0, 0,
];

/// RFC 8945 §4.3.
#[test]
fn what_a_mac_covers() {
    let message = [0x12, 0x34, 0x28, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
    let request = mac_input(&message, "K1", &tsig(&[]), None).unwrap();
    assert_eq!(request, concat(&[&message, VARIABLES]));
    let response = mac_input(&message, "k1.", &tsig(&[]), Some(&[0xaa, 0xbb])).unwrap();
    // The request's MAC Size and MAC.
    assert_eq!(response, concat(&[&[0, 2, 0xaa, 0xbb], &message, VARIABLES]));
}

const TSIG_RECORD: &[u8] = &[
    // NAME k1, TYPE TSIG, CLASS ANY, TTL 0, RDLENGTH 28.
    2, b'k', b'1', 0, 0, 0xfa, 0, 0xff, 0, 0, 0, 0, 0, 28, // Algorithm Name gss-tsig.
    8, b'g', b's', b's', b'-', b't', b's', b'i', b'g', 0, // Time Signed 1600000000, Fudge 300.
    0, 0, 0x5f, 0x5e, 0x10, 0x00, 0x01, 0x2c, // MAC Size 2, MAC, Original ID, Error 0, Other Len 0.
    0, 2, 0xaa, 0xbb, 0x12, 0x34, 0, 0, 0, 0,
];

/// RFC 8945 §4.2.
#[test]
fn a_signed_message() {
    let unsigned = concat(&[
        &[0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 0],
        ZONE,
        &[0, 6, 0, 1],
    ]);
    let built = signed(&unsigned, "K1", &tsig(&[0xaa, 0xbb])).unwrap();
    let expected = concat(&[
        // ARCOUNT 1.
        &[0x12, 0x34, 0x28, 0x00, 0, 1, 0, 0, 0, 0, 0, 1],
        ZONE,
        &[0, 6, 0, 1],
        TSIG_RECORD,
    ]);
    assert_eq!(built, expected);
    assert_eq!(Tsig::decode(&TSIG_RECORD[14..]).unwrap(), tsig(&[0xaa, 0xbb]));
}

/// RFC 8945 §4.3.2 and §5.2.
#[test]
fn a_signed_response() {
    let response = concat(&[
        // ID 0x9999, QR 1, Opcode 5, RCODE 0, ZOCOUNT 1, ARCOUNT 1.
        &[0x99, 0x99, 0xa8, 0x00, 0, 1, 0, 0, 0, 0, 0, 1],
        ZONE,
        &[0, 6, 0, 1],
        TSIG_RECORD,
    ]);
    let read = answer(&response).unwrap();
    assert_eq!((read.id, read.opcode, read.rcode), (0x9999, 5, 0));
    let split = read.signed.unwrap();
    assert_eq!(split.key_name, "k1");
    assert_eq!(split.tsig, tsig(&[0xaa, 0xbb]));
    let expected = concat(&[
        // Original ID, ARCOUNT 0.
        &[0x12, 0x34, 0xa8, 0x00, 0, 1, 0, 0, 0, 0, 0, 0],
        ZONE,
        &[0, 6, 0, 1],
    ]);
    assert_eq!(split.message, expected);

    let unsigned = concat(&[
        &[0x99, 0x99, 0xa8, 0x00, 0, 1, 0, 0, 0, 0, 0, 0],
        ZONE,
        &[0, 6, 0, 1],
    ]);
    assert_eq!(answer(&unsigned).unwrap().signed, None);

    let mut query = response.clone();
    query[2] = 0x28;
    assert!(answer(&query).is_err());

    let a_record: &[u8] = &[1, b'a', 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 192, 0, 2, 1];
    let not_last = concat(&[
        &[0x99, 0x99, 0xa8, 0x00, 0, 1, 0, 0, 0, 0, 0, 2],
        ZONE,
        &[0, 6, 0, 1],
        TSIG_RECORD,
        a_record,
    ]);
    assert!(answer(&not_last).is_err());

    let trailing = concat(&[&response, &[0]]);
    assert!(answer(&trailing).is_err());
}

/// RFC 8945 §4.2.
#[test]
fn a_time_of_more_than_48_bits() {
    let mut late = tsig(&[]);
    late.time_signed = 1 << 48;
    assert!(signed(&[0; 12], "k1", &late).is_err());
    assert!(mac_input(&[0; 12], "k1", &late, None).is_err());
}

fn copied() -> Vec<u8> {
    concat(&[
        // ID 0x9999, QR 1, Opcode 5, RCODE 8, ZOCOUNT 1, PRCOUNT 1, UPCOUNT 1, ADCOUNT 1.
        &[0x99, 0x99, 0xa8, 0x08, 0, 1, 0, 1, 0, 1, 0, 1],
        ZONE,
        &[0, 6, 0, 1],
        // RRset exists: TYPE A, CLASS ANY, TTL 0, RDLENGTH 0.
        HOST,
        &[0, 1, 0, 0xff, 0, 0, 0, 0, 0, 0],
        // Delete an RRset: TYPE A, CLASS ANY, TTL 0, RDLENGTH 0.
        HOST,
        &[0, 1, 0, 0xff, 0, 0, 0, 0, 0, 0],
        TSIG_RECORD,
    ])
}

/// RFC 2136 §3.8, under which an answer may copy the sections of the update.
#[test]
fn an_answer_that_copies_the_update() {
    let read = answer(&copied()).unwrap();
    assert_eq!((read.id, read.opcode, read.rcode), (0x9999, 5, 8));
    let split = read.signed.unwrap();
    assert_eq!(split.tsig, tsig(&[0xaa, 0xbb]));
    let expected = concat(&[
        // Original ID, ADCOUNT 0.
        &[0x12, 0x34, 0xa8, 0x08, 0, 1, 0, 1, 0, 1, 0, 0],
        ZONE,
        &[0, 6, 0, 1],
        HOST,
        &[0, 1, 0, 0xff, 0, 0, 0, 0, 0, 0],
        HOST,
        &[0, 1, 0, 0xff, 0, 0, 0, 0, 0, 0],
    ]);
    assert_eq!(split.message, expected);
}

/// RFC 8945 §5.2.3.
#[test]
fn the_time_of_a_signature() {
    let signature = tsig(&[]);
    for (now, near) in [
        (1_600_000_000, true),
        (1_600_000_300, true),
        (1_599_999_700, true),
        (1_600_000_301, false),
        (1_599_999_699, false),
    ] {
        assert_eq!(signature.signed_near(now), near, "{now}");
    }
}

/// RFC 8945 §5.2 and RFC 2930 §2: every cut and every change of one byte of a signed answer and of its
/// records' data reads as a value or an error.
#[test]
fn every_cut_and_change() {
    let whole = copied();
    for end in 0..whole.len() {
        assert!(answer(&whole[..end]).is_err(), "cut at {end}");
    }
    let mut read = 0;
    for at in 0..whole.len() {
        let mut bytes = whole.clone();
        for value in 0..=u8::MAX {
            bytes[at] = value;
            if answer(&bytes).is_ok() {
                read += 1;
            }
        }
    }
    assert!(read > whole.len() * 64, "{read} answers read");
    let tsig_data = &TSIG_RECORD[14..];
    let mut decoded = 0;
    for (data, decode) in [
        (
            TKEY_DATA,
            (|bytes: &[u8]| Tkey::decode(bytes).is_ok()) as fn(&[u8]) -> bool,
        ),
        (tsig_data, |bytes: &[u8]| Tsig::decode(bytes).is_ok()),
    ] {
        for end in 0..data.len() {
            assert!(!decode(&data[..end]), "cut at {end}");
        }
        for at in 0..data.len() {
            let mut bytes = data.to_vec();
            for value in 0..=u8::MAX {
                bytes[at] = value;
                if decode(&bytes) {
                    decoded += 1;
                }
            }
        }
    }
    assert!(
        decoded > (TKEY_DATA.len() + tsig_data.len()) * 64,
        "{decoded} records decoded"
    );
}
