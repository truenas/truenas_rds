// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! X.690.

use truenas_ipa::getkeytab::{OID, Reply, Request, Salt};

const PRINCIPAL: &str = "host/a.example.test@EXAMPLE.TEST";

#[test]
fn the_operation_is_named() {
    assert_eq!(OID, "2.16.840.1.113730.3.8.10.5");
}

#[test]
fn new_keys_of_two_enctypes() {
    let request = Request::NewKeys {
        principal: PRINCIPAL,
        enctypes: &[18, 17],
        password: None,
    };
    // [0] { SEQUENCE { [0] { OCTET STRING principal }
    //                  [1] { SEQUENCE { INTEGER 18, INTEGER 17 } } } }
    let mut expected = vec![0xa0, 0x30, 0x30, 0x2e, 0xa0, 0x22, 0x04, 0x20];
    expected.extend_from_slice(PRINCIPAL.as_bytes());
    expected.extend_from_slice(&[0xa1, 0x08, 0x30, 0x06, 0x02, 0x01, 0x12, 0x02, 0x01, 0x11]);
    assert_eq!(request.encode(), expected);
}

#[test]
fn new_keys_from_a_password() {
    let request = Request::NewKeys {
        principal: PRINCIPAL,
        enctypes: &[18, 17],
        password: Some("secret"),
    };
    let mut expected = vec![0xa0, 0x3a, 0x30, 0x38, 0xa0, 0x22, 0x04, 0x20];
    expected.extend_from_slice(PRINCIPAL.as_bytes());
    expected.extend_from_slice(&[0xa1, 0x08, 0x30, 0x06, 0x02, 0x01, 0x12, 0x02, 0x01, 0x11]);
    expected.extend_from_slice(&[0xa2, 0x08, 0x04, 0x06]);
    expected.extend_from_slice(b"secret");
    assert_eq!(request.encode(), expected);
}

#[test]
fn new_keys_of_the_servers_choice() {
    let request = Request::NewKeys {
        principal: PRINCIPAL,
        enctypes: &[],
        password: None,
    };
    let mut expected = vec![0xa0, 0x2a, 0x30, 0x28, 0xa0, 0x22, 0x04, 0x20];
    expected.extend_from_slice(PRINCIPAL.as_bytes());
    expected.extend_from_slice(&[0xa1, 0x02, 0x30, 0x00]);
    assert_eq!(request.encode(), expected);
}

#[test]
fn current_keys() {
    let request = Request::CurrentKeys { principal: PRINCIPAL };
    let mut expected = vec![0xa1, 0x26, 0x30, 0x24, 0xa0, 0x22, 0x04, 0x20];
    expected.extend_from_slice(PRINCIPAL.as_bytes());
    assert_eq!(request.encode(), expected);
}

#[test]
fn integers_keep_their_sign() {
    let request = Request::NewKeys {
        principal: "h/a.b@C",
        enctypes: &[128, -1, 256, -129, 0],
        password: None,
    };
    let mut expected = vec![0xa0, 0x23, 0x30, 0x21, 0xa0, 0x09, 0x04, 0x07];
    expected.extend_from_slice(b"h/a.b@C");
    expected.extend_from_slice(&[
        0xa1, 0x14, 0x30, 0x12, // the list
        0x02, 0x02, 0x00, 0x80, // 128
        0x02, 0x01, 0xff, // -1
        0x02, 0x02, 0x01, 0x00, // 256
        0x02, 0x02, 0xff, 0x7f, // -129
        0x02, 0x01, 0x00, // 0
    ]);
    assert_eq!(request.encode(), expected);
}

#[test]
fn long_lengths() {
    let principal = format!("host/{}@EXAMPLE.TEST", "a".repeat(182));
    assert_eq!(principal.len(), 200);
    let request = Request::NewKeys {
        principal: &principal,
        enctypes: &[],
        password: None,
    };
    let mut expected = vec![0xa0, 0x81, 0xd5, 0x30, 0x81, 0xd2, 0xa0, 0x81, 0xcb];
    expected.extend_from_slice(&[0x04, 0x81, 0xc8]);
    expected.extend_from_slice(principal.as_bytes());
    expected.extend_from_slice(&[0xa1, 0x02, 0x30, 0x00]);
    assert_eq!(request.encode(), expected);
}

#[test]
fn a_password_is_not_shown() {
    let request = Request::NewKeys {
        principal: PRINCIPAL,
        enctypes: &[18],
        password: Some("the password"),
    };
    let shown = format!("{request:?}");
    assert!(!shown.contains("the password"), "{shown}");
    assert!(shown.contains(PRINCIPAL), "{shown}");
}

const SALT: &[u8] = b"EXAMPLE.TESThosta.example.test";

fn reply() -> Vec<u8> {
    let mut bytes = vec![
        0xa2, 0x81, 0x80, // reply [2], 128 bytes
        0x30, 0x7e, // GKReply
        0x02, 0x01, 0x02, // newkvno 2
        0x30, 0x79, // keys
        0x30, 0x58, // KrbKey
        0xa0, 0x2b, 0x30, 0x29, // key [0], TypeValuePair
        0xa0, 0x03, 0x02, 0x01, 0x12, // type [0] 18
        0xa1, 0x22, 0x04, 0x20, // value [1]
    ];
    bytes.extend(1..=32u8);
    bytes.extend_from_slice(&[
        0xa1, 0x29, 0x30, 0x27, // salt [1], TypeValuePair
        0xa0, 0x03, 0x02, 0x01, 0x00, // type [0] 0
        0xa1, 0x20, 0x04, 0x1e, // value [1]
    ]);
    bytes.extend_from_slice(SALT);
    bytes.extend_from_slice(&[
        0x30, 0x1d, // KrbKey
        0xa0, 0x1b, 0x30, 0x19, // key [0], TypeValuePair
        0xa0, 0x03, 0x02, 0x01, 0x17, // type [0] 23
        0xa1, 0x12, 0x04, 0x10, // value [1]
    ]);
    bytes.extend(0xa0..=0xafu8);
    bytes
}

#[test]
fn a_reply_reads_as_written() {
    let bytes = reply();
    assert_eq!(bytes.len(), 131);
    let reply = Reply::decode(&bytes).unwrap();
    assert_eq!(reply.vno, 2);
    assert_eq!(reply.keys.len(), 2);

    let aes = &reply.keys[0];
    assert_eq!(aes.key.enctype, 18);
    assert_eq!(aes.key.contents, (1..=32u8).collect::<Vec<_>>());
    assert_eq!(
        aes.salt,
        Some(Salt {
            kind: 0,
            value: SALT.to_vec(),
        })
    );
    assert_eq!(aes.s2kparams, None);

    let rc4 = &reply.keys[1];
    assert_eq!(rc4.key.enctype, 23);
    assert_eq!(rc4.key.contents, (0xa0..=0xafu8).collect::<Vec<_>>());
    assert_eq!(rc4.salt, None);
}

#[test]
fn string_to_key_parameters() {
    let bytes = [
        0xa2, 0x20, 0x30, 0x1e, // reply [2], GKReply
        0x02, 0x01, 0x07, // newkvno 7
        0x30, 0x19, 0x30, 0x17, // keys, KrbKey
        0xa0, 0x0d, 0x30, 0x0b, // key [0], TypeValuePair
        0xa0, 0x03, 0x02, 0x01, 0x11, // type [0] 17
        0xa1, 0x04, 0x04, 0x02, 0xaa, 0xbb, // value [1]: 2 bytes
        0xa2, 0x06, 0x04, 0x04, 0x00, 0x00, 0x10, 0x00, // s2kparams [2]
    ];
    let reply = Reply::decode(&bytes).unwrap();
    assert_eq!(reply.vno, 7);
    let [key] = &reply.keys[..] else {
        panic!("{reply:?}");
    };
    assert_eq!(key.key.enctype, 17);
    assert_eq!(key.key.contents, [0xaa, 0xbb]);
    assert_eq!(key.salt, None);
    assert_eq!(key.s2kparams, Some(vec![0x00, 0x00, 0x10, 0x00]));
}

#[test]
fn a_reply_of_no_keys() {
    let reply = Reply::decode(&[0xa2, 0x07, 0x30, 0x05, 0x02, 0x01, 0x01, 0x30, 0x00]).unwrap();
    assert_eq!(reply.vno, 1);
    assert!(reply.keys.is_empty());
}

#[test]
fn a_key_is_not_shown() {
    let reply = Reply::decode(&reply()).unwrap();
    let shown = format!("{reply:?}");
    let key: String = (1..=32u8).map(|b| format!("{b}, ")).collect();
    assert!(!shown.contains(key.trim_end_matches(", ")), "{shown}");
}

#[test]
fn refusals() {
    let request = Request::CurrentKeys { principal: PRINCIPAL }.encode();
    assert!(Reply::decode(&request).is_err());

    let mut trailing = reply();
    trailing.push(0x00);
    assert!(Reply::decode(&trailing).is_err());

    let mut past = reply();
    past[2] = 0x81;
    assert!(Reply::decode(&past).is_err());

    let indefinite = [0xa2, 0x80, 0x30, 0x80, 0x00, 0x00, 0x00, 0x00];
    assert!(Reply::decode(&indefinite).is_err());

    let wide = [
        0xa2, 0x0b, 0x30, 0x09, 0x02, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00,
    ];
    assert!(Reply::decode(&wide).is_err());

    assert!(Reply::decode(&[]).is_err());
}

#[test]
fn nothing_panics() {
    let whole = reply();
    for end in 0..whole.len() {
        assert!(Reply::decode(&whole[..end]).is_err(), "prefix of {end}");
    }
    for at in 0..whole.len() {
        let mut bytes = whole.clone();
        for value in 0..=255u8 {
            bytes[at] = value;
            let _ = Reply::decode(&bytes);
        }
    }
    let mut state = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..20_000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let len = (state >> 56) as usize;
        let bytes: Vec<u8> = (0..len)
            .map(|i| (state.rotate_left(i as u32 * 7) >> 32) as u8)
            .collect();
        let _ = Reply::decode(&bytes);
        let mut framed = vec![0xa2, 0x81, len as u8];
        framed.extend_from_slice(&bytes);
        let _ = Reply::decode(&framed);
    }
}
