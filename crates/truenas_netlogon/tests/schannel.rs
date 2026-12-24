// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! MS-NRPC 3.1.4 and 3.3.4.2, with the values of MS-NRPC §4.2, §4.3 and §4.3.1.

mod provider;

use truenas_netlogon::schannel::{Error, Header, Role, Sealer, TOKEN_LEN, credential, nt_hash, session_key};
use truenas_testkit::hex;

const SESSION_KEY: &str = "0c b6 94 88 05 f7 97 bf 2a 82 80 79 73 b8 95 37";
const CONFOUNDER: &str = "71 7f 50 76 c5 90 2b cd";
const CLEARTEXT: &str = "
    30 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 30 00 00 00 00 00 00 00 5c 00 5c 00 57 00 49
    00 4e 00 2d 00 45 00 55 00 34 00 55 00 47 00 38 00 37 00 48 00 32 00 49 00 56 00 2e 00 32 00
    33 00 30 00 36 00 66 00 65 00 76 00 32 00 2e 00 6e 00 74 00 74 00 65 00 73 00 74 00 2e 00 6d
    00 69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00 2e 00 63 00 6f 00 6d 00 00 00 00 00 02 00
    00 00 00 00 10 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00 57 00 49
    00 4e 00 2d 00 44 00 31 00 49 00 54 00 42 00 46 00 4d 00 34 00 41 00 38 00 55 00 00 00 85 bb
    15 11 fd 09 78 6d 3b 61 b0 64 00 00 00 00 00 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00
    00 00 00 00 00 00 00";
const SEALED: &str = "
    c9 30 c9 a0 79 d9 5c 78 be a6 a3 15 09 08 c1 1f 4b 68 e4 12 19 bc b9 16 80 ea d2 87 da 21 1e
    ec 66 bc 27 df 2b c9 a0 f4 ec f2 5c 88 62 4e 49 3c 59 cd ec 6b c7 b0 8b ed 84 b9 7c 33 13 8a
    e3 c8 37 7c b3 27 f3 ea 60 76 da 91 c5 d2 3d bf 1b 2f 40 66 a4 55 33 27 16 b7 b6 4f 2e c9 a9
    44 70 2d 20 a8 50 35 de 3b 23 1a 52 16 b7 a6 c9 10 2b d1 7c 7d 6a b1 b3 79 44 5e b5 a5 27 6e
    36 0d 3b ce f9 3b 53 59 d3 6b 00 06 b0 c1 0b c2 fe c7 37 77 81 6a 38 3a 46 14 49 4b 7b 18 bc
    34 cd 54 47 68 1e b4 8f 81 32 a0 a0 8a 50 d7 52 82 6c ff 06 8c 76 95 9d 49 76 75 57 e5 03 d5
    09 fa 3c 18 b0 86 0a 22 a7 e2 ba e5 0e 81 2c 5d 71 c3 1f 9f 1d fd 14 33 33 b3 04 3f 6b f9 06
    e5 d9 12 07 f1 d9 88";
/// SignatureAlgorithm, SealAlgorithm, Pad, Flags, the encrypted sequence number, the checksum and the
/// encrypted confounder.
const TOKEN: &str = "
    13 00 1a 00 ff ff 00 00 b3 7c 1f 0e c8 64 68 f0 86 76 1f 2f 86 f4 f4 c1 63 2d 1f 54 7d 2c f6 ff";
const PDU_HEADER: &str = "05 00 00 03 10 00 00 00 38 01 38 00 0c 00 00 00 d4 00 00 00 01 00 15 00";
const SEC_TRAILER: &str = "44 06 0c 00 03 00 00 00";
const HEADER_SIGNED_TOKEN: &str = "
    13 00 1a 00 ff ff 00 00 5d 69 95 0d fd e4 5a e9 f0 92 ae 5c 3c 55 aa cd 63 2d 1f 54 7d 2c f6 ff";

fn key() -> [u8; 16] {
    hex(SESSION_KEY).try_into().unwrap()
}

fn confounder() -> [u8; 8] {
    hex(CONFOUNDER).try_into().unwrap()
}

/// MS-NRPC §4.3: a client's token and its sealed message under AES, which end with the 24 reserved bytes.
#[test]
fn nrpc_4_3_a_clients_sealed_message() {
    let mut message = hex(CLEARTEXT);
    let mut client = Sealer::new(key(), Role::Client);
    let token = client.seal(confounder(), &mut message, None).unwrap();
    assert_eq!(token[..32], hex(TOKEN)[..]);
    assert_eq!(token[32..], [0; TOKEN_LEN - 32]);
    assert_eq!(message, hex(SEALED));
}

/// MS-NRPC §4.3.1: header signing puts the PDU header and the sec_trailer in the checksum, which changes the
/// checksum and the encrypted sequence number and leaves the sealed message as it was.
#[test]
fn nrpc_4_3_1_with_the_header_signed() {
    let (pdu, trailer) = (hex(PDU_HEADER), hex(SEC_TRAILER));
    let header = Header {
        pdu: &pdu,
        trailer: &trailer,
    };
    let mut message = hex(CLEARTEXT);
    let mut client = Sealer::new(key(), Role::Client);
    let token = client.seal(confounder(), &mut message, Some(header)).unwrap();
    assert_eq!(token[..32], hex(HEADER_SIGNED_TOKEN)[..]);
    assert_eq!(message, hex(SEALED));
    let mut server = Sealer::new(key(), Role::Server);
    let mut sealed = hex(SEALED);
    assert_eq!(
        server.unseal(&token, &mut sealed.clone(), None),
        Err(Error::Checksum)
    );
    server.unseal(&token, &mut sealed, Some(header)).unwrap();
    assert_eq!(sealed, hex(CLEARTEXT));
}

/// MS-NRPC 3.3.4.2.2: the server unseals §4.3's message, then refuses the same token again, since its
/// sequence number is past, and refuses a message that was changed, a client's own token, and another seal.
#[test]
fn nrpc_3_3_4_2_2_a_server_unseals_and_checks() {
    let mut token = hex(TOKEN);
    token.resize(TOKEN_LEN, 0);
    let mut server = Sealer::new(key(), Role::Server);
    let mut message = hex(SEALED);
    server.unseal(&token, &mut message, None).unwrap();
    assert_eq!(message, hex(CLEARTEXT));
    assert_eq!(
        server.unseal(&token, &mut hex(SEALED), None),
        Err(Error::Sequence)
    );
    let mut changed = hex(SEALED);
    changed[40] ^= 1;
    assert_eq!(
        Sealer::new(key(), Role::Server).unseal(&token, &mut changed, None),
        Err(Error::Checksum)
    );
    assert_eq!(changed, {
        let mut sealed = hex(SEALED);
        sealed[40] ^= 1;
        sealed
    });
    assert_eq!(
        Sealer::new(key(), Role::Client).unseal(&token, &mut hex(SEALED), None),
        Err(Error::Sequence)
    );
    let mut other = token.clone();
    other[2] = 0x7a;
    assert!(matches!(
        Sealer::new(key(), Role::Server).unseal(&other, &mut hex(SEALED), None),
        Err(Error::Malformed(_))
    ));
}

/// MS-NRPC 3.3.4.2.1 to 3.3.4.2.4: each end keeps one sequence number, which each message that it seals or
/// checks advances. A client's request is number 0 with the high bit set, the server's answer is number 1
/// without it, and the client's next request is number 2. An answer numbered as the request it answers is
/// refused.
#[test]
fn nrpc_3_3_4_2_one_sequence_number_at_each_end() {
    let mut client = Sealer::new(key(), Role::Client);
    let mut server = Sealer::new(key(), Role::Server);
    for round in 0..3u8 {
        let mut request = vec![round; 40];
        let token = client.seal([round; 8], &mut request, None).unwrap();
        assert_ne!(request, vec![round; 40]);
        server.unseal(&token, &mut request, None).unwrap();
        assert_eq!(request, vec![round; 40]);
        let mut answer = vec![!round; 24];
        let token = server.seal([!round; 8], &mut answer, None).unwrap();
        client.unseal(&token, &mut answer, None).unwrap();
        assert_eq!(answer, vec![!round; 24]);
    }

    let mut client = Sealer::new(key(), Role::Client);
    client.seal([0; 8], &mut [0; 40], None).unwrap();
    let mut answer = vec![1; 24];
    let token = Sealer::new(key(), Role::Server)
        .seal([0; 8], &mut answer, None)
        .unwrap();
    assert_eq!(client.unseal(&token, &mut answer, None), Err(Error::Sequence));
}

/// MS-NRPC 3.1.4.3.1, with the challenges and the NT hash of MS-NRPC §4.2, whose session key is the strong
/// key of MD5. The AES key here is the formula of 3.1.4.3.1 as Python's `hashlib` computes it.
#[test]
fn nrpc_3_1_4_3_1_the_aes_session_key() {
    let nt_hash: [u8; 16] = hex("31 a5 90 17 0a 35 1f d5 11 48 b2 a1 0a f2 c3 05")
        .try_into()
        .unwrap();
    let client: [u8; 8] = hex("3a 03 90 a4 6d 0c 3d 4f").try_into().unwrap();
    let server: [u8; 8] = hex("0c 4c 13 d1 60 41 c8 60").try_into().unwrap();
    assert_eq!(
        session_key(&nt_hash, &client, &server).unwrap()[..],
        hex("fd c7 81 5f db db b1 a6 a0 8d 0f da 74 9e db 18")[..]
    );
}

/// MS-NRPC 3.1.4.4.1: a credential is AES-128 CFB8 under the session key with an IV of zeros, here as
/// OpenSSL's `enc` command computes it.
#[test]
fn nrpc_3_1_4_4_1_a_credential() {
    assert_eq!(
        credential(&key(), b"01234567").unwrap()[..],
        hex("ca 36 cd cd e5 4c 1c ec")[..]
    );
}

/// MS-NRPC §4.2 and §4.2.2: the OWF of §4.2's machine password, and MD4 of `test` in UTF-16, which MS-NRPC
/// gives as the session key of §4.3.
#[test]
fn nrpc_4_2_the_nt_hash() {
    let password = hex("
        2e 00 2f 00 2c 00 6e 00 4c 00 3e 00 4f 00 4c 00 5a 00 36 00 73 00 74 00 5e 00 58 00 4b 00 65 00
        4d 00 25 00 2e 00 49 00 2d 00 74 00 45 00 60 00 57 00 56 00 6a 00 43 00 5b 00 30 00 36 00 3f 00
        5d 00 3a 00 51 00 76 00 5f 00 54 00 6e 00 55 00 6f 00 3a 00 3a 00 42 00 77 00 2c 00 67 00 60 00
        76 00 23 00 4a 00 4d 00 36 00 4d 00 71 00 53 00 50 00 75 00 55 00 28 00 6e 00 71 00 34 00 3e 00
        79 00 6a 00 5b 00 64 00 5c 00 2b 00 56 00 70 00 52 00 5f 00 79 00 78 00 75 00 63 00 21 00 67 00
        30 00 54 00 36 00 35 00 76 00 7a 00 57 00 41 00 42 00 5f 00 42 00 22 00 69 00 3c 00 3c 00 53 00
        2b 00 34 00 27 00 5e 00 3a 00 21 00 2c 00 3b 00 25 00 47 00 73 00 2d 00 28 00 22 00 3a 00 20 00
        6d 00 3e 00 21 00 43 00 4c 00 66 00 6e 00 4e 00");
    let units: Vec<u16> = password
        .chunks(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let password = String::from_utf16(&units).unwrap();
    assert_eq!(
        nt_hash(&password).unwrap()[..],
        hex("31 a5 90 17 0a 35 1f d5 11 48 b2 a1 0a f2 c3 05")[..]
    );
    assert_eq!(nt_hash("test").unwrap(), key());
}

/// MS-NRPC 3.4.5.3.2 and 3.1.4.4.1: the data of a generic logon under the session key, AES-128 in CFB8 mode
/// with an IV of zeros as `openssl enc -aes-128-cfb8` computes it. Its first 8 bytes are the credential of
/// the same input.
#[test]
fn nrpc_3_4_5_3_2_data_under_the_session_key() {
    let sealer = Sealer::new(key(), Role::Client);
    let mut data = *b"0123456789";
    sealer.encrypt(&mut data).unwrap();
    assert_eq!(data[..], hex("ca 36 cd cd e5 4c 1c ec bc 4b")[..]);
}

/// MS-NRPC 3.3.4.2.1: a seal that fails leaves the message and the end's sequence number as they were, so the
/// next message carries the number that the peer expects. The test runs again in a child whose OpenSSL has
/// the null provider alone.
#[test]
fn nrpc_3_3_4_2_1_a_seal_that_fails() {
    if !provider::in_child("nrpc_3_3_4_2_1_a_seal_that_fails") {
        return;
    }
    let mut client = Sealer::new(key(), Role::Client);
    let mut message = *b"message";
    let sealed = client.seal(confounder(), &mut message, None);
    assert!(matches!(sealed, Err(Error::Crypto(_))), "{sealed:?}");
    assert_eq!(&message, b"message");
    assert_eq!(format!("{client:?}"), "Sealer { role: Client, sequence: 0, .. }");
}
