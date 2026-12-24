// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The stubs of the calls that the secure channel and the PAC check make, written out by hand from the IDL of
//! MS-NRPC in the NDR of C706 §14.

use truenas_netlogon::ndr::Malformed;
use truenas_netlogon::nrpc::{self, Authenticated, Validated};
use truenas_testkit::hex;

const SERVER: &str = "\\\\DC1";
const COMPUTER: &str = "MEMBER";

/// MS-NRPC 3.5.4.4.1 and C706 §14.3.4 and §14.3.12.3: the unique PrimaryName behind its referent id, the
/// reference ComputerName without one, each a conformant and varying string with its NUL, and the challenge,
/// whose 8 bytes align to 1. The answer is the server's challenge and the status.
#[test]
fn nrpc_3_5_4_4_1_req_challenge() {
    let stub = nrpc::req_challenge(SERVER, COMPUTER, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let expected = hex("
        00 00 02 00
        06 00 00 00 00 00 00 00 06 00 00 00 5c 00 5c 00 44 00 43 00 31 00 00 00
        07 00 00 00 00 00 00 00 07 00 00 00 4d 00 45 00 4d 00 42 00 45 00 52 00 00 00
        01 02 03 04 05 06 07 08");
    assert_eq!(stub, expected);

    let answer = hex("11 12 13 14 15 16 17 18 22 00 00 c0");
    assert_eq!(
        nrpc::req_challenge_answer(&answer),
        Ok(([0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18], 0xc000_0022))
    );
    assert!(nrpc::req_challenge_answer(&answer[..11]).is_err());
    let mut longer = answer.clone();
    longer.push(0);
    assert_eq!(
        nrpc::req_challenge_answer(&longer),
        Err(Malformed("bytes after the stub's last parameter"))
    );
}

/// MS-NRPC 3.5.4.4.2 and 2.2.1.3.13: the account, the 2-byte WorkstationSecureChannel and its padding before
/// ComputerName, the credential, the padding before the 4-byte NegotiateFlags, and the options of AES, secure
/// RPC and generic pass-through (3.1.4.2 W, Y and K). An account whose name ends two bytes past a 4-byte
/// boundary holds the enumeration to its 2 bytes (C706 §14.2.5). The answer is the server's credential, the
/// options it took, the account's RID and the status.
#[test]
fn nrpc_3_5_4_4_2_authenticate3() {
    assert_eq!(nrpc::MEMBER_FLAGS, 0x4100_0400);
    let stub = nrpc::authenticate3(
        SERVER,
        "MEMBER$",
        COMPUTER,
        &[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28],
        nrpc::MEMBER_FLAGS,
    );
    let expected = hex("
        00 00 02 00
        06 00 00 00 00 00 00 00 06 00 00 00 5c 00 5c 00 44 00 43 00 31 00 00 00
        08 00 00 00 00 00 00 00 08 00 00 00 4d 00 45 00 4d 00 42 00 45 00 52 00 24 00 00 00
        02 00 00 00
        07 00 00 00 00 00 00 00 07 00 00 00 4d 00 45 00 4d 00 42 00 45 00 52 00 00 00
        21 22 23 24 25 26 27 28 00 00
        00 04 00 41");
    assert_eq!(stub, expected);
    let short = nrpc::authenticate3(
        SERVER,
        "M$",
        "M",
        &[0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28],
        nrpc::MEMBER_FLAGS,
    );
    let expected = hex("
        00 00 02 00
        06 00 00 00 00 00 00 00 06 00 00 00 5c 00 5c 00 44 00 43 00 31 00 00 00
        03 00 00 00 00 00 00 00 03 00 00 00 4d 00 24 00 00 00
        02 00
        02 00 00 00 00 00 00 00 02 00 00 00 4d 00 00 00
        21 22 23 24 25 26 27 28
        00 04 00 41");
    assert_eq!(short, expected);

    let answer = hex("31 32 33 34 35 36 37 38 00 04 00 41 52 04 00 00 00 00 00 00");
    assert_eq!(
        nrpc::authenticate3_answer(&answer),
        Ok(Authenticated {
            credential: [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38],
            flags: 0x4100_0400,
            rid: 1106,
            status: 0,
        })
    );
    assert!(nrpc::authenticate3_answer(&answer[..19]).is_err());
}

/// MS-NRPC 3.5.4.5.1, 2.2.1.4.6, 2.2.1.4.2 and 2.2.1.4.15, and C706 §14.3.8 and §14.3.12.3:
/// NetrLogonSamLogonEx at NetlogonGenericInformation. The level comes once as LogonLevel and again as the
/// discriminant of the union, whose arm is a unique pointer to NETLOGON_GENERIC_INFO. The structure's
/// RPC_UNICODE_STRINGs (MS-DTYP 2.3.10) give their lengths in bytes, an empty one with a null buffer, and the
/// buffers and LogonData follow the structure in order. ValidationLevel asks for
/// NetlogonValidationGenericInfo2, and ExtraFlags is 0.
#[test]
fn nrpc_3_5_4_5_1_sam_logon_generic() {
    let stub = nrpc::sam_logon_generic(
        SERVER,
        COMPUTER,
        "EXAMPLE",
        "Kerberos",
        &[0xaa, 0xbb, 0xcc, 0xdd, 0xee],
    );
    let expected = hex("
        00 00 02 00
        06 00 00 00 00 00 00 00 06 00 00 00 5c 00 5c 00 44 00 43 00 31 00 00 00
        04 00 02 00
        07 00 00 00 00 00 00 00 07 00 00 00 4d 00 45 00 4d 00 42 00 45 00 52 00 00 00
        04 00
        04 00 00 00 08 00 02 00
        0e 00 0e 00 0c 00 02 00
        00 00 00 00
        00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00
        00 00 00 00 00 00 00 00
        10 00 10 00 10 00 02 00
        05 00 00 00
        14 00 02 00
        07 00 00 00 00 00 00 00 07 00 00 00 45 00 58 00 41 00 4d 00 50 00 4c 00 45 00 00 00
        08 00 00 00 00 00 00 00 08 00 00 00 4b 00 65 00 72 00 62 00 65 00 72 00 6f 00 73 00
        05 00 00 00 aa bb cc dd ee 00
        05 00
        00 00 00 00");
    assert_eq!(stub, expected);
}

/// MS-NRPC 3.5.4.5.1, 2.2.1.4.14 and 2.2.1.4.8, NETLOGON_VALIDATION_GENERIC_INFO2: the union's discriminant,
/// the unique pointer to the validation, its length and the unique pointer to its data, then Authoritative,
/// ExtraFlags and the status. A failed check has a null validation.
#[test]
fn nrpc_3_5_4_5_1_sam_logon_generic_answer() {
    let answer = hex("
        05 00 00 00 00 00 02 00
        03 00 00 00 04 00 02 00
        03 00 00 00 01 02 03
        01
        00 00 00 00
        00 00 00 00");
    assert_eq!(
        nrpc::sam_logon_generic_answer(&answer),
        Ok(Validated {
            data: vec![1, 2, 3],
            authoritative: true,
            status: 0,
        })
    );

    let refused = hex("05 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 6d 00 00 c0");
    assert_eq!(
        nrpc::sam_logon_generic_answer(&refused),
        Ok(Validated {
            data: Vec::new(),
            authoritative: true,
            status: 0xc000_006d,
        })
    );

    let mut other_level = refused.clone();
    other_level[0] = 0x06;
    assert_eq!(
        nrpc::sam_logon_generic_answer(&other_level),
        Err(Malformed("a validation of another level"))
    );
    let mut other_length = answer.clone();
    other_length[8] = 0x02;
    assert_eq!(
        nrpc::sam_logon_generic_answer(&other_length),
        Err(Malformed("validation data of another length than it gives"))
    );
}

/// MS-NRPC 2.2.1.3.1: the negotiate request that names the NetBIOS domain (A) and then the NetBIOS computer
/// (B), each an OEM string with its NUL, and the negotiate response, whose MessageType is 1 and which is at
/// least 12 bytes long (3.3.4.1.4).
#[test]
fn nrpc_2_2_1_3_1_nl_auth_message() {
    assert_eq!(
        nrpc::negotiate("EXAMPLE", COMPUTER),
        hex("00 00 00 00 03 00 00 00 45 58 41 4d 50 4c 45 00 4d 45 4d 42 45 52 00")
    );
    assert!(nrpc::negotiated(&hex("01 00 00 00 00 00 00 00 00 00 6c 00")));
    assert!(!nrpc::negotiated(&hex("00 00 00 00 00 00 00 00")));
    assert!(!nrpc::negotiated(&hex("01 00 00")));
    assert!(!nrpc::negotiated(&hex("01 00 00 00 00 00 00 00 00 00 6c")));
}

/// MS-NRPC 3.1.4.1, step 7: a server refuses a client challenge none of whose first five bytes is unique
/// among them, so a client sends only a challenge that has such a byte. The last three bytes have no part in
/// it.
#[test]
fn nrpc_3_1_4_1_a_challenge_with_a_unique_byte() {
    for (challenge, usable) in [
        ([1, 2, 3, 4, 5, 6, 7, 8], true),
        ([7, 7, 7, 7, 8, 0, 0, 0], true),
        ([7, 7, 8, 8, 9, 9, 9, 9], true),
        ([7, 7, 7, 7, 7, 1, 2, 3], false),
        ([7, 7, 8, 8, 7, 1, 2, 3], false),
        ([8, 7, 8, 7, 8, 1, 2, 3], false),
    ] {
        assert_eq!(nrpc::usable_challenge(&challenge), usable, "{challenge:?}");
    }
}

/// MS-APDS 2.2.4.1: MessageType 3, ChecksumLength, the KDC signature's SignatureType and SignatureLength,
/// then the server signature followed by the KDC signature.
#[test]
fn apds_2_2_4_1_kerb_verify_pac_request() {
    let mut expected = hex("03 00 00 00 10 00 00 00 10 00 00 00 0c 00 00 00");
    expected.extend([0x11; 16]);
    expected.extend([0x22; 12]);
    assert_eq!(nrpc::verify_pac(&[0x11; 16], 16, &[0x22; 12]), expected);
}
