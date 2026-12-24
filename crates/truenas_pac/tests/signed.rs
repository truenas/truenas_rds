// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! What a server checks of a PAC before it verifies the server signature.

mod common;

use common::{client_info, pac};
use truenas_pac::{SignatureType, Signed};

/// [MS-PAC] 3.2, ClientId 0x01C66A650ED94900, which is 2006-04-28 01:42:50 UTC.
const LZHU_AUTH_TIME: u32 = 1_146_188_570;

/// [MS-PAC] 3.2, the client information of the example.
#[rustfmt::skip]
const LZHU: [u8; 18] = [
    // ClientId.
    0x00, 0x49, 0xd9, 0x0e, 0x65, 0x6a, 0xc6, 0x01,
    // NameLength, then "lzhu".
    0x08, 0x00, 0x6c, 0x00, 0x7a, 0x00, 0x68, 0x00, 0x75, 0x00,
];

/// [MS-PAC] 3.3, the server signature of the example.
#[rustfmt::skip]
const SERVER: [u8; 20] = [
    // SignatureType, KERB_CHECKSUM_HMAC_MD5.
    0x76, 0xff, 0xff, 0xff,
    // Signature.
    0x41, 0xed, 0xce, 0x9a, 0x34, 0x81, 0x5d, 0x3a, 0xef, 0x7b, 0xc9, 0x88, 0x74, 0x80, 0x5d, 0x25,
];

/// [MS-PAC] 2.8, a signature of `kind` whose bytes are all `fill`.
fn signature(kind: u32, size: usize, fill: u8) -> Vec<u8> {
    let mut out = kind.to_le_bytes().to_vec();
    out.resize(4 + size, fill);
    out
}

/// [MS-DTYP] 2.3.3, a FILETIME of `seconds` since 1970.
fn filetime(seconds: u32) -> u64 {
    (u64::from(seconds) + 11_644_473_600) * 10_000_000
}

fn example() -> Vec<u8> {
    pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, SERVER.to_vec()),
        (0x7, signature(0xffff_ff76, 16, 0xaa)),
    ])
}

/// [MS-PAC] 2.8.4, 3.2 and 3.3, the examples' buffers, with both Signature fields zeroed in what the server
/// signature covers.
#[test]
fn the_examples_of_ms_pac() {
    let signed = Signed::check(&example(), "lzhu", LZHU_AUTH_TIME).unwrap();
    assert_eq!(signed.signature_type(), SignatureType::HmacMd5);
    assert_eq!(signed.signature(), &SERVER[4..]);
    let covered = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, signature(0xffff_ff76, 16, 0)),
        (0x7, signature(0xffff_ff76, 16, 0)),
    ]);
    assert_eq!(signed.covered(), covered);
}

/// [MS-PAC] 2.8, RFC 4757 section 4, RFC 3962 section 7, RFC 8009 section 7 and RFC 6803 section 9, each
/// type with its checksum type, the enctype of its key and its length.
#[test]
fn the_types_of_a_signature() {
    let types = [
        (0xffff_ff76, SignatureType::HmacMd5, -138, 23, 16),
        (15, SignatureType::HmacSha1Aes128, 15, 17, 12),
        (16, SignatureType::HmacSha1Aes256, 16, 18, 12),
        (19, SignatureType::HmacSha256Aes128, 19, 19, 16),
        (20, SignatureType::HmacSha384Aes256, 20, 20, 24),
        (17, SignatureType::CmacCamellia128, 17, 25, 16),
        (18, SignatureType::CmacCamellia256, 18, 26, 16),
    ];
    for (wire, kind, checksum, enctype, size) in types {
        assert_eq!(
            (kind.checksum_type(), kind.enctype(), kind.size()),
            (checksum, enctype, size)
        );
        let bytes = pac(&[
            (0xA, LZHU.to_vec()),
            (0x6, signature(wire, size, 0x11)),
            (0x7, signature(wire, size, 0x22)),
        ]);
        let signed = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap();
        assert_eq!(signed.signature_type(), kind);
        assert_eq!(signed.signature(), vec![0x11; size]);
        for wrong in [size - 1, size + 1, size + 2] {
            let bytes = pac(&[
                (0xA, LZHU.to_vec()),
                (0x6, signature(wire, wrong, 0x11)),
                (0x7, signature(wire, size, 0x22)),
            ]);
            let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap_err();
            assert_eq!(
                error.what(),
                "a signature whose length is not its type's",
                "{wire} {wrong}"
            );
        }
    }
    // RFC 3961 section 6.1, CRC32 and RSA-MD5, which take no key.
    for unkeyed in [1, 7] {
        let bytes = pac(&[
            (0xA, LZHU.to_vec()),
            (0x6, signature(unkeyed, 16, 0x11)),
            (0x7, signature(0xffff_ff76, 16, 0x22)),
        ]);
        let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap_err();
        assert_eq!(error.what(), "a signature of an unknown type");
    }
    let short = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, vec![0x76, 0xff, 0xff]),
        (0x7, signature(0xffff_ff76, 16, 0x22)),
    ]);
    let error = Signed::check(&short, "lzhu", LZHU_AUTH_TIME).unwrap_err();
    assert_eq!(error.what(), "a signature shorter than its type");
}

/// [MS-PAC] 2.8 and 2.8.5, a KDC signature made under the KDC's own key, of the cmac-camellia256 of RFC
/// 6803 section 9 or of a type this crate does not name, with the RODCIdentifier that only it carries, all
/// zeroed after its SignatureType. The signature that [MS-APDS] 2.2.4.1 sends to the DC leaves the
/// RODCIdentifier out, and a signature of a named type is of that type's length or two bytes longer.
#[test]
fn the_kdc_signature_is_of_the_kdc_s_own_type() {
    let mut kdc = signature(18, 16, 0xaa);
    kdc.extend([0x34, 0x12]);
    let bytes = pac(&[(0xA, LZHU.to_vec()), (0x6, SERVER.to_vec()), (0x7, kdc)]);
    let signed = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap();
    let covered = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, signature(0xffff_ff76, 16, 0)),
        (0x7, signature(18, 18, 0)),
    ]);
    assert_eq!(signed.covered(), covered);
    assert_eq!(signed.kdc_signature_type(), 18);
    assert_eq!(signed.kdc_signature(), [0xaa; 16]);

    let unnamed = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, SERVER.to_vec()),
        (0x7, signature(0x7777, 5, 0xaa)),
    ]);
    let signed = Signed::check(&unnamed, "lzhu", LZHU_AUTH_TIME).unwrap();
    assert_eq!(signed.kdc_signature_type(), 0x7777);
    assert_eq!(signed.kdc_signature(), [0xaa; 5]);

    for wrong in [11, 13, 15] {
        let bytes = pac(&[
            (0xA, LZHU.to_vec()),
            (0x6, SERVER.to_vec()),
            (0x7, signature(16, wrong, 0xaa)),
        ]);
        let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap_err();
        assert_eq!(
            error.what(),
            "a KDC signature whose length is not its type's",
            "{wrong}"
        );
    }

    let short = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, SERVER.to_vec()),
        (0x7, vec![0x12, 0, 0]),
    ]);
    let error = Signed::check(&short, "lzhu", LZHU_AUTH_TIME).unwrap_err();
    assert_eq!(error.what(), "a signature shorter than its type");

    let mut server = SERVER.to_vec();
    server.extend([0x34, 0x12]);
    let bytes = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, server),
        (0x7, signature(0xffff_ff76, 16, 0xaa)),
    ]);
    let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap_err();
    assert_eq!(error.what(), "a signature whose length is not its type's");
}

/// [MS-PAC] 2.4, the buffers that a PAC of a ticket holds once each.
#[test]
fn one_of_each_buffer_that_a_server_checks() {
    let kdc = || signature(0xffff_ff76, 16, 0xaa);
    let cases = [
        (
            pac(&[(0xA, LZHU.to_vec()), (0x7, kdc())]),
            "a PAC without a server signature",
        ),
        (
            pac(&[(0xA, LZHU.to_vec()), (0x6, SERVER.to_vec())]),
            "a PAC without a KDC signature",
        ),
        (
            pac(&[(0x6, SERVER.to_vec()), (0x7, kdc())]),
            "a PAC without a client information",
        ),
        (
            pac(&[
                (0xA, LZHU.to_vec()),
                (0x6, SERVER.to_vec()),
                (0x7, kdc()),
                (0x6, SERVER.to_vec()),
            ]),
            "a second server signature",
        ),
        (
            pac(&[
                (0xA, LZHU.to_vec()),
                (0x6, SERVER.to_vec()),
                (0x7, kdc()),
                (0x7, kdc()),
            ]),
            "a second KDC signature",
        ),
        (
            pac(&[
                (0xA, LZHU.to_vec()),
                (0x6, SERVER.to_vec()),
                (0x7, kdc()),
                (0xA, LZHU.to_vec()),
            ]),
            "a second client information",
        ),
    ];
    for (bytes, what) in cases {
        let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap_err();
        assert_eq!(error.what(), what);
    }
}

/// [MS-PAC] 2.3 and 2.4, a buffer whose offset falls inside another, and an empty buffer, which overlaps
/// nothing.
#[test]
fn buffers_that_overlap_are_refused() {
    let mut bytes = example();
    // The Offset of the third buffer, the KDC signature, set to the Offset of the second plus eight.
    let second = u64::from_le_bytes(bytes[8 + 16 + 8..8 + 32].try_into().unwrap());
    bytes[8 + 32 + 8..8 + 48].copy_from_slice(&(second + 8).to_le_bytes());
    let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME).unwrap_err();
    assert_eq!(error.what(), "buffers that overlap");

    let mut empty = pac(&[
        (0xA, LZHU.to_vec()),
        (0x6, SERVER.to_vec()),
        (0x7, signature(0xffff_ff76, 16, 0xaa)),
        (0x99, Vec::new()),
    ]);
    // The Offset of the fourth buffer set to the Offset of the first.
    let first = empty[8 + 8..8 + 16].to_vec();
    empty[8 + 48 + 8..8 + 64].copy_from_slice(&first);
    assert!(Signed::check(&empty, "lzhu", LZHU_AUTH_TIME).is_ok());
}

/// [MS-PAC] 2.7 and [MS-KILE] 3.3.5.6.4.2, the client information names the ticket's client exactly and its
/// time of authentication to the second.
#[test]
fn the_client_information_names_the_ticket() {
    let bytes = example();
    for client in ["lzhu2", "LZHU", "lzhu@EXAMPLE.TEST", ""] {
        let error = Signed::check(&bytes, client, LZHU_AUTH_TIME).unwrap_err();
        assert_eq!(
            error.what(),
            "a client information that names another client",
            "{client}"
        );
    }
    let error = Signed::check(&bytes, "lzhu", LZHU_AUTH_TIME + 1).unwrap_err();
    assert_eq!(
        error.what(),
        "a client information of another time of authentication"
    );

    // [MS-SFU] 3.2.5.1.1: `name@realm` is the form of a referral TGT's client information, and a service
    // ticket names its client without the realm.
    let referral = pac(&[
        (0xA, client_info(filetime(LZHU_AUTH_TIME), "lzhu@EXAMPLE.TEST")),
        (0x6, SERVER.to_vec()),
        (0x7, signature(0xffff_ff76, 16, 0xaa)),
    ]);
    let error = Signed::check(&referral, "lzhu", LZHU_AUTH_TIME).unwrap_err();
    assert_eq!(error.what(), "a client information that names another client");

    let late = pac(&[
        (0xA, client_info(filetime(LZHU_AUTH_TIME) + 1, "lzhu")),
        (0x6, SERVER.to_vec()),
        (0x7, signature(0xffff_ff76, 16, 0xaa)),
    ]);
    let error = Signed::check(&late, "lzhu", LZHU_AUTH_TIME).unwrap_err();
    assert_eq!(
        error.what(),
        "a client information of another time of authentication"
    );

    let multi = pac(&[
        (0xA, client_info(filetime(7), "host/nas.example.test")),
        (0x6, SERVER.to_vec()),
        (0x7, signature(0xffff_ff76, 16, 0xaa)),
    ]);
    assert!(Signed::check(&multi, "host/nas.example.test", 7).is_ok());
}
