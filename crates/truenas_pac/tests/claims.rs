// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The claims of a PAC, [MS-PAC] 2.11 and 2.13, in the claims set of [MS-ADTS] 2.2.18.

mod common;

use common::{
    Logon, Ndr, Values, claims_info, claims_set, huffman_literals, logon, lz77_literals, lznt1_uncompressed,
    pac, sid,
};
use truenas_pac::{Claim, ClaimValues, ClaimsArray, ClaimsSource, Pac};

/// [MS-ADTS] 2.2.18 and [MS-RPCE] 2.2.6.
#[rustfmt::skip]
fn set() -> Vec<u8> {
    vec![
        // The common type header: version 1, little-endian, a length of 8, filler.
        0x01, 0x10, 0x08, 0x00, 0xcc, 0xcc, 0xcc, 0xcc,
        // The private header: a body of 296 bytes, and filler.
        0x28, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // The top-level pointer's referent id.
        0x00, 0x00, 0x02, 0x00,
        // ulClaimsArrayCount 2 and the ClaimsArrays pointer, usReservedType 0 and padding,
        // ulReservedFieldSize 0 and a null ReservedField.
        0x02, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // ClaimsArrays: the count 2.
        0x02, 0x00, 0x00, 0x00,
        // CLAIMS_SOURCE_TYPE_AD and padding, ulClaimsCount 3 and the ClaimEntries pointer.
        0x01, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        // CLAIMS_SOURCE_TYPE_CERTIFICATE and padding, ulClaimsCount 2 and the ClaimEntries pointer.
        0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x02, 0x00,
        // The first ClaimEntries: the count 3.
        0x03, 0x00, 0x00, 0x00,
        // The Id pointer, CLAIM_TYPE_INT64 and the union's discriminant, ValueCount 1 and the Int64Values
        // pointer.
        0x10, 0x00, 0x02, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x02, 0x00,
        // The Id pointer, CLAIM_TYPE_UINT64 twice, ValueCount 1 and the Uint64Values pointer.
        0x18, 0x00, 0x02, 0x00, 0x02, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x02, 0x00,
        // The Id pointer, CLAIM_TYPE_STRING twice, ValueCount 1 and the StringValues pointer.
        0x20, 0x00, 0x02, 0x00, 0x03, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x24, 0x00, 0x02, 0x00,
        // Id: a maximum count of 2, an offset of 0 and an actual count of 2, then `a` and NUL.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x61, 0x00, 0x00, 0x00,
        // Int64Values: the count 1, padding to eight, then -2.
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        // Id: `b` and NUL.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x62, 0x00, 0x00, 0x00,
        // Uint64Values: the count 1, padding to eight, then 2^64 - 1.
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        // Id: `c` and NUL.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x63, 0x00, 0x00, 0x00,
        // StringValues: the count 1 and a string's pointer,
        // then the string `xy` and NUL, and padding to four.
        0x01, 0x00, 0x00, 0x00, 0x28, 0x00, 0x02, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x78, 0x00, 0x79, 0x00,
        0x00, 0x00, 0x00, 0x00,
        // The second ClaimEntries: the count 2.
        0x02, 0x00, 0x00, 0x00,
        // The Id pointer, CLAIM_TYPE_BOOLEAN twice, ValueCount 2 and the BooleanValues pointer.
        0x2c, 0x00, 0x02, 0x00, 0x06, 0x00, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x30, 0x00, 0x02, 0x00,
        // The Id pointer, then the type 9 twice, whose arm of the union is empty.
        0x34, 0x00, 0x02, 0x00, 0x09, 0x00, 0x09, 0x00,
        // Id: `d` and NUL.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00,
        // BooleanValues: the count 2, padding to eight, then TRUE and FALSE.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Id: `e` and NUL.
        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x65, 0x00, 0x00, 0x00,
    ]
}

fn want() -> Vec<ClaimsArray> {
    let claim = |id: &str, values| Claim {
        id: id.into(),
        values,
    };
    vec![
        ClaimsArray {
            source: ClaimsSource::Ad,
            claims: vec![
                claim("a", ClaimValues::Int64(vec![-2])),
                claim("b", ClaimValues::Uint64(vec![u64::MAX])),
                claim("c", ClaimValues::String(vec!["xy".into()])),
            ],
        },
        ClaimsArray {
            source: ClaimsSource::Certificate,
            claims: vec![
                claim("d", ClaimValues::Boolean(vec![true, false])),
                claim("e", ClaimValues::Other(9)),
            ],
        },
    ]
}

/// [MS-PAC] 2.11, [MS-ADTS] 2.2.18.8 and [MS-RPCE] 2.2.6.
#[test]
fn a_claims_set_written_out_by_hand() {
    #[rustfmt::skip]
    let mut info = vec![
        // The common type header, and the private header: a body of 352 bytes with its padding.
        0x01, 0x10, 0x08, 0x00, 0xcc, 0xcc, 0xcc, 0xcc, 0x60, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // The top-level pointer's referent id.
        0x00, 0x00, 0x02, 0x00,
        // ulClaimsSetSize 312 and the ClaimsSet pointer, COMPRESSION_FORMAT_NONE and padding,
        // ulUncompressedClaimsSetSize 312.
        0x38, 0x01, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x38, 0x01, 0x00, 0x00,
        // usReservedType 0 and padding, ulReservedFieldSize 0 and a null ReservedField.
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // ClaimsSet: the count 312.
        0x38, 0x01, 0x00, 0x00,
    ];
    info.extend(set());
    info.extend([0x00; 4]);
    let decoded = Pac::decode(&pac(&[(0xD, info)])).unwrap();
    assert_eq!(decoded.client_claims().unwrap().unwrap(), want());
    assert_eq!(decoded.device_claims().unwrap(), None);
}

/// [MS-ADTS] 2.2.18.4 and 3.1.1.11.2.7, and [MS-XCA] 2.2, 2.4 and 2.5.
#[test]
fn each_compression_gives_the_same_claims() {
    let long = "x".repeat(3000);
    let sets = [
        (set(), want()),
        (
            claims_set(&[(1, vec![("long", Values::String(vec![&long]))])]),
            vec![ClaimsArray {
                source: ClaimsSource::Ad,
                claims: vec![Claim {
                    id: "long".into(),
                    values: ClaimValues::String(vec![long.clone()]),
                }],
            }],
        ),
    ];
    for (set, want) in sets {
        for (format, compressed) in [
            (4, huffman_literals(&set)),
            (3, lz77_literals(&set)),
            (2, lznt1_uncompressed(&set)),
        ] {
            let info = claims_info(format, Some(&compressed), set.len() as u32);
            let decoded = Pac::decode(&pac(&[(0xD, info)])).unwrap();
            assert_eq!(decoded.client_claims().unwrap().unwrap(), want, "format {format}");
        }
    }
}

/// [MS-PAC] 2.11 and [MS-ADTS] 3.1.1.11.2.6.
#[test]
fn claims_buffers_that_hold_none() {
    let mut null = Ndr::default();
    null.pointer(false);
    for buffer in [Vec::new(), null.serialized(), claims_info(0, None, 0)] {
        let decoded = Pac::decode(&pac(&[(0xD, buffer.clone()), (0xF, buffer)])).unwrap();
        assert_eq!(decoded.client_claims().unwrap(), None);
        assert_eq!(decoded.device_claims().unwrap(), None);
    }
    let without = Pac::decode(&pac(&[])).unwrap();
    assert_eq!(
        (without.client_claims().unwrap(), without.device_claims().unwrap()),
        (None, None)
    );
}

/// [MS-PAC] 2.11 and 2.13.
#[test]
fn the_device_claims() {
    let client = claims_set(&[(1, vec![("user", Values::String(vec!["alice"]))])]);
    let device = claims_set(&[(1, vec![("managed", Values::Boolean(vec![1]))])]);
    let bytes = pac(&[
        (0xD, claims_info(0, Some(&client), client.len() as u32)),
        (0xF, claims_info(0, Some(&device), device.len() as u32)),
    ]);
    let decoded = Pac::decode(&bytes).unwrap();
    let only = |arrays: Vec<ClaimsArray>| {
        arrays
            .into_iter()
            .flat_map(|array| array.claims)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        only(decoded.client_claims().unwrap().unwrap()),
        [Claim {
            id: "user".into(),
            values: ClaimValues::String(vec!["alice".into()]),
        }]
    );
    assert_eq!(
        only(decoded.device_claims().unwrap().unwrap()),
        [Claim {
            id: "managed".into(),
            values: ClaimValues::Boolean(vec![true]),
        }]
    );
}

/// [MS-ADTS] 2.2.18.
#[test]
fn claims_that_break_a_rule_are_refused() {
    let uncompressed = |set: &[u8]| claims_info(0, Some(set), set.len() as u32);
    let mut discriminant = set();
    // The union's discriminant of the first claim.
    discriminant[16 + 62] = 0x02;
    let mut unterminated = set();
    // The NUL of the first claim's Id.
    unterminated[16 + 118] = 0x41;
    let set = set();
    for (info, what) in [
        (
            uncompressed(&claims_set(&[(1, vec![("n", Values::Uint64(Vec::new()))])])),
            "a claim whose count of values is out of its range",
        ),
        (
            uncompressed(&claims_set(&[(1, vec![("n", Values::Boolean(vec![2]))])])),
            "a boolean claim value that is neither 0 nor 1",
        ),
        (
            uncompressed(&claims_set(&[])),
            "a claims set without a claims array",
        ),
        (
            uncompressed(&discriminant),
            "a claim whose union discriminant is not its type",
        ),
        (
            uncompressed(&unterminated),
            "a string that does not end at its only NUL",
        ),
        (
            claims_info(5, Some(&set), set.len() as u32),
            "a claims set compressed in a format that is not defined",
        ),
        (
            claims_info(0, Some(&set), set.len() as u32 + 1),
            "an uncompressed claims set whose two sizes differ",
        ),
        (
            claims_info(4, Some(&huffman_literals(&set)), set.len() as u32 + 1),
            "a match that runs past the end of its output",
        ),
    ] {
        let decoded = Pac::decode(&pac(&[(0xD, info)])).unwrap();
        assert_eq!(decoded.client_claims().unwrap_err().what(), what);
    }
}

/// [`Pac::client_claims`]: a compressed claims set may declare 16 MiB and no more in its
/// `ulUncompressedClaimsSetSize` ([MS-ADTS] 2.2.18.8), which is the crate's own bound. The bound holds before
/// plain LZ77 ([MS-XCA] 2.4.4) writes the match of 4 GiB that this set holds.
#[test]
fn a_compressed_claims_set_declares_at_most_16_mib() {
    // Flags, `a`, then a match of distance 1 whose length is 0xfffffff3 in four bytes behind 255 and 0.
    let set = [
        0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0f, 0xff, 0x00, 0x00, 0xf3, 0xff, 0xff, 0xff,
    ];
    for (size, what) in [
        (16 << 20, "a match that runs past the end of its output"),
        (
            (16 << 20) + 1,
            "a compressed claims set that declares more than 16 MiB",
        ),
    ] {
        let decoded = Pac::decode(&pac(&[(0xD, claims_info(3, Some(&set), size))])).unwrap();
        assert_eq!(decoded.client_claims().unwrap_err().what(), what, "{size}");
    }
}

/// [MS-PAC] 2.11: an error in an uncompressed claims set is placed where it lies in the PAC, and one in a
/// compressed set where the compressed bytes begin, 24 bytes of the PAC's headers and 52 of the claims
/// information's on.
#[test]
fn where_an_error_in_a_claims_set_is_placed() {
    let mut discriminant = set();
    discriminant[16 + 62] = 0x02;
    let decoded = Pac::decode(&pac(&[(0xD, claims_info(0, Some(&discriminant), 312))])).unwrap();
    assert_eq!(decoded.client_claims().unwrap_err().offset(), 76 + 16 + 64);
    let compressed = huffman_literals(&discriminant);
    let decoded = Pac::decode(&pac(&[(0xD, claims_info(4, Some(&compressed), 312))])).unwrap();
    let error = decoded.client_claims().unwrap_err();
    assert_eq!(
        (error.what(), error.offset()),
        ("a claim whose union discriminant is not its type", 76)
    );
}

/// [MS-PAC] 2.4: a claims buffer that does not decode leaves the rest of the PAC.
#[test]
fn a_bad_claims_set_leaves_the_rest() {
    let built = logon(&Logon {
        user_id: 1001,
        primary_group_id: 513,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Logon::default()
    });
    let set = set();
    let bytes = pac(&[(1, built), (0xD, claims_info(5, Some(&set), set.len() as u32))]);
    let decoded = Pac::decode(&bytes).unwrap();
    assert_eq!(decoded.sids().unwrap().len(), 2);
    assert!(decoded.client_claims().is_err());
}
