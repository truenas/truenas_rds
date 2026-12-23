// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The SID of [MS-DTYP] 2.4.2, section by section.

use truenas_rds_common::sid::Sid;

const LONGEST: usize = 1 + 1 + 6 + 15 * 4;

/// [MS-DTYP] 2.4.2.2.
#[test]
fn the_packet_representation() {
    #[rustfmt::skip]
    let bytes = [
        // Revision 1, SubAuthorityCount 5, IdentifierAuthority 5.
        0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        // SubAuthority 21, 1, 2, 3 and 500, each little-endian.
        0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00,
        0x03, 0x00, 0x00, 0x00, 0xf4, 0x01, 0x00, 0x00,
    ];
    let sid = Sid::from_bytes(&bytes).unwrap();
    assert_eq!(sid.to_string(), "S-1-5-21-1-2-3-500");
    assert_eq!(sid.to_bytes(), bytes);
    assert_eq!(
        (sid.authority(), sid.sub_authorities()),
        (5, &[21, 1, 2, 3, 500][..])
    );

    // IdentifierAuthority 00 01 00 00 00 00, which is 2^32.
    let wide = Sid::from_bytes(&[
        0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
    ])
    .unwrap();
    assert_eq!(wide.authority(), 1 << 32);

    assert_eq!(
        Sid::from_bytes(&[0x02, 0x00, 0, 0, 0, 0, 0, 5])
            .unwrap_err()
            .offset(),
        0
    );
    assert_eq!(
        Sid::from_bytes(&[0x01, 0x10, 0, 0, 0, 0, 0, 5])
            .unwrap_err()
            .offset(),
        1
    );
    assert_eq!(
        Sid::from_bytes(&bytes[..bytes.len() - 1]).unwrap_err().offset(),
        2
    );
    assert_eq!(
        Sid::from_bytes(&[bytes.as_slice(), &[0]].concat())
            .unwrap_err()
            .offset(),
        2
    );
    assert_eq!(Sid::from_bytes(&[0x01]).unwrap_err().offset(), 0);
}

/// [MS-DTYP] 2.4.2.2: every SID that one changed byte leaves decodes back to the same bytes and the same
/// string.
#[test]
fn a_changed_byte() {
    let mut longest = vec![0x01, 0x0f, 0, 0, 0, 0, 0, 5];
    for sub in 1..=15_u32 {
        longest.extend_from_slice(&sub.to_le_bytes());
    }
    assert_eq!(longest.len(), LONGEST);
    for end in 0..longest.len() {
        assert!(Sid::from_bytes(&longest[..end]).is_err(), "cut at {end}");
    }
    let mut decoded = 0;
    for at in 0..longest.len() {
        let mut bytes = longest.clone();
        for value in 0..=u8::MAX {
            bytes[at] = value;
            if let Ok(sid) = Sid::from_bytes(&bytes) {
                assert_eq!(sid.to_bytes(), bytes);
                assert_eq!(sid.to_string().parse::<Sid>().unwrap(), sid);
                decoded += 1;
            }
        }
    }
    assert_eq!(decoded, (LONGEST - 2) * 256 + 2);
}

/// [MS-DTYP] 2.4.2.1.
#[test]
fn the_string_format() {
    let sid: Sid = "S-1-5-21-1-2-3-500".parse().unwrap();
    assert_eq!(sid, Sid::new(5, &[21, 1, 2, 3, 500]).unwrap());
    assert_eq!(sid.to_string(), "S-1-5-21-1-2-3-500");

    let wide: Sid = "S-1-0x010000000000-7".parse().unwrap();
    assert_eq!(wide.authority(), 0x0100_0000_0000);
    assert_eq!(wide.to_string(), "S-1-0x010000000000-7");
    assert_eq!(
        "S-1-4294967295-1".parse::<Sid>().unwrap().to_string(),
        "S-1-4294967295-1"
    );

    let fifteen = format!("S-1-5{}", "-4294967295".repeat(15));
    assert_eq!(fifteen.parse::<Sid>().unwrap().to_string(), fifteen);

    for refused in [
        "",
        "S-1",
        "S-1-",
        "S-2-5-1",
        "S-1-5-",
        "S-1-5--1",
        "S-1-5-+1",
        "S-1-5- 1",
        "S-1-x",
        "S-1-0x",
        "S-1-05-1",
        "S-1-5-01",
        "S-1-0x000000000005-1",
        "S-1-0x1000000000000",
        "S-1-0x01000000000",
        "S-1-4294967296-1",
        "S-1-281474976710656",
        "S-1-5-4294967296",
        "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
    ] {
        assert!(refused.parse::<Sid>().is_err(), "{refused:?}");
    }
}

/// RFC 5234 §2.3, under which the quoted strings of [MS-DTYP] 2.4.2.1 match in either case.
#[test]
fn quoted_strings_match_in_either_case() {
    assert_eq!(
        "s-1-5-32-544".parse::<Sid>().unwrap(),
        Sid::new(5, &[32, 544]).unwrap()
    );
    let wide: Sid = "S-1-0X01000000000a-7".parse().unwrap();
    assert_eq!(wide, Sid::new(0x0100_0000_000a, &[7]).unwrap());
    assert_eq!(wide.to_string(), "S-1-0x01000000000A-7");
}

/// [MS-DTYP] 2.4.2.4, whose NT_AUTHORITY is `S-1-5`.
#[test]
fn a_sid_of_no_sub_authorities() {
    let authority: Sid = "S-1-5".parse().unwrap();
    assert_eq!(
        authority.to_bytes(),
        [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05]
    );
    assert_eq!(authority.to_string(), "S-1-5");
    assert_eq!((authority.rid(), authority.domain()), (None, None));
}

/// [MS-DTYP] 2.4.2.
#[test]
fn a_domain_and_its_relative_identifiers() {
    let account: Sid = "S-1-5-21-1-2-3-1104".parse().unwrap();
    assert_eq!(account.rid(), Some(1104));
    let domain = account.domain().unwrap();
    assert_eq!(domain.to_string(), "S-1-5-21-1-2-3");
    assert_eq!(domain.with_rid(513).unwrap().to_string(), "S-1-5-21-1-2-3-513");
    assert_eq!(Sid::new(5, &[1; 15]).unwrap().with_rid(1), None);
    assert_eq!(Sid::new(1 << 48, &[1]), None);
    assert_eq!(Sid::new(5, &[1; 16]), None);
    assert_eq!(format!("{account:?}"), "Sid(S-1-5-21-1-2-3-1104)");
}
