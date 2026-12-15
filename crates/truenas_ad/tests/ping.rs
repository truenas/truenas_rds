// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [MS-ADTS] 6.3 and [MS-DTYP] 2.4.2.

use std::net::Ipv4Addr;
use std::str::FromStr;

use truenas_ad::ping::{
    self, LOGON_SAM_LOGON_RESPONSE_EX, NT_VERSION_5EX, NT_VERSION_5EX_WITH_IP, NT_VERSION_WITH_CLOSEST_SITE,
};
use truenas_ad::{DcFlags, Error, Netlogon, Ping, Sid};

const ID_AT: usize = 6;

/// RFC 4511 §4.1.1.
const MAX_ID: u32 = 0x7fff_ffff;

/// [MS-ADTS] 6.3.1.8 and 6.3.1.3.
const LOGON_SAM_LOGON_RESPONSE: u8 = 19;

const DOMAIN_AT: usize = 33;
const DC_SITE_AT: usize = 55;

const DC_AT: usize = 35;

/// RFC 4511 §4.5.2 and X.690 §8.1.3.5.
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const ENUMERATED: u8 = 0x0a;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const SEARCH_RESULT_ENTRY: u8 = 0x64;
const SEARCH_RESULT_DONE: u8 = 0x65;
const LONG_FORM: u8 = 0x80;

/// RFC 4511 §4.1.9.
const SUCCESS: u8 = 0;
const OPERATIONS_ERROR: u8 = 1;

/// [MS-DTYP] 2.4.2.2.
const LONGEST_SID: usize = 1 + 1 + 6 + 15 * 4;

const SEED: u32 = 0x9e37_79b9;
const ROUNDS: usize = 3000;
const CHANGES: usize = 3;

/// [MS-ADTS] 6.3.3.
const EXAMPLE: &[u8] = &[
    0xa0, 0x84, 0x00, 0x00, 0x00, 0xa8, 0xa3, 0x84, 0x00, 0x00, 0x00, 0x25, 0x04, 0x09, b'D', b'n', b's',
    b'D', b'o', b'm', b'a', b'i', b'n', 0x04, 0x18, b'a', b'b', b'c', b'd', b'e', b'.', b'c', b'o', b'r',
    b'p', b'.', b'm', b'i', b'c', b'r', b'o', b's', b'o', b'f', b't', b'.', b'c', b'o', b'm', 0xa3, 0x84,
    0x00, 0x00, 0x00, 0x14, 0x04, 0x04, b'H', b'o', b's', b't', 0x04, 0x0c, b'a', b'b', b'c', b'd', b'e',
    b'f', b'g', b'h', b'-', b'd', b'e', b'v', 0xa3, 0x84, 0x00, 0x00, 0x00, 0x15, 0x04, 0x04, b'U', b's',
    b'e', b'r', 0x04, 0x0d, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'-', b'd', b'e', b'v', b'$',
    0xa3, 0x84, 0x00, 0x00, 0x00, 0x0b, 0x04, 0x03, b'A', b'A', b'C', 0x04, 0x04, 0x80, 0x00, 0x00, 0x00,
    0xa3, 0x84, 0x00, 0x00, 0x00, 0x1e, 0x04, 0x0a, b'D', b'o', b'm', b'a', b'i', b'n', b'G', b'u', b'i',
    b'd', 0x04, 0x10, 0x3b, 0xb0, 0x21, 0xca, 0xd3, 0x6d, 0xd1, 0x11, 0x8a, 0x7d, 0xb8, 0xdf, 0xb1, 0x56,
    0x87, 0x1f, 0xa3, 0x84, 0x00, 0x00, 0x00, 0x0d, 0x04, 0x05, b'N', b't', b'V', b'e', b'r', 0x04, 0x04,
    0x06, 0x00, 0x00, 0x00, 0x30, 0x84, 0x00, 0x00, 0x00, 0x0a, 0x04, 0x08, b'n', b'e', b't', b'l', b'o',
    b'g', b'o', b'n',
];

/// [MS-ADTS] 6.3.3 and RFC 4511 §4.5.1.
#[test]
fn the_example_ping() {
    let ping = Ping {
        domain: Some("abcde.corp.microsoft.com".into()),
        host: Some("abcdefgh-dev".into()),
        user: Some("abcdefgh-dev$".into()),
        account_control: Some(0x80),
        domain_guid: Some([
            0x3b, 0xb0, 0x21, 0xca, 0xd3, 0x6d, 0xd1, 0x11, 0x8a, 0x7d, 0xb8, 0xdf, 0xb1, 0x56, 0x87, 0x1f,
        ]),
        nt_version: 6,
        ..Ping::default()
    };
    let mut expected = vec![
        // The message: its id and the search.
        0x30, 0x84, 0x00, 0x00, 0x00, 0xd8, 0x02, 0x01, 0x01,
        // The search: the base, the scope and dereferencing, the limits, and typesOnly.
        0x63, 0x84, 0x00, 0x00, 0x00, 0xcf, 0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00,
        0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
    ];
    expected.extend_from_slice(EXAMPLE);
    assert_eq!(ping.encode(1).unwrap(), expected);
}

/// RFC 4511 §4.1.1.
#[test]
fn message_ids() {
    let ping = Ping::for_domain("ad.test");
    let id = |id| ping.encode(id).unwrap()[ID_AT..].to_vec();
    assert!(id(0x7f).starts_with(&[0x02, 0x01, 0x7f]));
    assert!(id(0x80).starts_with(&[0x02, 0x02, 0x00, 0x80]));
    assert!(id(MAX_ID).starts_with(&[0x02, 0x04, 0x7f, 0xff, 0xff, 0xff]));
    for refused in [0, MAX_ID + 1] {
        assert!(matches!(ping.encode(refused), Err(Error::Invalid(_))));
    }
}

/// [MS-ADTS] 6.3.1.9.
fn netlogon_bytes(extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![
        // The opcode, the zero that follows, and the flags.
        0x17, 0x00, 0x00, 0x00, 0xfd, 0xf3, 0x01, 0x00, // The domain's GUID.
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, // At 24, the forest.
        2, b'a', b'd', 4, b't', b'e', b's', b't', 0, // At 33, the domain, a pointer to 24.
        0xc0, 24, // At 35, the DC, `dc1` and a pointer to 24.
        3, b'd', b'c', b'1', 0xc0, 24, // At 41, the NetBIOS domain and, at 49, the NetBIOS DC.
        6, b'A', b'D', b'T', b'E', b'S', b'T', 0, 3, b'D', b'C', b'1', 0,
        // At 54, no user.
        0, // At 55, the DC's site.
        23,
    ];
    bytes.extend_from_slice(b"Default-First-Site-Name");
    bytes.push(0);
    // At 80, the client's site, a pointer to 55.
    bytes.extend_from_slice(&[0xc0, 55]);
    bytes.extend_from_slice(extra);
    // The version and both tokens.
    bytes.extend_from_slice(&[5, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    bytes
}

fn decoded(asked: u32, extra: &[u8]) -> Netlogon {
    Netlogon::decode(&netlogon_bytes(extra), asked).unwrap()
}

/// [MS-ADTS] 6.3.1.9 and 6.3.7.
#[test]
fn a_reply() {
    let reply = decoded(NT_VERSION_5EX, &[]);
    assert_eq!(reply.opcode, LOGON_SAM_LOGON_RESPONSE_EX);
    assert_eq!(reply.flags, DcFlags(0x0001_f3fd));
    assert!(reply.flags.contains(
        DcFlags::PDC
            | DcFlags::GC
            | DcFlags::LDAP
            | DcFlags::DS
            | DcFlags::KDC
            | DcFlags::CLOSEST
            | DcFlags::WRITABLE
    ));
    assert!(!reply.flags.contains(DcFlags::RODC));
    assert_eq!(reply.domain_guid, core::array::from_fn(|i| i as u8));
    assert_eq!(reply.forest, "ad.test");
    assert_eq!(reply.domain, "ad.test");
    assert_eq!(reply.host, "dc1.ad.test");
    assert_eq!(reply.netbios_domain, "ADTEST");
    assert_eq!(reply.netbios_host, "DC1");
    assert_eq!(reply.user, "");
    assert_eq!(reply.dc_site, "Default-First-Site-Name");
    assert_eq!(reply.client_site, "Default-First-Site-Name");
    assert_eq!(reply.address, None);
    assert_eq!(reply.next_closest_site, None);
    assert_eq!(reply.nt_version, 5);
}

#[test]
fn what_follows_the_names() {
    let sockaddr = [16, 2, 0, 0, 0, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    let reply = decoded(NT_VERSION_5EX | NT_VERSION_5EX_WITH_IP, &sockaddr);
    assert_eq!(reply.address, Some(Ipv4Addr::new(192, 0, 2, 10)));

    let closest = [10, b'O', b't', b'h', b'e', b'r', b'-', b'S', b'i', b't', b'e', 0];
    let reply = decoded(NT_VERSION_5EX | NT_VERSION_WITH_CLOSEST_SITE, &closest);
    assert_eq!(reply.next_closest_site.as_deref(), Some("Other-Site"));
    let reply = decoded(NT_VERSION_5EX | NT_VERSION_WITH_CLOSEST_SITE, &[]);
    assert_eq!(reply.next_closest_site, None);
}

/// [MS-ADTS] 6.3.1.9.
#[test]
fn a_reply_encodes_and_decodes_back() {
    let sockaddr = [16, 2, 0, 0, 0, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 0, 0];
    let closest = [10, b'O', b't', b'h', b'e', b'r', b'-', b'S', b'i', b't', b'e', 0];
    let all = NT_VERSION_5EX | NT_VERSION_5EX_WITH_IP | NT_VERSION_WITH_CLOSEST_SITE;
    let mut reply = decoded(all, &[sockaddr.as_slice(), &closest].concat());
    reply.forest = "forest.test".into();
    reply.client_site = "Other".into();
    let (bytes, asked) = reply.encode().unwrap();
    assert_eq!(asked, all);
    let mut expected = vec![0x17, 0x00, 0x00, 0x00, 0xfd, 0xf3, 0x01, 0x00];
    expected.extend(0..16_u8);
    // The forest, the domain and the DC.
    expected.extend_from_slice(&[
        6, b'f', b'o', b'r', b'e', b's', b't', 4, b't', b'e', b's', b't', 0,
    ]);
    expected.extend_from_slice(&[2, b'a', b'd', 4, b't', b'e', b's', b't', 0]);
    expected.extend_from_slice(&[3, b'd', b'c', b'1', 2, b'a', b'd', 4, b't', b'e', b's', b't', 0]);
    // The NetBIOS domain and DC, and no user.
    expected.extend_from_slice(&[
        6, b'A', b'D', b'T', b'E', b'S', b'T', 0, 3, b'D', b'C', b'1', 0, 0,
    ]);
    // The DC's site and the client's.
    expected.push(23);
    expected.extend_from_slice(b"Default-First-Site-Name");
    expected.extend_from_slice(&[0, 5, b'O', b't', b'h', b'e', b'r', 0]);
    expected.extend_from_slice(&sockaddr);
    expected.extend_from_slice(&closest);
    expected.extend_from_slice(&[5, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(bytes, expected);
    assert_eq!(Netlogon::decode(&bytes, asked).unwrap(), reply);

    let plain = decoded(NT_VERSION_5EX, &[]);
    let (bytes, asked) = plain.encode().unwrap();
    assert_eq!(asked, NT_VERSION_5EX);
    assert_eq!(Netlogon::decode(&bytes, asked).unwrap(), plain);
}

#[test]
fn a_name_that_cannot_be_read_back_is_not_encoded() {
    let mut reply = decoded(NT_VERSION_5EX, &[]);
    for user in [
        "a..b".to_owned(),
        "a.".to_owned(),
        "x".repeat(64),
        vec!["y".repeat(63); 4].join("."),
    ] {
        reply.user = user.clone();
        assert!(matches!(reply.encode(), Err(Error::Invalid(_))), "{user}");
    }
    reply.user = vec!["y".repeat(63); 3].join(".");
    assert!(reply.encode().is_ok());
}

#[test]
fn replies_refused() {
    let malformed = |bytes: &[u8], why: &str| match Netlogon::decode(bytes, NT_VERSION_5EX) {
        Err(Error::Malformed(refused)) => assert_eq!(refused, why),
        other => panic!("{why}: {other:?}"),
    };
    let mut older = netlogon_bytes(&[]);
    older[0] = LOGON_SAM_LOGON_RESPONSE;
    malformed(&older, "a ping's reply of another form");
    let mut forward = netlogon_bytes(&[]);
    forward[DOMAIN_AT + 1] = DC_SITE_AT as u8;
    malformed(&forward, "a pointer that does not point back");
    let mut long = netlogon_bytes(&[]);
    long.push(0);
    malformed(&long, "a ping's reply of the wrong length");
    let cut = &netlogon_bytes(&[])[..DC_SITE_AT + 5];
    malformed(cut, "a label cut short");
}

#[test]
fn names_must_be_dns_names() {
    for bad in [b':', b'/', b'@', b'?', b' ', 0x01] {
        let mut reply = netlogon_bytes(&[]);
        reply[DC_AT + 2] = bad;
        match Netlogon::decode(&reply, NT_VERSION_5EX) {
            Err(Error::Malformed(why)) => {
                assert_eq!(why, "a name in a ping's reply that is not a DNS name")
            }
            other => panic!("{bad:#x}: {other:?}"),
        }
    }
}

#[test]
fn sites_are_one_label() {
    let mut two = netlogon_bytes(&[]);
    two[DC_SITE_AT] = 13;
    two[DC_SITE_AT + 14] = 9;
    let mut space = netlogon_bytes(&[]);
    space[DC_SITE_AT + 8] = b' ';
    let mut accented = netlogon_bytes(&[]);
    accented[DC_SITE_AT + 1..DC_SITE_AT + 3].copy_from_slice("é".as_bytes());
    for bytes in [two, space, accented] {
        let reply = Netlogon::decode(&bytes, NT_VERSION_5EX).unwrap();
        assert_eq!((reply.dc_site.as_str(), reply.client_site.as_str()), ("", ""));
    }
    let closest = [10, b'O', b't', b'h', b'e', b'r', b' ', b'S', b'i', b't', b'e', 0];
    let reply = decoded(NT_VERSION_5EX | NT_VERSION_WITH_CLOSEST_SITE, &closest);
    assert_eq!(reply.next_closest_site, None);
}

/// RFC 4511 §4.5.2.
fn datagram(id: u8, value: Option<&[u8]>, code: u8, long: bool) -> Vec<u8> {
    let element = |tag: u8, content: &[u8]| -> Vec<u8> {
        let mut bytes = vec![tag];
        let size = content.len();
        if long {
            bytes.push(LONG_FORM | size_of::<u32>() as u8);
            bytes.extend_from_slice(&(size as u32).to_be_bytes());
        } else if size < usize::from(LONG_FORM) {
            bytes.push(size as u8);
        } else {
            bytes.extend_from_slice(&[LONG_FORM | 1, size as u8]);
        }
        bytes.extend_from_slice(content);
        bytes
    };
    let mut attributes = Vec::new();
    if let Some(value) = value {
        let mut attribute = element(OCTET_STRING, b"netlogon");
        attribute.extend(element(SET, &element(OCTET_STRING, value)));
        attributes = element(SEQUENCE, &attribute);
    }
    let mut entry = element(OCTET_STRING, b"");
    entry.extend(element(SEQUENCE, &attributes));
    let mut message = element(INTEGER, &[id]);
    message.extend(element(SEARCH_RESULT_ENTRY, &entry));
    let mut bytes = element(SEQUENCE, &message);
    // The result code, an empty matched DN and no diagnostic message.
    let mut result = element(ENUMERATED, &[code]);
    result.extend(element(OCTET_STRING, b""));
    result.extend(element(OCTET_STRING, b""));
    let mut done = element(INTEGER, &[id]);
    done.extend(element(SEARCH_RESULT_DONE, &result));
    bytes.extend(element(SEQUENCE, &done));
    bytes
}

/// [MS-ADTS] 6.3.3.3.
#[test]
fn the_value_in_a_reply() {
    let value = netlogon_bytes(&[]);
    for long in [false, true] {
        let reply = datagram(7, Some(&value), SUCCESS, long);
        let got = ping::netlogon(&reply, 7).unwrap();
        assert_eq!(got.as_deref(), Some(value.as_slice()), "{long}");
    }
    assert_eq!(
        ping::netlogon(&datagram(7, None, SUCCESS, true), 7).unwrap(),
        None
    );
    assert!(matches!(
        ping::netlogon(&datagram(8, Some(&value), SUCCESS, false), 7),
        Err(Error::Malformed("no answer to the ping"))
    ));
    assert!(matches!(
        ping::netlogon(&datagram(7, None, OPERATIONS_ERROR, false), 7),
        Err(Error::Malformed("a ping answered with a failure"))
    ));
}

/// [MS-DTYP] 2.4.2.2 and 2.4.2.1.
#[test]
fn sids() {
    let bytes = [
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 0x04, 0, 0,
    ];
    let sid = Sid::from_bytes(&bytes).unwrap();
    assert_eq!(sid.to_string(), "S-1-5-21-1-2-3-1104");
    assert_eq!(sid.to_bytes(), bytes);
    assert_eq!(sid.rid(), Some(1104));
    assert_eq!(sid.domain().unwrap().to_string(), "S-1-5-21-1-2-3");
    assert_eq!(Sid::from_str("S-1-5-21-1-2-3-1104").unwrap(), sid);

    // The authority 00 01 00 00 00 00 is 2^32.
    let wide = Sid::from_bytes(&[1, 1, 0, 1, 0, 0, 0, 0, 7, 0, 0, 0]).unwrap();
    assert_eq!(wide.to_string(), "S-1-0x000100000000-7");
    assert_eq!(Sid::from_str("S-1-0x000100000000-7").unwrap(), wide);

    for bad in [
        &[2, 0, 0, 0, 0, 0, 0, 5][..],
        &[1, 16, 0, 0, 0, 0, 0, 5],
        &[1, 1, 0, 0, 0, 0, 0, 5, 1, 0, 0],
        &[1],
    ] {
        assert!(
            matches!(Sid::from_bytes(bad), Err(Error::Malformed(_))),
            "{bad:?}"
        );
    }
    for bad in ["S-2-5", "S-1-x", "S-1-5-4294967296", "S-1-0x1000000000000"] {
        assert!(Sid::from_str(bad).is_err(), "{bad}");
    }
}

#[test]
fn changed_sids() {
    let mut longest = vec![1, 15, 0, 0, 0, 0, 0, 5];
    for subauthority in 1..=15u32 {
        longest.extend_from_slice(&subauthority.to_le_bytes());
    }
    assert_eq!(longest.len(), LONGEST_SID);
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
                assert_eq!(Sid::from_str(&sid.to_string()).unwrap(), sid);
                decoded += 1;
            }
        }
    }
    let values = usize::from(u8::MAX) + 1;
    assert_eq!(decoded, (LONGEST_SID - 2) * values + 2);
}

#[test]
fn nothing_panics() {
    let reply = netlogon_bytes(&[]);
    let message = datagram(3, Some(&reply), SUCCESS, true);
    for (bytes, asked) in [
        (&reply, NT_VERSION_5EX),
        (
            &reply,
            NT_VERSION_5EX | NT_VERSION_5EX_WITH_IP | NT_VERSION_WITH_CLOSEST_SITE,
        ),
    ] {
        for end in 0..bytes.len() {
            let _ = Netlogon::decode(&bytes[..end], asked);
        }
        for at in 0..bytes.len() {
            for value in [0x00, 0x3f, 0x40, 0xc0, 0xff] {
                let mut changed = bytes.clone();
                changed[at] = value;
                let _ = Netlogon::decode(&changed, asked);
            }
        }
    }
    for end in 0..message.len() {
        let _ = ping::netlogon(&message[..end], 3);
    }
    let mut state = SEED;
    for _ in 0..ROUNDS {
        let mut bytes = message.clone();
        for _ in 0..CHANGES {
            let random = xorshift(&mut state);
            let at = random as usize % bytes.len();
            bytes[at] = random.to_be_bytes()[0];
        }
        if let Ok(Some(value)) = ping::netlogon(&bytes, 3) {
            let _ = Netlogon::decode(&value, NT_VERSION_5EX);
        }
    }
}

fn xorshift(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}
