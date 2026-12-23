// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Every decode over a hostile corpus ends in `Ok` or `Err`.

mod common;

use common::{Logon, Ndr, client_info, logon, pac, sid, upn_dns};
use truenas_pac::{Pac, Signed};

fn corpus() -> Vec<Vec<u8>> {
    let full = logon(&Logon {
        effective_name: Some("alice".into()),
        user_id: 1001,
        primary_group_id: 513,
        groups: Some(vec![(513, 7), (1105, 7)]),
        user_flags: 0x20 | 0x200,
        logon_domain_name: Some("AD".into()),
        domain: Some(sid(5, &[21, 1, 2, 3])),
        extra: Some(vec![(Some(sid(18, &[1])), 7)]),
        resource_domain: Some(sid(5, &[21, 4, 5, 6])),
        resources: Some(vec![(1300, 0x2000_0007)]),
        ..Logon::default()
    });
    let upn = upn_dns(
        "alice@ad.example",
        "AD.EXAMPLE",
        0x2,
        Some(("alice", sid(5, &[21, 1, 2, 3, 1001]))),
    );
    vec![
        pac(&[(1, full), (0xA, client_info(1, "alice")), (0xC, upn)]),
        pac(&[(0xA, client_info(7, "user")), (0x6, vec![0; 16])]),
    ]
}

#[test]
fn every_truncation_and_flip_ends() {
    let (mut decoded, mut refused) = (0, 0);
    for bytes in corpus() {
        assert!(Pac::decode(&bytes).is_ok());
        for end in 0..bytes.len() {
            match Pac::decode(&bytes[..end]) {
                Ok(_) => decoded += 1,
                Err(_) => refused += 1,
            }
        }
        for at in 0..bytes.len() {
            let mut flipped = bytes.clone();
            flipped[at] ^= 0xff;
            match Pac::decode(&flipped) {
                Ok(_) => decoded += 1,
                Err(_) => refused += 1,
            }
        }
    }
    assert!(decoded > 0 && refused > 0, "{decoded} decoded, {refused} refused");
}

#[test]
fn every_truncation_and_flip_of_a_signed_pac_ends() {
    let mut kdc = vec![0x10, 0, 0, 0];
    kdc.extend([0x22; 12]);
    kdc.extend([0x34, 0x12]);
    let mut server = vec![0x10, 0, 0, 0];
    server.extend([0x11; 12]);
    let bytes = pac(&[
        (0xA, client_info((7 + 11_644_473_600) * 10_000_000, "user")),
        (0x6, server),
        (0x7, kdc),
    ]);
    assert!(Signed::check(&bytes, "user", 7).is_ok());
    let (mut checked, mut refused) = (0, 0);
    let mut tally = |bytes: &[u8]| match Signed::check(bytes, "user", 7) {
        Ok(_) => checked += 1,
        Err(_) => refused += 1,
    };
    for end in 0..bytes.len() {
        tally(&bytes[..end]);
    }
    for at in 0..bytes.len() {
        let mut flipped = bytes.clone();
        flipped[at] ^= 0xff;
        tally(&flipped);
    }
    assert!(checked > 0 && refused > 0, "{checked} checked, {refused} refused");
}

#[test]
fn counts_past_the_input_are_refused() {
    for field in ["groups", "extra", "text"] {
        let mut n = Ndr::default();
        n.pointer(true);
        for _ in 0..12 {
            n.u32(0);
        }
        // EffectiveName.
        n.u16(if field == "text" { 0xfffe } else { 0 });
        n.u16(if field == "text" { 0xfffe } else { 0 });
        n.pointer(field == "text");
        for _ in 0..5 {
            n.u32(0);
            n.u32(0);
        }
        n.u16(0);
        n.u16(0);
        n.u32(1001);
        n.u32(513);
        n.u32(if field == "groups" { u32::MAX } else { 0 });
        n.pointer(field == "groups");
        n.u32(0x20);
        n.bytes(&[0; 16]);
        for _ in 0..2 {
            n.u32(0);
            n.u32(0);
        }
        n.pointer(false);
        for _ in 0..10 {
            n.u32(0);
        }
        n.u32(if field == "extra" { u32::MAX } else { 0 });
        n.pointer(field == "extra");
        n.pointer(false);
        n.u32(0);
        n.pointer(false);
        match field {
            "text" => {
                n.u32(0x7fff);
                n.u32(0);
                n.u32(0x7fff);
            }
            _ => n.u32(u32::MAX),
        }
        let bytes = pac(&[(1, n.serialized())]);
        assert!(Pac::decode(&bytes).is_err(), "{field}");
    }
}
