// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every decode returns without a panic, whatever a daemon sends.

use std::collections::BTreeMap;
use std::ops::Range;

use truenas_ds_client::Error;
use truenas_ds_client::sss;
use truenas_ds_client::winbind::{Reply, SidType};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn text(&mut self, len: usize) -> Vec<u8> {
        const ALPHABET: &[u8] = b"S-1-5-21\n,\\\0UGB0123456789aYesNoOnline";
        (0..len).map(|_| ALPHABET[self.below(ALPHABET.len())]).collect()
    }
}

const SSS_ROUNDS: usize = 20000;

const ROUNDS: usize = 3000;

type Decoded = BTreeMap<&'static str, usize>;

fn check<T: std::fmt::Debug>(decoded: &mut Decoded, what: &'static str, result: Result<T, Error>) {
    match result {
        Ok(report) => {
            drop(format!("{report:?}"));
            *decoded.entry(what).or_default() += 1;
        }
        Err(Error::Malformed(_)) => {}
        Err(other) => panic!("{what}: {other:?}"),
    }
}

fn at_least(decoded: &Decoded, floors: &[(&str, usize)]) {
    for &(what, floor) in floors {
        let count = decoded.get(what).copied().unwrap_or(0);
        assert!(
            count >= floor,
            "{what} read {count}, fewer than {floor}: {decoded:?}"
        );
    }
}

fn read_all(decoded: &mut Decoded, bytes: &[u8], count: usize) {
    let Ok(reply) = Reply::parse(bytes) else {
        return;
    };
    *decoded.entry("parse").or_default() += 1;
    let _ = (reply.is_ok(), reply.interface_version());
    let _ = format!("{:?}", reply.status());
    check(decoded, "name", reply.name());
    check(decoded, "text", reply.text());
    check(decoded, "info", reply.info());
    check(decoded, "passwd", reply.passwd());
    check(decoded, "group", reply.group());
    check(decoded, "gids", reply.gids());
    check(decoded, "sids", reply.sids());
    check(decoded, "sid", reply.sid());
    check(decoded, "lookup", reply.lookup());
    check(decoded, "ids", reply.ids(count));
    check(decoded, "mapped_sids", reply.mapped_sids(count));
    check(decoded, "names", reply.names());
    check(decoded, "domains", reply.domains());
    check(decoded, "domain_info", reply.domain_info());
    check(decoded, "dcs", reply.dcs());
    check(decoded, "passwd_batch", reply.passwd_batch());
    check(decoded, "group_batch", reply.group_batch());
}

fn consistent(mut bytes: Vec<u8>) -> Vec<u8> {
    let length = bytes.len() as u32;
    bytes[0..4].copy_from_slice(&length.to_ne_bytes());
    bytes
}

fn read_all_sss(decoded: &mut Decoded, bytes: &[u8]) {
    let Ok(reply) = sss::Reply::parse(bytes) else {
        return;
    };
    *decoded.entry("parse").or_default() += 1;
    let _ = (reply.command(), reply.errno());
    check(decoded, "version", reply.version());
    check(decoded, "passwd", reply.passwd());
    check(decoded, "group", reply.group());
    check(decoded, "passwd_batch", reply.passwd_batch());
    check(decoded, "group_batch", reply.group_batch());
    check(decoded, "gids", reply.gids());
    check(decoded, "sid", reply.sid());
    check(decoded, "name", reply.name());
    check(decoded, "names", reply.names());
    check(decoded, "id", reply.id());
    check(decoded, "attributes", reply.attributes());
    check(decoded, "account", reply.account());
}

/// [`sss::Reply`]: a reply whose length field holds its length parses, and one whose body holds at least
/// two words reads as a version and as the answer to an account check with no items. One that counts no
/// entries reads as none. Each round makes two replies of the first kind, one of them also of the second, and
/// every fourth round makes that one count no entries.
#[test]
fn every_sss_reader_survives_hostile_replies() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut decoded = Decoded::new();
    for round in 0..SSS_ROUNDS {
        let n = rng.below(64);
        let _ = sss::Reply::parse(&rng.bytes(n));
        let _ = sss::Reply::body_len(&rng.bytes(n));

        let n = 16 + rng.below(300);
        read_all_sss(&mut decoded, &consistent(rng.bytes(n)));

        let mut bytes = vec![0; 16];
        let count = (round % 4) as u32;
        let kind = rng.below(5) as u32;
        bytes.extend_from_slice(&count.to_ne_bytes());
        bytes.extend_from_slice(&[0; 4]);
        if rng.below(2) == 0 {
            bytes.extend_from_slice(&kind.to_ne_bytes());
        }
        let n = rng.below(200);
        bytes.extend_from_slice(&rng.text(n));
        read_all_sss(&mut decoded, &consistent(bytes));
    }
    let none = SSS_ROUNDS / 4;
    at_least(
        &decoded,
        &[
            ("parse", 2 * SSS_ROUNDS),
            ("version", SSS_ROUNDS),
            ("account", SSS_ROUNDS),
            ("passwd", none),
            ("group", none),
            ("passwd_batch", none),
            ("group_batch", none),
            ("gids", none),
            ("sid", none),
            ("name", none),
            ("names", none),
            ("id", none),
            ("attributes", none),
        ],
    );
}

/// [`Reply`]: a response whose length field holds its length parses, and one whose variable data is ASCII
/// reads as text. One that counts no entries reads as no entries of a counted list, and one asked for no ids
/// reads as no SIDs where its text reads. Each round makes three responses of the first kind and two of the
/// second, every sixth round makes one of those two count no entries, and every eighth asks all three for no
/// ids.
#[test]
fn every_reader_survives_hostile_responses() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut decoded = Decoded::new();
    for round in 0..ROUNDS {
        let n = rng.below(6000);
        let _ = Reply::parse(&rng.bytes(n));
        let _ = Reply::extra_len(&rng.bytes(n));

        let n = 4008 + rng.below(3000);
        let count = round % 8;
        read_all(&mut decoded, &consistent(rng.bytes(n)), count);

        let mut bytes = rng.bytes(4008);
        let entries = (round % 6) as u32;
        bytes[8..12].copy_from_slice(&entries.to_ne_bytes());
        let n = rng.below(3000);
        bytes.extend_from_slice(&rng.text(n));
        read_all(&mut decoded, &consistent(bytes), count);

        let mut bytes = rng.text(4008);
        let n = rng.below(600);
        bytes.extend_from_slice(&rng.text(n));
        read_all(&mut decoded, &consistent(bytes), count);
    }
    let none = ROUNDS / 6;
    at_least(
        &decoded,
        &[
            ("parse", 3 * ROUNDS),
            ("text", 2 * ROUNDS),
            ("gids", none),
            ("sids", none),
            ("names", none),
            ("dcs", none),
            ("passwd_batch", none),
            ("group_batch", none),
            ("mapped_sids", 2 * (ROUNDS / 8)),
        ],
    );
}

const RESPONSE_LEN: usize = 4008;

const GROUP: &[u8] = b"grp";
const MEMBERS: &[u8] = b"alice,bob\0";

const SID: &[u8] = b"S-1-5-21-1-2-3-1104";

const GROUP_FIELDS: [Range<usize>; 3] = [
    8..8 + GROUP.len() + 1,
    520..528,
    RESPONSE_LEN..RESPONSE_LEN + MEMBERS.len(),
];

const SID_FIELDS: [Range<usize>; 2] = [8..8 + SID.len() + 1, 264..268];

fn group_response() -> Vec<u8> {
    let mut bytes = vec![0; RESPONSE_LEN];
    bytes[8..8 + GROUP.len()].copy_from_slice(GROUP);
    bytes[520..524].copy_from_slice(&1000u32.to_ne_bytes());
    bytes[524..528].copy_from_slice(&2u32.to_ne_bytes());
    bytes.extend_from_slice(MEMBERS);
    consistent(bytes)
}

fn sid_response() -> Vec<u8> {
    let mut bytes = vec![0; RESPONSE_LEN];
    bytes[8..8 + SID.len()].copy_from_slice(SID);
    bytes[264..268].copy_from_slice(&1u32.to_ne_bytes());
    consistent(bytes)
}

#[test]
fn every_reader_survives_changed_groups_and_sids() {
    let group = group_response();
    let sid = sid_response();
    let read = Reply::parse(&group).unwrap().group().unwrap();
    assert_eq!((read.name.as_bytes(), read.gid), (GROUP, 1000));
    assert_eq!(read.members, ["alice", "bob"]);
    let (read, kind) = Reply::parse(&sid).unwrap().sid().unwrap().unwrap();
    assert_eq!(read.to_string().as_bytes(), SID);
    assert_eq!(kind, SidType::User);

    let mut rng = Rng(0x94d0_49bb_1331_11eb);
    let mut decoded = Decoded::new();
    for _ in 0..1000 {
        for (reply, fields) in [(&group, &GROUP_FIELDS[..]), (&sid, &SID_FIELDS)] {
            let mut bytes = reply.clone();
            let field = &fields[rng.below(fields.len())];
            let at = field.start + rng.below(field.len());
            bytes[at] = rng.next() as u8;
            read_all(&mut decoded, &bytes, rng.below(8));
        }
    }
}
