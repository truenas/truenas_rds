// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every decode returns without a panic, whatever a daemon sends.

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

fn check<T: std::fmt::Debug>(what: &str, result: Result<T, Error>) {
    match result {
        Ok(report) => drop(format!("{report:?}")),
        Err(Error::Malformed(_)) => {}
        Err(other) => panic!("{what}: {other:?}"),
    }
}

fn read_all(bytes: &[u8], count: usize) {
    let Ok(reply) = Reply::parse(bytes) else {
        return;
    };
    let _ = (reply.is_ok(), reply.interface_version());
    let _ = format!("{:?}", reply.status());
    check("name", reply.name());
    check("text", reply.text());
    check("info", reply.info());
    check("passwd", reply.passwd());
    check("group", reply.group());
    check("gids", reply.gids());
    check("sids", reply.sids());
    check("sid", reply.sid());
    check("lookup", reply.lookup());
    check("ids", reply.ids(count));
    check("mapped_sids", reply.mapped_sids(count));
    check("names", reply.names());
    check("domains", reply.domains());
    check("domain_info", reply.domain_info());
    check("dcs", reply.dcs());
    check("passwd_batch", reply.passwd_batch());
    check("group_batch", reply.group_batch());
}

fn consistent(mut bytes: Vec<u8>) -> Vec<u8> {
    let length = bytes.len() as u32;
    bytes[0..4].copy_from_slice(&length.to_ne_bytes());
    bytes
}

fn read_all_sss(bytes: &[u8]) {
    let Ok(reply) = sss::Reply::parse(bytes) else {
        return;
    };
    let _ = (reply.command(), reply.errno());
    check("version", reply.version());
    check("passwd", reply.passwd());
    check("group", reply.group());
    check("passwd_batch", reply.passwd_batch());
    check("group_batch", reply.group_batch());
    check("gids", reply.gids());
    check("sid", reply.sid());
    check("name", reply.name());
    check("id", reply.id());
    check("attributes", reply.attributes());
    check("account", reply.account());
}

#[test]
fn every_sss_reader_survives_hostile_replies() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for _ in 0..20000 {
        let n = rng.below(64);
        let _ = sss::Reply::parse(&rng.bytes(n));
        let _ = sss::Reply::body_len(&rng.bytes(n));

        let n = 16 + rng.below(300);
        read_all_sss(&consistent(rng.bytes(n)));

        let mut bytes = vec![0; 16];
        let count = rng.below(4) as u32;
        let kind = rng.below(5) as u32;
        bytes.extend_from_slice(&count.to_ne_bytes());
        bytes.extend_from_slice(&[0; 4]);
        if rng.below(2) == 0 {
            bytes.extend_from_slice(&kind.to_ne_bytes());
        }
        let n = rng.below(200);
        bytes.extend_from_slice(&rng.text(n));
        read_all_sss(&consistent(bytes));
    }
}

#[test]
fn every_reader_survives_hostile_responses() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3000 {
        let n = rng.below(6000);
        let _ = Reply::parse(&rng.bytes(n));
        let _ = Reply::extra_len(&rng.bytes(n));

        let n = 4008 + rng.below(3000);
        let count = rng.below(8);
        read_all(&consistent(rng.bytes(n)), count);

        let mut bytes = rng.bytes(4008);
        let entries = rng.below(6) as u32;
        bytes[8..12].copy_from_slice(&entries.to_ne_bytes());
        let n = rng.below(3000);
        bytes.extend_from_slice(&rng.text(n));
        read_all(&consistent(bytes), count);

        let mut bytes = rng.text(4008);
        let n = rng.below(600);
        bytes.extend_from_slice(&rng.text(n));
        read_all(&consistent(bytes), count);
    }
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
    for _ in 0..1000 {
        for (reply, fields) in [(&group, &GROUP_FIELDS[..]), (&sid, &SID_FIELDS)] {
            let mut bytes = reply.clone();
            let field = &fields[rng.below(fields.len())];
            let at = field.start + rng.below(field.len());
            bytes[at] = rng.next() as u8;
            read_all(&bytes, rng.below(8));
        }
    }
}
