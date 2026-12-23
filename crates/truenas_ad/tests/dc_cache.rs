// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the cache of DCs keeps, under which names and for how long, and the layout of its entries.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use truenas_ad::cache::{AFFINITY, AFFINITY_TABLE, DcCache, JOIN_AFFINITY, LOCATED, LOCATED_TABLE};
use truenas_ad::ping::NT_VERSION_5EX;
use truenas_ad::{DomainController, Netlogon};
use truenas_dns::cache::Cache;

const T: u64 = 1_800_000_000;

const DOMAIN: &str = "ad.test";

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn address(last: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 389))
}

/// RFC 1035 §3.1.
fn name(text: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in text.split('.').filter(|label| !label.is_empty()) {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

/// [MS-ADTS] 6.3.1.9.
fn reply() -> Vec<u8> {
    let mut bytes = vec![23, 0, 0, 0, 0x18, 0, 0, 0];
    bytes.extend_from_slice(&[0; 16]);
    for text in [DOMAIN, DOMAIN, "dc1.ad.test", "ADTEST", "DC1", "", "Here", "Here"] {
        bytes.extend(name(text));
    }
    bytes.extend_from_slice(&[5, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    bytes
}

fn dc(address: SocketAddr) -> DomainController {
    DomainController {
        address,
        netlogon: Netlogon::decode(&reply(), NT_VERSION_5EX).unwrap(),
    }
}

fn open() -> (TempDir, Cache, DcCache) {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path()).unwrap();
    let dcs = DcCache::new(&cache).unwrap();
    (dir, cache, dcs)
}

/// [MS-ADTS] 6.3.1.9 and the layout in the module doc of `cache`.
#[test]
fn the_layout_of_an_answer_of_the_locator() {
    let (_dir, cache, dcs) = open();
    assert!(dcs.store_located(DOMAIN, &dc(address(1)), at(T)).unwrap());
    let mut expected = vec![2, 4, 192, 0, 2, 1, 0x01, 0x85, 0, 0, 0, 4];
    expected.extend(reply());
    let table = cache.table(LOCATED_TABLE).unwrap();
    assert_eq!(table.get(b"dns:ad.test", at(T)).unwrap(), Some(expected));
    assert_eq!(table.get(b"netbios:ADTEST", at(T)).unwrap(), None);
}

/// The layout in the module doc of `cache`.
#[test]
fn the_layout_of_an_affinity() {
    let (_dir, cache, dcs) = open();
    let v6 = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        389,
        0,
        2,
    ));
    dcs.set_affinity(DOMAIN, v6, at(T)).unwrap();
    let mut expected = vec![2, 6, 0xfe, 0x80];
    expected.extend_from_slice(&[0; 13]);
    expected.extend_from_slice(&[1, 0x01, 0x85, 0, 0, 0, 2]);
    let table = cache.table(AFFINITY_TABLE).unwrap();
    assert_eq!(table.get(b"used:ad.test", at(T)).unwrap(), Some(expected));
    assert_eq!(dcs.first(DOMAIN, at(T)).unwrap(), [v6]);
}

/// [MS-ADTS] 6.3.3.2, where a DC answers for the domain that the ping names.
#[test]
fn an_answer_is_kept_only_for_the_domain_that_it_names() {
    let (_dir, _cache, dcs) = open();
    assert_eq!(LOCATED, Duration::from_secs(15 * 60));
    assert!(!dcs.store_located("other.test", &dc(address(1)), at(T)).unwrap());
    for name in ["other.test", DOMAIN, "ADTEST"] {
        assert_eq!(dcs.located(name, at(T)).unwrap(), None, "{name}");
    }
    assert_eq!(dcs.first("other.test", at(T)).unwrap(), []);
    assert!(dcs.store_located("AD.Test.", &dc(address(1)), at(T)).unwrap());
    for name in [DOMAIN, "AD.TEST", "ad.test."] {
        let found = dcs.located(name, at(T + 899)).unwrap();
        assert_eq!(found, Some(dc(address(1))), "{name}");
    }
    assert_eq!(dcs.located("ADTEST", at(T)).unwrap(), None);
    assert_eq!(dcs.located(DOMAIN, at(T + 900)).unwrap(), None);
}

#[test]
fn the_dcs_to_try_first() {
    let (_dir, _cache, dcs) = open();
    assert_eq!(
        (AFFINITY, JOIN_AFFINITY),
        (Duration::from_secs(900), Duration::from_secs(3600))
    );
    dcs.store_located(DOMAIN, &dc(address(3)), at(T)).unwrap();
    dcs.set_affinity("AD.TEST", address(2), at(T)).unwrap();
    dcs.set_join_affinity(DOMAIN, address(1), at(T)).unwrap();
    assert_eq!(
        dcs.first(DOMAIN, at(T)).unwrap(),
        [address(1), address(2), address(3)]
    );
    assert_eq!(dcs.first(DOMAIN, at(T + 900)).unwrap(), [address(1)]);
    assert_eq!(dcs.first(DOMAIN, at(T + 3600)).unwrap(), []);
    dcs.set_affinity(DOMAIN, address(1), at(T)).unwrap();
    dcs.store_located(DOMAIN, &dc(address(1)), at(T)).unwrap();
    assert_eq!(dcs.first(DOMAIN, at(T)).unwrap(), [address(1)]);
}

#[test]
fn lifetimes_can_be_set() {
    let (_dir, _cache, mut dcs) = open();
    dcs.set_located_lifetime(Duration::from_secs(10));
    dcs.set_affinity_lifetime(Duration::from_secs(20));
    dcs.set_join_lifetime(Duration::from_secs(30));
    dcs.store_located(DOMAIN, &dc(address(3)), at(T)).unwrap();
    dcs.set_affinity(DOMAIN, address(2), at(T)).unwrap();
    dcs.set_join_affinity(DOMAIN, address(1), at(T)).unwrap();
    assert_eq!(dcs.first(DOMAIN, at(T + 10)).unwrap(), [address(1), address(2)]);
    assert_eq!(dcs.first(DOMAIN, at(T + 20)).unwrap(), [address(1)]);
    assert_eq!(dcs.first(DOMAIN, at(T + 30)).unwrap(), []);
}

#[test]
fn a_dc_that_did_not_answer_is_forgotten() {
    let (_dir, _cache, dcs) = open();
    dcs.store_located(DOMAIN, &dc(address(1)), at(T)).unwrap();
    dcs.set_join_affinity(DOMAIN, address(1), at(T)).unwrap();
    dcs.set_affinity(DOMAIN, address(2), at(T)).unwrap();
    dcs.forget(DOMAIN, address(1), at(T)).unwrap();
    assert_eq!(dcs.first(DOMAIN, at(T)).unwrap(), [address(2)]);
    assert_eq!(dcs.located(DOMAIN, at(T)).unwrap(), None);
    dcs.forget(DOMAIN, address(9), at(T)).unwrap();
    assert_eq!(dcs.first(DOMAIN, at(T)).unwrap(), [address(2)]);
}

#[test]
fn an_entry_of_another_layout_does_not_count() {
    let (_dir, cache, dcs) = open();
    let located = cache.table(LOCATED_TABLE).unwrap();
    let affinity = cache.table(AFFINITY_TABLE).unwrap();
    let lifetime = Duration::from_secs(60);
    for version in [1, 3] {
        let mut answer = vec![version, 4, 192, 0, 2, 1, 0x01, 0x85, 0, 0, 0, 4];
        answer.extend(reply());
        located.put(b"dns:ad.test", &answer, at(T), lifetime).unwrap();
        assert_eq!(dcs.located(DOMAIN, at(T)).unwrap(), None, "{version}");
    }
    for bytes in [
        &[2, 4, 192, 0, 2, 2, 0x01, 0x85, 0][..],
        &[2, 5, 192, 0, 2, 2, 0x01, 0x85],
        &[1, 4, 192, 0, 2, 2, 0x01, 0x85],
    ] {
        affinity.put(b"used:ad.test", bytes, at(T), lifetime).unwrap();
        assert_eq!(dcs.first(DOMAIN, at(T)).unwrap(), [], "{bytes:?}");
    }
    affinity
        .put(
            b"used:ad.test",
            &[2, 4, 192, 0, 2, 2, 0x01, 0x85],
            at(T),
            lifetime,
        )
        .unwrap();
    assert_eq!(dcs.first(DOMAIN, at(T)).unwrap(), [address(2)]);
}
