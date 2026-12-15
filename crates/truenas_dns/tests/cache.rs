// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The cache's entries and their lifetimes, and the layout of an entry.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use truenas_dns::cache::{Cache, HOSTS, HOSTS_LIFETIME};
use truenas_dns::{Answer, Data, Error, HostAnswers, Record, Response};
use truenas_mdb::{Db, Env, EnvOptions, MdbCode};

const T: u64 = 1_800_000_000;

/// RFC 1035 §3.2.2 and RFC 3596 §2.1.
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

const NAME: &str = "dc1.example.test";
const V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

fn scratch() -> TempDir {
    tempfile::tempdir().unwrap()
}

fn answer(rdtype: u16, data: Data, ttl: u32) -> Answer {
    let record = Record {
        name: NAME.to_owned(),
        class: 1,
        ttl,
        data,
    };
    Answer {
        qname: NAME.to_owned(),
        rdtype,
        canonical_name: NAME.to_owned(),
        records: vec![record.clone()],
        ttl,
        authenticated: false,
        nameserver: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
        response: Response {
            id: 1,
            truncated: false,
            opcode: 0,
            authentic_data: false,
            checking_disabled: false,
            rcode: 0,
            question: None,
            answers: vec![record],
            additional: Vec::new(),
        },
    }
}

fn found(v6_ttl: u32, v4_ttl: u32) -> HostAnswers {
    HostAnswers {
        canonical_name: NAME.to_owned(),
        addresses: vec![IpAddr::V6(V6), IpAddr::V4(V4)],
        v6: Some(answer(TYPE_AAAA, Data::Aaaa(V6), v6_ttl)),
        v4: Some(answer(TYPE_A, Data::A(V4), v4_ttl)),
    }
}

fn raw(env: &Env, table: &str, key: &[u8]) -> Option<Vec<u8>> {
    Db::open(env, table).unwrap().get(key).unwrap()
}

#[test]
fn an_entry_counts_from_its_store_until_it_expires() {
    let dir = scratch();
    let cache = Cache::open(dir.path()).unwrap();
    let table = cache.table("test.entries").unwrap();
    assert!(
        table
            .put(b"key", b"payload", at(T), Duration::from_secs(60))
            .unwrap()
    );
    assert_eq!(
        table.get(b"key", at(T)).unwrap().as_deref(),
        Some(&b"payload"[..])
    );
    assert_eq!(
        table.get(b"key", at(T + 59)).unwrap().as_deref(),
        Some(&b"payload"[..])
    );
    assert_eq!(table.get(b"key", at(T + 60)).unwrap(), None);
    assert_eq!(table.get(b"key", at(T - 1)).unwrap(), None);
}

/// The layout in the module doc of `cache`.
#[test]
fn the_layout_of_a_hosts_entry() {
    let dir = scratch();
    let cache = Cache::open(dir.path()).unwrap();
    assert!(cache.store_host(NAME, &found(300, 600), at(T)).unwrap());
    let mut expected = vec![1];
    expected.extend_from_slice(&T.to_be_bytes());
    expected.extend_from_slice(&(T + 300).to_be_bytes());
    expected.extend_from_slice(&[1, 0, 16]);
    expected.extend_from_slice(b"dc1.example.test");
    expected.extend_from_slice(&[0, 2, 6]);
    expected.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend_from_slice(&[4, 192, 0, 2, 1]);
    let env = Env::open(dir.path()).unwrap();
    assert_eq!(raw(&env, HOSTS, NAME.as_bytes()), Some(expected));
    let host = cache.host(NAME, at(T + 299)).unwrap().unwrap();
    assert_eq!(host.canonical_name, NAME);
    assert_eq!(host.addresses, [IpAddr::V6(V6), IpAddr::V4(V4)]);
    assert_eq!((host.v6, host.v4), (None, None));
}

#[test]
fn the_lifetime_of_hosts_bounds_a_long_ttl() {
    let dir = scratch();
    let mut cache = Cache::open(dir.path()).unwrap();
    assert_eq!(HOSTS_LIFETIME, Duration::from_secs(660));
    cache.store_host(NAME, &found(3600, 3600), at(T)).unwrap();
    assert!(cache.host(NAME, at(T + 659)).unwrap().is_some());
    assert!(cache.host(NAME, at(T + 660)).unwrap().is_none());
    cache.set_hosts_lifetime(Duration::from_secs(30));
    cache.store_host(NAME, &found(3600, 3600), at(T)).unwrap();
    assert!(cache.host(NAME, at(T + 30)).unwrap().is_none());
}

/// RFC 4343.
#[test]
fn a_host_matches_whatever_its_case() {
    let dir = scratch();
    let cache = Cache::open(dir.path()).unwrap();
    cache
        .store_host("DC1.Example.TEST.", &found(300, 300), at(T))
        .unwrap();
    assert!(cache.host("dc1.example.test", at(T)).unwrap().is_some());
    assert!(cache.host("dc1.EXAMPLE.test.", at(T)).unwrap().is_some());
}

/// RFC 1035 §3.2.1.
#[test]
fn what_has_no_ttl_is_not_kept() {
    let dir = scratch();
    let cache = Cache::open(dir.path()).unwrap();
    let mut hosts_file = found(300, 300);
    (hosts_file.v6, hosts_file.v4) = (None, None);
    assert!(!cache.store_host(NAME, &hosts_file, at(T)).unwrap());
    assert!(!cache.store_host(NAME, &found(0, 300), at(T)).unwrap());
    assert!(cache.host(NAME, at(T)).unwrap().is_none());
}

#[test]
fn an_entry_of_another_layout_does_not_count() {
    let dir = scratch();
    let cache = Cache::open(dir.path()).unwrap();
    let env = Env::open(dir.path()).unwrap();
    let hosts = Db::open(&env, HOSTS).unwrap();
    let entry = |version: u8, payload: &[u8]| {
        let mut value = vec![version];
        value.extend_from_slice(&T.to_be_bytes());
        value.extend_from_slice(&(T + 60).to_be_bytes());
        value.extend_from_slice(payload);
        value
    };
    let mut payload = vec![1, 0, 1, b'h', 0, 1, 4, 192, 0, 2, 1];
    hosts.put(b"h", entry(1, &payload)).unwrap();
    assert!(cache.host("h", at(T)).unwrap().is_some());
    hosts.put(b"h", entry(2, &payload)).unwrap();
    assert!(cache.host("h", at(T)).unwrap().is_none());
    let mut corrupt = vec![payload[..payload.len() - 1].to_vec()];
    payload.push(0);
    corrupt.push(payload.clone());
    corrupt.push(vec![1, 0, 1, b'h', 0, 1, 5, 192, 0, 2, 1]);
    corrupt.push(vec![1, 0, 1, b'h', 0, 0]);
    corrupt.push(vec![2, 0, 1, b'h', 0, 1, 4, 192, 0, 2, 1]);
    for bytes in corrupt {
        hosts.put(b"h", entry(1, &bytes)).unwrap();
        assert!(cache.host("h", at(T)).unwrap().is_none(), "{bytes:?}");
    }
}

#[test]
fn purge_removes_what_does_not_count() {
    let dir = scratch();
    let cache = Cache::open(dir.path()).unwrap();
    let table = cache.table("test.entries").unwrap();
    table.put(b"short", b"1", at(T), Duration::from_secs(10)).unwrap();
    table.put(b"long", b"2", at(T), Duration::from_secs(100)).unwrap();
    cache.store_host(NAME, &found(10, 10), at(T)).unwrap();
    assert!(table.get(NAME.as_bytes(), at(T)).unwrap().is_none());
    assert_eq!(cache.purge(at(T + 50)).unwrap(), 2);
    let env = Env::open(dir.path()).unwrap();
    assert_eq!(raw(&env, "test.entries", b"short"), None);
    assert_eq!(raw(&env, HOSTS, NAME.as_bytes()), None);
    assert_eq!(
        table.get(b"long", at(T + 50)).unwrap().as_deref(),
        Some(&b"2"[..])
    );
    assert_eq!(table.purge(at(T + 100)).unwrap(), 1);
}

#[test]
fn a_full_cache_is_purged_and_the_store_tried_again() {
    let dir = scratch();
    let small = EnvOptions {
        map_size: 256 << 10,
        max_dbs: 16,
        ..EnvOptions::default()
    };
    let _env = Env::open_with(dir.path(), &small).unwrap();
    let cache = Cache::open(dir.path()).unwrap();
    let table = cache.table("test.entries").unwrap();
    let payload = [0; 1024];
    let mut full = false;
    for key in 0..10_000_u32 {
        match table.put(&key.to_be_bytes(), &payload, at(T), Duration::from_secs(1)) {
            Ok(_) => {}
            Err(Error::Cache(err)) if err.as_mdb() == Some(MdbCode::MapFull) => {
                full = true;
                break;
            }
            Err(err) => panic!("{err}"),
        }
    }
    assert!(full, "the environment never filled");
    assert!(
        table
            .put(b"after", &payload, at(T + 10), Duration::from_secs(60))
            .unwrap()
    );
    assert!(table.get(b"after", at(T + 10)).unwrap().is_some());
}
