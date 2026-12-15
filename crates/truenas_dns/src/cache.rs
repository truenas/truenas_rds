// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! [`Cache`]: what the lookups of a host's processes keep for each other, in an LMDB environment.
//!
//! The environment holds tables of entries that expire. `client::Resolver` keeps the addresses of hosts in
//! one, and other crates keep tables of their own beside it through [`Cache::table`].
//!
//! An entry is a version byte, the second it was stored and the second it expires, and then its payload. Each
//! second is eight bytes, big-endian, counted from the Unix epoch, since the wall clock is the one clock that
//! every process reads. An entry counts from the second it was stored until the second it expires, so a clock
//! that is set back cannot stretch it.
//!
//! The payload of a host's entry is its version, 1, then the canonical name after its length, then the count
//! of addresses and each address after its tag, 6 or 4. The length and the count are two bytes each,
//! big-endian.
//!
//! LMDB maps the environment's pages and trusts what they hold, so the directory must be one that only the
//! processes which share the cache can modify. A store is a commit that waits for the disk, so a caller on a
//! loop runs it on the loop's pool.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use truenas_mdb::{Db, Env, EnvOptions, MdbCode};

use crate::answer::HostAnswers;
use crate::error::{Error, Result};

/// The directory of the cache of [`Cache::system`], whose entries outlast a reboot until they expire.
pub const CACHE_DIR: &str = "/var/lib/truenas_resolve";

/// How long the addresses of a host are kept, unless [`Cache::set_hosts_lifetime`] says otherwise. The TTL
/// of their records bounds them as well.
pub const HOSTS_LIFETIME: Duration = Duration::from_secs(660);

/// The table of the addresses of hosts.
pub const HOSTS: &str = "dns.hosts";

const VERSION: u8 = 1;

const HEADER_LEN: usize = 1 + 2 * size_of::<u64>();

const MAP_SIZE: usize = 64 << 20;

const MAX_TABLES: u32 = 16;

const HOST_VERSION: u8 = 1;

const V4: u8 = 4;
const V6: u8 = 6;

/// A cache of lookups, in an LMDB environment that every process which opens its directory shares.
#[derive(Clone)]
pub struct Cache {
    env: Env,
    hosts: Table,
    hosts_lifetime: Duration,
}

impl Cache {
    /// The cache in [`CACHE_DIR`].
    pub fn system() -> Result<Cache> {
        Cache::open(CACHE_DIR)
    }

    /// The cache in the directory `path`, which is made with mode 0700 where it is not there yet.
    pub fn open(path: impl AsRef<Path>) -> Result<Cache> {
        let options = EnvOptions {
            map_size: MAP_SIZE,
            max_dbs: MAX_TABLES,
            ..EnvOptions::default()
        };
        let env = Env::open_with(path, &options).map_err(Error::Cache)?;
        let hosts = Table::create(&env, HOSTS)?;
        Ok(Cache {
            env,
            hosts,
            hosts_lifetime: HOSTS_LIFETIME,
        })
    }

    /// The table `name`, which is made where it is not there yet. A table's name starts with the name of the
    /// crate that keeps it, as `dns.hosts` does, so that two crates cannot share one by chance.
    pub fn table(&self, name: &str) -> Result<Table> {
        Table::create(&self.env, name)
    }

    /// Set how long the addresses of a host are kept at most.
    pub fn set_hosts_lifetime(&mut self, lifetime: Duration) {
        self.hosts_lifetime = lifetime;
    }

    /// How long the addresses of a host are kept at most.
    pub fn hosts_lifetime(&self) -> Duration {
        self.hosts_lifetime
    }

    /// The addresses that DNS gave the host `name`, where their entry counts at `now`. A name matches
    /// whatever its case, with or without a trailing dot. The answers of DNS are not kept, so `v6` and `v4`
    /// are `None`.
    pub fn host(&self, name: &str, now: SystemTime) -> Result<Option<HostAnswers>> {
        let key = host_key(name);
        if key.is_empty() {
            return Ok(None);
        }
        Ok(self.hosts.get(&key, now)?.and_then(|payload| read_host(&payload)))
    }

    /// Keep `found`, the addresses that DNS gave the host `name` at `now`, until the lowest TTL of its
    /// answers or the lifetime of hosts runs out, whichever comes first. Addresses that did not come from DNS
    /// have no TTL and are not kept, and neither are answers whose TTL is zero, RFC 1035 §3.2.1. Whether they
    /// were kept.
    pub fn store_host(&self, name: &str, found: &HostAnswers, now: SystemTime) -> Result<bool> {
        let key = host_key(name);
        let ttl = [found.v6.as_ref(), found.v4.as_ref()]
            .into_iter()
            .flatten()
            .map(|answer| answer.ttl)
            .min();
        let (Some(ttl), Some(payload)) = (ttl, host_payload(found)) else {
            return Ok(false);
        };
        if key.is_empty() || found.addresses.is_empty() {
            return Ok(false);
        }
        let lifetime = self.hosts_lifetime.min(Duration::from_secs(u64::from(ttl)));
        self.hosts.put(&key, &payload, now, lifetime)
    }

    /// Remove the entries of every table that do not count at `now`, and give how many there were.
    pub fn purge(&self, now: SystemTime) -> Result<usize> {
        purge(&self.env, now)
    }
}

impl fmt::Debug for Cache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cache")
            .field("env", &self.env)
            .field("hosts_lifetime", &self.hosts_lifetime)
            .finish()
    }
}

/// A table of a [`Cache`], whose entries expire.
#[derive(Clone)]
pub struct Table {
    db: Db,
}

impl Table {
    fn create(env: &Env, name: &str) -> Result<Table> {
        Ok(Table {
            db: Db::create(env, name).map_err(Error::Cache)?,
        })
    }

    /// The payload stored under `key`, where its entry counts at `now`. An entry of another layout does not
    /// count.
    pub fn get(&self, key: &[u8], now: SystemTime) -> Result<Option<Vec<u8>>> {
        let value = self.db.get(key).map_err(Error::Cache)?;
        Ok(value.and_then(|value| payload(&value, seconds(now)).map(<[u8]>::to_vec)))
    }

    /// Store `payload` under `key` at `now`, to count for the whole seconds of `lifetime`, in place of what
    /// was there. A lifetime under a second stores nothing. Where the environment is full, the entries that
    /// do not count are removed and the store is tried once more. Whether it was stored.
    pub fn put(&self, key: &[u8], payload: &[u8], now: SystemTime, lifetime: Duration) -> Result<bool> {
        let stored = seconds(now);
        if lifetime.as_secs() == 0 {
            return Ok(false);
        }
        let expires = stored.saturating_add(lifetime.as_secs());
        let mut value = Vec::with_capacity(HEADER_LEN + payload.len());
        value.push(VERSION);
        value.extend_from_slice(&stored.to_be_bytes());
        value.extend_from_slice(&expires.to_be_bytes());
        value.extend_from_slice(payload);
        match self.db.put(key, &value) {
            Err(truenas_mdb::Error::Mdb(MdbCode::MapFull)) => {
                purge(self.db.env(), now)?;
                self.db.put(key, &value).map_err(Error::Cache)?;
            }
            stored => stored.map_err(Error::Cache)?,
        }
        Ok(true)
    }

    /// Remove the entry under `key`, and give whether there was one.
    pub fn remove(&self, key: &[u8]) -> Result<bool> {
        self.db.del(key).map_err(Error::Cache)
    }

    /// Remove the entries of the table that do not count at `now`, and give how many there were.
    pub fn purge(&self, now: SystemTime) -> Result<usize> {
        purge_table(self.db.env(), &self.db, seconds(now))
    }
}

impl fmt::Debug for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Table").field("name", &self.db.name()).finish()
    }
}

fn seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

fn payload(value: &[u8], now: u64) -> Option<&[u8]> {
    let (header, payload) = value.split_at_checked(HEADER_LEN)?;
    let (version, times) = header.split_first()?;
    let (stored, expires) = times.split_at(size_of::<u64>());
    let stored = u64::from_be_bytes(stored.try_into().ok()?);
    let expires = u64::from_be_bytes(expires.try_into().ok()?);
    (*version == VERSION && stored <= now && now < expires).then_some(payload)
}

fn purge(env: &Env, now: SystemTime) -> Result<usize> {
    let mut names = Vec::new();
    Db::main(env)
        .and_then(|main| {
            main.scan(|name, _| {
                names.push(name.to_vec());
                std::ops::ControlFlow::<()>::Continue(())
            })
        })
        .map_err(Error::Cache)?;
    let mut removed = 0;
    for name in names {
        let Ok(name) = String::from_utf8(name) else {
            continue;
        };
        let db = Db::open(env, &name).map_err(Error::Cache)?;
        removed += purge_table(env, &db, seconds(now))?;
    }
    Ok(removed)
}

fn purge_table(env: &Env, db: &Db, now: u64) -> Result<usize> {
    env.write(|txn| {
        let mut stale = Vec::new();
        {
            let mut cursor = txn.cursor(db)?;
            let mut pair = cursor.first()?;
            while let Some((key, value)) = pair {
                if payload(value, now).is_none() {
                    stale.push(key.to_vec());
                }
                pair = cursor.next()?;
            }
        }
        for key in &stale {
            txn.del(db, key)?;
        }
        Ok(stale.len())
    })
    .map_err(Error::Cache)
}

fn host_key(name: &str) -> Vec<u8> {
    name.strip_suffix('.')
        .unwrap_or(name)
        .to_ascii_lowercase()
        .into_bytes()
}

fn host_payload(found: &HostAnswers) -> Option<Vec<u8>> {
    let name = found.canonical_name.as_bytes();
    let mut bytes = vec![HOST_VERSION];
    bytes.extend_from_slice(&u16::try_from(name.len()).ok()?.to_be_bytes());
    bytes.extend_from_slice(name);
    bytes.extend_from_slice(&u16::try_from(found.addresses.len()).ok()?.to_be_bytes());
    for address in &found.addresses {
        match address {
            IpAddr::V4(ip) => {
                bytes.push(V4);
                bytes.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                bytes.push(V6);
                bytes.extend_from_slice(&ip.octets());
            }
        }
    }
    Some(bytes)
}

fn read_host(bytes: &[u8]) -> Option<HostAnswers> {
    let mut rest = bytes;
    let mut take = |count: usize| -> Option<&[u8]> {
        let (taken, after) = rest.split_at_checked(count)?;
        rest = after;
        Some(taken)
    };
    if take(1)? != [HOST_VERSION] {
        return None;
    }
    let length = u16::from_be_bytes(take(2)?.try_into().ok()?);
    let canonical_name = std::str::from_utf8(take(usize::from(length))?).ok()?.to_owned();
    let count = u16::from_be_bytes(take(2)?.try_into().ok()?);
    let mut addresses = Vec::new();
    for _ in 0..count {
        let address = match take(1)? {
            [V4] => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(take(4)?).ok()?)),
            [V6] => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(take(16)?).ok()?)),
            _ => return None,
        };
        addresses.push(address);
    }
    (rest.is_empty() && !addresses.is_empty()).then_some(HostAnswers {
        canonical_name,
        addresses,
        v6: None,
        v4: None,
    })
}
