// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [`DcCache`]: the domain controllers that the locator found and that clients used, in two tables of a
//! `truenas_dns` cache, which the processes of a host share.
//!
//! The locator's answer for a domain is kept under the domain's DNS name and under its NetBIOS name, so that
//! either finds it. It is the DC's address, then the NETLOGON_NT_VERSION options and the reply of [MS-ADTS]
//! 6.3.1.9 that [`Netlogon::encode`] writes. A DC that a client used, and the DC that joined this host to a
//! domain, are kept under the domain's DNS name as their addresses. Every entry starts with its version.
//!
//! An entry's key is its kind and then a name. The locator's answer is kept under `dns:` and the DNS name in
//! lower case, and under `netbios:` and the NetBIOS name in upper case. The DC that a client last used is
//! kept under `used:` and the DNS name in lower case, and the DC of a join under `join:` and the same name.
//!
//! An address is its tag and then its bytes in network order: 4 and four bytes, or 6 and sixteen bytes, then
//! the port in two bytes, and for IPv6 the scope in four bytes. Every number is big-endian.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::{Duration, SystemTime};

use truenas_dns::cache::{Cache, Table};

use crate::error::Result;
use crate::locate::DomainController;
use crate::ping::Netlogon;

/// How long the locator's answer for a domain is kept, unless [`DcCache::set_located_lifetime`] says
/// otherwise.
pub const LOCATED: Duration = Duration::from_secs(15 * 60);

/// How long the DC that a client last used is kept, unless [`DcCache::set_affinity_lifetime`] says
/// otherwise.
pub const AFFINITY: Duration = Duration::from_secs(900);

/// How long the DC that joined this host to a domain is kept, unless [`DcCache::set_join_lifetime`] says
/// otherwise. A join's changes reach the domain's other DCs only as they replicate.
pub const JOIN_AFFINITY: Duration = Duration::from_secs(3600);

/// The table of the locator's answers.
pub const LOCATED_TABLE: &str = "ad.located";

/// The table of the DCs that clients used and that joined this host to a domain.
pub const AFFINITY_TABLE: &str = "ad.affinity";

const VERSION: u8 = 1;

const V4: u8 = 4;
const V6: u8 = 6;

const DNS: &str = "dns:";
const NETBIOS: &str = "netbios:";
const JOIN: &str = "join:";
const USED: &str = "used:";

/// The domain controllers that the locator found and that clients used, which a [`Cache`] keeps.
#[derive(Clone, Debug)]
pub struct DcCache {
    located: Table,
    affinity: Table,
    located_lifetime: Duration,
    affinity_lifetime: Duration,
    join_lifetime: Duration,
}

impl DcCache {
    /// The DCs that `cache` keeps, in tables that are made where they are not there yet.
    pub fn new(cache: &Cache) -> Result<DcCache> {
        Ok(DcCache {
            located: cache.table(LOCATED_TABLE)?,
            affinity: cache.table(AFFINITY_TABLE)?,
            located_lifetime: LOCATED,
            affinity_lifetime: AFFINITY,
            join_lifetime: JOIN_AFFINITY,
        })
    }

    /// Set how long the locator's answer for a domain is kept.
    pub fn set_located_lifetime(&mut self, lifetime: Duration) {
        self.located_lifetime = lifetime;
    }

    /// Set how long the DC that a client last used is kept.
    pub fn set_affinity_lifetime(&mut self, lifetime: Duration) {
        self.affinity_lifetime = lifetime;
    }

    /// Set how long the DC of a join is kept.
    pub fn set_join_lifetime(&mut self, lifetime: Duration) {
        self.join_lifetime = lifetime;
    }

    /// The DC that the locator last found for the domain `name`, its DNS name or its NetBIOS name, where the
    /// entry counts at `now`. A name matches whatever its case.
    pub fn located(&self, name: &str, now: SystemTime) -> Result<Option<DomainController>> {
        for key in [dns_key(DNS, name), netbios_key(name)] {
            if let Some(found) = self
                .located
                .get(&key, now)?
                .and_then(|payload| read_located(&payload))
            {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    /// Keep `found`, the DC that the locator found for `domain` at `now`, under `domain`, under the DNS name
    /// that the DC gives the domain where that is another, and under the domain's NetBIOS name. A reply that
    /// cannot be encoded is not kept. Whether it was kept.
    pub fn store_located(&self, domain: &str, found: &DomainController, now: SystemTime) -> Result<bool> {
        let Ok((netlogon, asked)) = found.netlogon.encode() else {
            return Ok(false);
        };
        let mut payload = vec![VERSION];
        write_address(&mut payload, found.address);
        payload.extend_from_slice(&asked.to_be_bytes());
        payload.extend_from_slice(&netlogon);
        let mut keys = vec![dns_key(DNS, domain), dns_key(DNS, &found.netlogon.domain)];
        keys.dedup();
        if !found.netlogon.netbios_domain.is_empty() {
            keys.push(netbios_key(&found.netlogon.netbios_domain));
        }
        let mut kept = false;
        for key in keys {
            kept |= self.located.put(&key, &payload, now, self.located_lifetime)?;
        }
        Ok(kept)
    }

    /// Keep `address`, a DC of `domain` that a client used at `now`, as the DC to try first.
    pub fn set_affinity(&self, domain: &str, address: SocketAddr, now: SystemTime) -> Result<bool> {
        self.keep_address(&dns_key(USED, domain), address, now, self.affinity_lifetime)
    }

    /// Keep `address`, the DC that joined this host to `domain` at `now`, as the DC to try before any other.
    pub fn set_join_affinity(&self, domain: &str, address: SocketAddr, now: SystemTime) -> Result<bool> {
        self.keep_address(&dns_key(JOIN, domain), address, now, self.join_lifetime)
    }

    /// The DCs of `domain` to try first at `now`, each once: the DC of a join, the DC that a client last used
    /// and the DC that the locator last found, in that order.
    pub fn first(&self, domain: &str, now: SystemTime) -> Result<Vec<SocketAddr>> {
        let mut first = Vec::new();
        for key in [dns_key(JOIN, domain), dns_key(USED, domain)] {
            if let Some(address) = self
                .affinity
                .get(&key, now)?
                .and_then(|payload| read_affinity(&payload))
            {
                first.push(address);
            }
        }
        let located = self.located.get(&dns_key(DNS, domain), now)?;
        if let Some(found) = located.and_then(|payload| read_located(&payload)) {
            first.push(found.address);
        }
        let mut seen = Vec::new();
        first.retain(|address| {
            let new = !seen.contains(address);
            seen.push(*address);
            new
        });
        Ok(first)
    }

    /// Remove the entries of `domain` that name the DC at `address`, which did not answer. The locator's
    /// answer goes under each of the domain's names.
    pub fn forget(&self, domain: &str, address: SocketAddr, now: SystemTime) -> Result<()> {
        for key in [dns_key(JOIN, domain), dns_key(USED, domain)] {
            let payload = self.affinity.get(&key, now)?;
            if payload.and_then(|payload| read_affinity(&payload)) == Some(address) {
                self.affinity.remove(&key)?;
            }
        }
        let located = self.located.get(&dns_key(DNS, domain), now)?;
        if let Some(found) = located.and_then(|payload| read_located(&payload))
            && found.address == address
        {
            let mut keys = vec![
                dns_key(DNS, domain),
                dns_key(DNS, &found.netlogon.domain),
                netbios_key(&found.netlogon.netbios_domain),
            ];
            keys.dedup();
            for key in keys {
                self.located.remove(&key)?;
            }
        }
        Ok(())
    }

    fn keep_address(
        &self,
        key: &[u8],
        address: SocketAddr,
        now: SystemTime,
        lifetime: Duration,
    ) -> Result<bool> {
        let mut payload = vec![VERSION];
        write_address(&mut payload, address);
        Ok(self.affinity.put(key, &payload, now, lifetime)?)
    }
}

fn dns_key(prefix: &str, name: &str) -> Vec<u8> {
    let name = name.strip_suffix('.').unwrap_or(name);
    format!("{prefix}{}", name.to_ascii_lowercase()).into_bytes()
}

fn netbios_key(name: &str) -> Vec<u8> {
    format!("{NETBIOS}{}", name.to_ascii_uppercase()).into_bytes()
}

fn write_address(bytes: &mut Vec<u8>, address: SocketAddr) {
    match address {
        SocketAddr::V4(v4) => {
            bytes.push(V4);
            bytes.extend_from_slice(&v4.ip().octets());
            bytes.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            bytes.push(V6);
            bytes.extend_from_slice(&v6.ip().octets());
            bytes.extend_from_slice(&v6.port().to_be_bytes());
            bytes.extend_from_slice(&v6.scope_id().to_be_bytes());
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn address(&mut self) -> Option<SocketAddr> {
        match self.array::<1>()? {
            [V4] => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                let port = u16::from_be_bytes(self.array()?);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            [V6] => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                let port = u16::from_be_bytes(self.array()?);
                let scope = u32::from_be_bytes(self.array()?);
                Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope)))
            }
            _ => None,
        }
    }
}

fn read_located(payload: &[u8]) -> Option<DomainController> {
    let mut reader = Reader(payload);
    if reader.array::<1>()? != [VERSION] {
        return None;
    }
    let address = reader.address()?;
    let asked = u32::from_be_bytes(reader.array()?);
    let netlogon = Netlogon::decode(reader.0, asked).ok()?;
    Some(DomainController { address, netlogon })
}

fn read_affinity(payload: &[u8]) -> Option<SocketAddr> {
    let mut reader = Reader(payload);
    if reader.array::<1>()? != [VERSION] {
        return None;
    }
    let address = reader.address()?;
    reader.0.is_empty().then_some(address)
}
