// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::fs;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::Path;
use std::time::Duration;

use crate::message::PORT;

/// The system's resolver configuration.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

const HOSTNAME: &str = "/proc/sys/kernel/hostname";

const NAMESERVER: &str = "nameserver";

const ZONE: char = '%';

const INTERFACES: &str = "/sys/class/net";

const INDEX: &str = "ifindex";

const NDOTS: usize = 1;

const MAX_NDOTS: usize = 15;

const MAX_TIMEOUT: u64 = 30;

const MAX_ATTEMPTS: u32 = 5;

/// What a `resolv.conf` gives a resolver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvConf {
    /// The nameservers of the `nameserver` lines on [`PORT`], in their order, as [`nameservers`] reads them.
    pub nameservers: Vec<SocketAddr>,
    /// The domains that a host name is asked under in turn. They come from the last `search` or `domain`
    /// line, or else from the host's own name.
    pub search: Vec<String>,
    /// The dots that a host name needs to be asked as it stands before the search list.
    pub ndots: usize,
    /// Whether `options trust-ad` asks for the AD bit and trusts it, as
    /// [`Dnssec::trust_ad`](crate::Dnssec::trust_ad) does.
    pub trust_ad: bool,
    /// Whether `options rotate` asks for the nameservers in turn, so that each query starts at the next.
    pub rotate: bool,
    /// The wait of `options timeout`, which is how long a nameserver has a query before the next is asked.
    pub timeout: Option<Duration>,
    /// The sendings of `options attempts`, which is how many times a nameserver is sent a query.
    pub attempts: Option<u32>,
}

impl ResolvConf {
    /// What the `resolv.conf` at `path` gives on this host.
    pub fn read(path: &Path) -> io::Result<ResolvConf> {
        let text = fs::read_to_string(path)?;
        let hostname = fs::read_to_string(HOSTNAME).unwrap_or_default();
        Ok(ResolvConf::parse_with_hostname(&text, hostname.trim()))
    }

    /// What the `resolv.conf` text `text` gives, with no search list where the text sets none.
    pub fn parse(text: &str) -> ResolvConf {
        ResolvConf::parse_with_hostname(text, "")
    }

    /// What the `resolv.conf` text `text` gives on the host named `hostname`. Where the text has no `search`
    /// or `domain` line, the search list is the host's domain, which is everything after the first dot of
    /// its name. Of `domain` and `search` lines the last wins, and a domain of `.` is the root, which adds
    /// nothing to a name. `options ndots` is held to 15. Lines that this crate does not use, and addresses
    /// that do not parse, are passed over. `options timeout` is held to 30 seconds and `options attempts` to
    /// between 1 and 5.
    pub fn parse_with_hostname(text: &str, hostname: &str) -> ResolvConf {
        let mut search: Option<Vec<String>> = None;
        let mut ndots = NDOTS;
        let mut trust_ad = false;
        let mut rotate = false;
        let mut timeout = None;
        let mut attempts = None;
        for line in text.lines() {
            let mut words = line.split_ascii_whitespace();
            match words.next() {
                Some("domain") => search = Some(domains(words.take(1))),
                Some("search") => search = Some(domains(words)),
                Some("options") => {
                    for option in words {
                        if let Some(Ok(dots)) = option.strip_prefix("ndots:").map(str::parse::<usize>) {
                            ndots = dots.min(MAX_NDOTS);
                        }
                        trust_ad |= option == "trust-ad";
                        rotate |= option == "rotate";
                        if let Some(Ok(seconds)) = option.strip_prefix("timeout:").map(str::parse::<u64>) {
                            timeout = Some(Duration::from_secs(seconds.min(MAX_TIMEOUT)));
                        }
                        if let Some(Ok(sendings)) = option.strip_prefix("attempts:").map(str::parse::<u32>) {
                            attempts = Some(sendings.clamp(1, MAX_ATTEMPTS));
                        }
                    }
                }
                _ => {}
            }
        }
        let search = search.unwrap_or_else(|| {
            let domain = hostname.split_once('.').map_or("", |(_, domain)| domain);
            domains(std::iter::once(domain))
        });
        ResolvConf {
            nameservers: nameservers(text),
            search,
            ndots,
            trust_ad,
            rotate,
            timeout,
            attempts,
        }
    }

    /// The names that a lookup of the host `name` asks in turn. A name with a trailing dot is asked as it
    /// stands alone. One with at least `ndots` dots is asked as it stands and then under each domain of the
    /// search list, and one with fewer is asked under the search list first.
    pub fn candidates(&self, name: &str) -> Vec<String> {
        if name.ends_with('.') {
            return vec![name.to_owned()];
        }
        let under = self.search.iter().map(|domain| format!("{name}.{domain}"));
        if name.matches('.').count() >= self.ndots {
            std::iter::once(name.to_owned()).chain(under).collect()
        } else {
            under.chain(std::iter::once(name.to_owned())).collect()
        }
    }
}

fn domains<'a>(words: impl Iterator<Item = &'a str>) -> Vec<String> {
    words
        .map(|domain| domain.strip_suffix('.').unwrap_or(domain))
        .filter(|domain| !domain.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The nameservers of the `nameserver` lines of `resolv.conf` text on [`PORT`], in their order. An IPv6
/// address may carry its zone after a `%`, RFC 4007 §11, as the index or the name of one of this host's
/// interfaces, and the zone becomes the nameserver's scope. Other lines, and addresses and zones that do not
/// parse, are passed over.
pub fn nameservers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == NAMESERVER).then_some(())?;
            nameserver(words.next()?)
        })
        .collect()
}

fn nameserver(word: &str) -> Option<SocketAddr> {
    let Some((address, zone)) = word.split_once(ZONE) else {
        return Some(SocketAddr::new(word.parse().ok()?, PORT));
    };
    let address: Ipv6Addr = address.parse().ok()?;
    let scope = if !zone.is_empty() && zone.bytes().all(|byte| byte.is_ascii_digit()) {
        zone.parse().ok()?
    } else {
        interface(zone)?
    };
    Some(SocketAddr::V6(SocketAddrV6::new(address, PORT, 0, scope)))
}

fn interface(name: &str) -> Option<u32> {
    if name.contains('/') {
        return None;
    }
    let index = fs::read_to_string(Path::new(INTERFACES).join(name).join(INDEX)).ok()?;
    index.trim().parse().ok()
}
