// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! Finding a domain controller as [MS-ADTS] 6.3.6 describes, without I/O.
//!
//! [`Search`] decides what to look up and whom to ping. It asks for the addresses of the DCs that an SRV name
//! of [MS-ADTS] 6.3.6.1 lists, then for a round of pings to them, until it has a DC or has no name left to
//! try. [`Pings`] is one round. It sends the LDAP ping to each address a moment after the last, and takes the
//! first reply that answers as asked. A driver looks the names up, sends, waits and receives, and passes on
//! what comes back. It supplies the time and the message id of each round, so nothing here reads a clock or a
//! source of random numbers.

use std::collections::HashSet;
use std::net::{SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::ping::{DcFlags, LOGON_SAM_LOGON_RESPONSE_EX, Netlogon, Ping, netlogon};

/// How long a DC has the ping to itself before the next is pinged as well, unless a driver says otherwise.
pub const STAGGER: Duration = Duration::from_millis(100);

/// How long a round waits for an answer after its last ping is sent, unless a driver says otherwise.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// A domain controller that answered a ping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainController {
    /// Where it answered from. The port is the one its SRV record gives,
    /// which is LDAP's.
    pub address: SocketAddr,
    /// Its reply.
    pub netlogon: Netlogon,
}

fn domain_dcs(domain: &str) -> String {
    format!("_ldap._tcp.dc._msdcs.{domain}")
}

fn site_dcs(site: &str, domain: &str) -> String {
    format!("_ldap._tcp.{site}._sites.dc._msdcs.{domain}")
}

/// What a [`Search`] needs next.
#[derive(Debug, PartialEq, Eq)]
pub enum Next<'a> {
    /// The addresses of the DCs that the SRV records of this name list, in the order of the records, for
    /// [`Search::resolved`].
    Resolve(&'a str),
    /// A round of [`Pings`] to these addresses, whose result goes to [`Search::pinged`].
    Ping(&'a [SocketAddr]),
    /// Nothing more. [`Search::finish`] gives the result.
    Done,
}

#[derive(Debug)]
enum State {
    Resolving,
    Pinging(Vec<SocketAddr>),
    Done(Box<Result<DomainController>>),
}

/// The search for a domain controller of a domain that has every flag needed.
///
/// The DCs of a site are tried first where one is given, and then the domain's. A failure to look up a site's
/// records gives way to the domain's, since a site is a preference. When no site is given and the DC found
/// says that the client is in a site of its own and that it is not the closest, the DCs of that site are
/// tried, and then the domain's again. The DC first found stands if they give none. DCs that the domain is
/// already known by may be tried before any of that, as [`Search::first`] says.
#[derive(Debug)]
pub struct Search {
    domain: String,
    needs: DcFlags,
    wanted: Option<String>,
    site: bool,
    remembered: bool,
    names: Vec<String>,
    at: usize,
    state: State,
    fallback: Option<DomainController>,
}

impl Search {
    /// A search of `domain`, or of `site` in it first, for a DC with every flag of `needs`.
    pub fn new(domain: &str, site: Option<&str>, needs: DcFlags) -> Search {
        let mut names = Vec::new();
        if let Some(site) = site {
            names.push(site_dcs(site, domain));
        }
        names.push(domain_dcs(domain));
        Search {
            domain: domain.to_owned(),
            needs,
            wanted: site.map(str::to_owned),
            site: site.is_some(),
            remembered: false,
            names,
            at: 0,
            state: State::Resolving,
            fallback: None,
        }
    }

    /// The domain searched.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The flags that a DC must have.
    pub fn needs(&self) -> DcFlags {
        self.needs
    }

    /// Try the DCs at `addresses` in one round before any SRV records are looked up. They are DCs that the
    /// domain is already known by, as a cache keeps them. One that answers as asked ends the search if it is
    /// in the site asked for, or where none was asked, if it does not say that the client is in another site
    /// than its own. Otherwise the search goes on as if they had not been tried. A search that has started
    /// already passes them over.
    pub fn first(&mut self, addresses: Vec<SocketAddr>) {
        let fresh = self.at == 0 && self.fallback.is_none() && matches!(self.state, State::Resolving);
        if fresh && !addresses.is_empty() {
            self.state = State::Pinging(addresses);
            self.remembered = true;
        }
    }

    /// Whether the round that [`Next::Ping`] gives is of the DCs that [`Search::first`] gave.
    pub fn remembering(&self) -> bool {
        self.remembered
    }

    /// What the search needs next.
    pub fn next(&self) -> Next<'_> {
        match &self.state {
            State::Resolving => Next::Resolve(&self.names[self.at]),
            State::Pinging(addresses) => Next::Ping(addresses),
            State::Done(_) => Next::Done,
        }
    }

    /// The addresses of the DCs of the name that [`Next::Resolve`] gave, or why they could not be had. No
    /// address at all gives way to the next name.
    pub fn resolved(&mut self, addresses: Result<Vec<SocketAddr>>) {
        if !matches!(self.state, State::Resolving) {
            return;
        }
        match addresses {
            Ok(addresses) if addresses.is_empty() => self.give_way(),
            Ok(addresses) => self.state = State::Pinging(addresses),
            Err(_) if self.at + 1 < self.names.len() => self.at += 1,
            Err(err) => self.end(Err(err)),
        }
    }

    /// The DC that the round of pings found, or none.
    pub fn pinged(&mut self, found: Option<DomainController>) {
        if !matches!(self.state, State::Pinging(_)) {
            return;
        }
        if std::mem::take(&mut self.remembered) {
            match found {
                Some(found) if self.settles(&found.netlogon) => self.end(Ok(found)),
                _ => self.state = State::Resolving,
            }
            return;
        }
        let Some(found) = found else {
            self.give_way();
            return;
        };
        let netlogon = &found.netlogon;
        if self.site || !elsewhere(netlogon) {
            self.end(Ok(found));
            return;
        }
        self.site = true;
        self.names = vec![
            site_dcs(&netlogon.client_site, &self.domain),
            domain_dcs(&self.domain),
        ];
        self.at = 0;
        self.fallback = Some(found);
        self.state = State::Resolving;
    }

    /// A round of pings that could not run, as when a socket fails. A round of the DCs that
    /// [`Search::first`] gave gives way to the SRV records.
    pub fn failed(&mut self, error: Error) {
        if !matches!(self.state, State::Pinging(_)) {
            return;
        }
        if std::mem::take(&mut self.remembered) {
            self.state = State::Resolving;
        } else {
            self.end(Err(error));
        }
    }

    fn settles(&self, netlogon: &Netlogon) -> bool {
        match &self.wanted {
            Some(site) => netlogon.dc_site.eq_ignore_ascii_case(site),
            None => !elsewhere(netlogon),
        }
    }

    /// The DC found, once [`Search::next`] gives [`Next::Done`]. Before then it is [`Error::Invalid`].
    pub fn finish(self) -> Result<DomainController> {
        match self.state {
            State::Done(result) => *result,
            _ => Err(Error::Invalid("a search that has not ended")),
        }
    }

    fn give_way(&mut self) {
        if self.at + 1 < self.names.len() {
            self.at += 1;
            self.state = State::Resolving;
        } else {
            self.end(Err(Error::NoDomainController));
        }
    }

    fn end(&mut self, result: Result<DomainController>) {
        let result = match (result, self.fallback.take()) {
            (Err(_), Some(fallback)) => Ok(fallback),
            (result, _) => result,
        };
        self.state = State::Done(Box::new(result));
    }
}

fn elsewhere(netlogon: &Netlogon) -> bool {
    !netlogon.client_site.is_empty()
        && !netlogon.client_site.eq_ignore_ascii_case(&netlogon.dc_site)
        && !netlogon.flags.contains(DcFlags::CLOSEST)
}

/// What a round of [`Pings`] needs next.
#[derive(Debug, PartialEq, Eq)]
pub enum Action<'a> {
    /// Send `datagram` to `to`, and pass a failure to [`Pings::send_failed`].
    Send {
        /// The DC.
        to: SocketAddr,
        /// The ping.
        datagram: &'a [u8],
    },
    /// Wait for a datagram until this moment, or with no limit where it is `None`, pass any that comes to
    /// [`Pings::received`], and ask again.
    Wait(Option<Instant>),
    /// The round is over for good. [`Pings::finish`] gives the DC that answered as asked, or none.
    Done,
}

/// One round of LDAP pings, [MS-ADTS] 6.3.3, under one message id.
///
/// A DC has the ping to itself for the stagger before the next is pinged as well. The round waits for the
/// timeout after the last ping is sent, and ends early once every DC has been pinged and has answered or
/// could not be reached. A reply counts only from an address that was pinged, under the round's message id
/// and before the round ends, and only where it names the domain pinged as the DC's own, since [MS-ADTS]
/// 6.3.3.2 has a DC answer for the domain that a ping names. A stagger or a timeout that the clock cannot add
/// to the time never runs out.
#[derive(Debug)]
pub struct Pings {
    domain: String,
    request: Vec<u8>,
    message_id: u32,
    nt_version: u32,
    needs: Option<DcFlags>,
    addresses: Vec<SocketAddr>,
    answered: Vec<bool>,
    replied: Vec<bool>,
    sent: usize,
    next_send: Option<Instant>,
    deadline: Option<Instant>,
    stagger: Duration,
    timeout: Duration,
    found: Option<DomainController>,
    over: bool,
}

impl Pings {
    /// A round of pings about `domain` to `addresses`, an address given twice pinged once, under
    /// `message_id`, which is from 1 to 2^31 - 1. It takes the first logon response with every flag of
    /// `needs`, or the first reply of any form where `needs` is `None`. The first ping goes at the first
    /// [`Pings::poll`].
    pub fn new(
        domain: &str,
        addresses: &[SocketAddr],
        message_id: u32,
        needs: Option<DcFlags>,
        stagger: Duration,
        timeout: Duration,
    ) -> Result<Pings> {
        let ping = Ping::for_domain(domain);
        let request = ping.encode(message_id)?;
        let mut seen = HashSet::new();
        let addresses: Vec<SocketAddr> = addresses
            .iter()
            .copied()
            .filter(|address| seen.insert(*address))
            .collect();
        Ok(Pings {
            domain: domain.to_owned(),
            request,
            message_id,
            nt_version: ping.nt_version,
            needs,
            answered: vec![false; addresses.len()],
            replied: vec![false; addresses.len()],
            addresses,
            sent: 0,
            next_send: None,
            deadline: None,
            stagger,
            timeout,
            found: None,
            over: false,
        })
    }

    /// What the round needs at `now`.
    pub fn poll(&mut self, now: Instant) -> Action<'_> {
        if self.over || self.found.is_some() {
            return Action::Done;
        }
        let unsent = self.sent < self.addresses.len();
        if unsent && (self.sent == 0 || self.next_send.is_some_and(|at| now >= at)) {
            let to = self.addresses[self.sent];
            self.sent += 1;
            self.next_send = now.checked_add(self.stagger);
            self.deadline = now.checked_add(self.timeout);
            return Action::Send {
                to,
                datagram: &self.request,
            };
        }
        if unsent {
            return Action::Wait(self.next_send);
        }
        if self.answered.iter().all(|done| *done) || self.deadline.is_some_and(|at| now >= at) {
            self.over = true;
            return Action::Done;
        }
        Action::Wait(self.deadline)
    }

    /// The DC that answered as asked, or none, once [`Pings::poll`] gives [`Action::Done`].
    pub fn finish(self) -> Option<DomainController> {
        self.found
    }

    /// The DCs that were pinged and sent no reply to the round, those that could not be reached among them.
    pub fn silent(&self) -> Vec<SocketAddr> {
        (0..self.sent)
            .filter(|at| !self.replied[*at])
            .map(|at| self.addresses[at])
            .collect()
    }

    /// The ping to `to` could not be sent, so no answer will come from it.
    pub fn send_failed(&mut self, to: SocketAddr) {
        if let Some(index) = self.index(to) {
            self.answered[index] = true;
        }
    }

    /// A datagram from `from`. One from an address that was not pinged is passed over. One that holds no
    /// reply to the round, or a reply of another form, without a flag needed or for another domain, means
    /// that DC has answered.
    pub fn received(&mut self, from: SocketAddr, datagram: &[u8]) {
        if self.over || self.found.is_some() {
            return;
        }
        let Some(index) = self.index(from) else {
            return;
        };
        self.answered[index] = true;
        let value = match netlogon(datagram, self.message_id) {
            Ok(value) => {
                self.replied[index] = true;
                value
            }
            Err(_) => return,
        };
        let Some(value) = value else {
            return;
        };
        let Ok(reply) = Netlogon::decode(&value, self.nt_version) else {
            return;
        };
        if !same_domain(&reply.domain, &self.domain) {
            return;
        }
        let wanted = self
            .needs
            .is_none_or(|needs| reply.opcode == LOGON_SAM_LOGON_RESPONSE_EX && reply.flags.contains(needs));
        if wanted {
            self.found = Some(DomainController {
                address: self.addresses[index],
                netlogon: reply,
            });
        }
    }

    fn index(&self, address: SocketAddr) -> Option<usize> {
        let address = unmapped(address);
        self.addresses[..self.sent]
            .iter()
            .position(|pinged| unmapped(*pinged) == address)
    }
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => address,
        },
        address => address,
    }
}

pub(crate) fn same_domain(one: &str, other: &str) -> bool {
    fn bare(name: &str) -> &str {
        name.strip_suffix('.').unwrap_or(name)
    }
    bare(one).eq_ignore_ascii_case(bare(other))
}
