// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::rc::Rc;
#[cfg(feature = "cache")]
use std::time::SystemTime;
use std::time::{Duration, Instant};

use truenas_dns::client::Resolver;
use truenas_ldap::client::Loop;
use truenas_rds_common::event_loop::{later, random};
use truenas_ros::net::client::{SockId, TimerId, UdpOpts};

#[cfg(feature = "cache")]
use crate::cache::DcCache;
use crate::error::{Error, Result};
use crate::locate::{Action, DomainController, LDAP_PORT, Next, Pings, STAGGER, Search, TIMEOUT, Wanted};
use crate::ping::{DcFlags, MAX_MESSAGE_ID, Netlogon, Ping};

const RETRY: Duration = Duration::from_millis(5);

#[derive(Default)]
struct Outcome {
    found: Option<DomainController>,
    silent: Vec<SocketAddr>,
    unknown: bool,
}

type Answer = Box<dyn FnOnce(&mut Loop, Result<Outcome>)>;

type Found = Box<dyn FnOnce(&mut Loop, Result<DomainController>)>;

/// Finds domain controllers through DNS and the LDAP ping, on a loop.
///
/// The SRV lookups run on the loop, and so do the lookups of the addresses of the targets that a reply gave
/// none, all at once. Each DC is pinged over a UDP socket of the loop's that is connected to it, so a reply
/// from any other address is not read, and a DC that the kernel reports unreachable is given up on at once.
#[derive(Clone, Debug)]
pub struct Locator {
    resolver: Resolver,
    stagger: Duration,
    timeout: Duration,
    ping_port: u16,
    host: Option<String>,
    next_closest: bool,
    #[cfg(feature = "cache")]
    cache: Option<DcCache>,
}

impl Locator {
    /// A locator that asks `resolver` for the SRV records of [MS-ADTS] 6.3.6.1.
    pub fn new(resolver: Resolver) -> Locator {
        Locator {
            resolver,
            stagger: STAGGER,
            timeout: TIMEOUT,
            ping_port: LDAP_PORT,
            host: None,
            next_closest: false,
            #[cfg(feature = "cache")]
            cache: None,
        }
    }

    /// Set the client's NetBIOS name, which each ping carries as its `Host`, as [`Search::set_host`] says. A
    /// locator without one sends none.
    pub fn set_host(&mut self, host: Option<&str>) {
        self.host = host.map(str::to_owned);
    }

    /// Set whether a search that turns to the client's own site tries the next-closest site before the
    /// domain's DCs, the P flag of [MS-NRPC] 3.5.4.3.1. It is off unless this sets it.
    pub fn set_next_closest(&mut self, next_closest: bool) {
        self.next_closest = next_closest;
    }

    fn prepared(&self, mut search: Search) -> Search {
        search.set_ping_port(self.ping_port);
        if let Some(host) = &self.host {
            search.set_host(host);
        }
        search.set_next_closest(self.next_closest);
        search
    }

    /// Set the cache of the DCs that [`Locator::find`] tries first, and keeps what it finds in. A locator
    /// without one looks up the SRV records each time.
    #[cfg(feature = "cache")]
    pub fn set_cache(&mut self, cache: Option<DcCache>) {
        self.cache = cache;
    }

    /// The cache of the DCs found.
    #[cfg(feature = "cache")]
    pub fn cache(&self) -> Option<&DcCache> {
        self.cache.as_ref()
    }

    /// Set how long a DC has a ping to itself before the next is pinged as well.
    pub fn set_stagger(&mut self, stagger: Duration) {
        self.stagger = stagger;
    }

    /// Set how long the pings wait for an answer after the last is sent.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    /// Set the port that the DCs of a GC's or a KDC's records are pinged at, [`LDAP_PORT`] by default, as
    /// [`Search::set_ping_port`] says.
    pub fn set_ping_port(&mut self, port: u16) {
        self.ping_port = port;
    }

    /// Run `done` with a domain controller of `domain` that has every flag of `needs`, found as [`Search`]
    /// says.
    ///
    /// The DCs of `site` are tried first where it is given, and then the domain's. They are pinged in the
    /// order of their SRV records, each a moment after the last, and the first that answers as asked is
    /// taken. When no site is given and that DC says the client is in a site of its own, the DCs of that site
    /// are tried before it is taken.
    ///
    /// A locator with a cache pings the DCs that it keeps for the domain before it looks up any SRV records:
    /// the DC of a join, the DC that a client last used and the DC last found. One that answers as asked is
    /// taken if it is in the site asked for, or in the client's own where none was asked, as
    /// [`Search::first`] says. One that was pinged and sent no reply is forgotten. A DC that the SRV records
    /// give is kept in the cache, and a DC that the cache gave is kept no longer than it was.
    pub fn find(
        &self,
        lp: &mut Loop,
        domain: &str,
        site: Option<&str>,
        needs: DcFlags,
        done: impl FnOnce(&mut Loop, Result<DomainController>) + 'static,
    ) {
        let wanted = Wanted {
            needs,
            ..Wanted::default()
        };
        self.find_with(lp, domain, site, &wanted, done);
    }

    /// Run `done` with a domain controller of `domain` that is what `wanted` says, found as [`Locator::find`]
    /// finds one. A DC that has the flags of `wanted.prefers` is taken over one without them within a round
    /// of pings, and a search for an account passes over a DC that does not hold it.
    pub fn find_with(
        &self,
        lp: &mut Loop,
        domain: &str,
        site: Option<&str>,
        wanted: &Wanted,
        done: impl FnOnce(&mut Loop, Result<DomainController>) + 'static,
    ) {
        let mut search = self.prepared(Search::wanting(domain, site, wanted));
        self.remember(&mut search);
        Finding {
            locator: self.clone(),
            search,
            done: Box::new(done),
            from_cache: false,
            keeps: true,
        }
        .step(lp);
    }

    /// Run `done` with a domain controller of the domain whose GUID is `guid` in the forest `forest`, found
    /// through the record that a domain keeps through a rename, as [`Search::by_guid`] says. The cache is
    /// neither asked nor told, since it keeps DCs by the domain's name.
    pub fn find_by_guid(
        &self,
        lp: &mut Loop,
        guid: [u8; 16],
        forest: &str,
        wanted: &Wanted,
        done: impl FnOnce(&mut Loop, Result<DomainController>) + 'static,
    ) {
        Finding {
            locator: self.clone(),
            search: self.prepared(Search::by_guid(guid, forest, wanted)),
            done: Box::new(done),
            from_cache: false,
            keeps: false,
        }
        .step(lp);
    }

    /// Run `done` with a domain controller of `domain` as [`Locator::find`] does, without the DCs that the
    /// cache keeps. The DC found is kept in the cache all the same.
    #[cfg(feature = "cache")]
    pub fn rediscover(
        &self,
        lp: &mut Loop,
        domain: &str,
        site: Option<&str>,
        needs: DcFlags,
        done: impl FnOnce(&mut Loop, Result<DomainController>) + 'static,
    ) {
        let search = self.prepared(Search::new(domain, site, needs));
        Finding {
            locator: self.clone(),
            search,
            done: Box::new(done),
            from_cache: false,
            keeps: true,
        }
        .step(lp);
    }

    #[cfg(feature = "cache")]
    fn remember(&self, search: &mut Search) {
        if let Some(cache) = &self.cache {
            let first = cache
                .first(search.domain(), SystemTime::now())
                .unwrap_or_default();
            search.first(first);
        }
    }

    #[cfg(not(feature = "cache"))]
    fn remember(&self, _search: &mut Search) {}

    #[cfg(feature = "cache")]
    fn keep(
        &self,
        lp: &mut Loop,
        domain: String,
        found: DomainController,
        then: impl FnOnce(&mut Loop) + 'static,
    ) {
        let Some(cache) = self.cache.clone() else {
            return then(lp);
        };
        lp.offload(
            move || cache.store_located(&domain, &found, SystemTime::now()),
            move |lp, _| then(lp),
        );
    }

    #[cfg(not(feature = "cache"))]
    fn keep(
        &self,
        lp: &mut Loop,
        _domain: String,
        _found: DomainController,
        then: impl FnOnce(&mut Loop) + 'static,
    ) {
        then(lp);
    }

    #[cfg(feature = "cache")]
    fn forget(
        &self,
        lp: &mut Loop,
        domain: String,
        silent: Vec<SocketAddr>,
        then: impl FnOnce(&mut Loop) + 'static,
    ) {
        let Some(cache) = self.cache.clone().filter(|_| !silent.is_empty()) else {
            return then(lp);
        };
        lp.offload(
            move || {
                for address in silent {
                    let _ = cache.forget(&domain, address, SystemTime::now());
                }
            },
            move |lp, _| then(lp),
        );
    }

    #[cfg(not(feature = "cache"))]
    fn forget(
        &self,
        lp: &mut Loop,
        _domain: String,
        _silent: Vec<SocketAddr>,
        then: impl FnOnce(&mut Loop) + 'static,
    ) {
        then(lp);
    }

    /// Ping the DC at `address` about `domain`, and run `done` with its reply, which may be a logon response,
    /// a paused DC's or one about an unknown user. The round starts in the loop's next pass, so a ping that
    /// cannot be sent fails through `done` after this call returns.
    pub fn ping(
        &self,
        lp: &mut Loop,
        address: SocketAddr,
        domain: &str,
        done: impl FnOnce(&mut Loop, Result<Netlogon>) + 'static,
    ) {
        let answer: Answer = Box::new(move |lp, outcome| {
            let reply = outcome.and_then(|outcome| {
                outcome
                    .found
                    .map(|found| found.netlogon)
                    .ok_or(Error::NoDomainController)
            });
            done(lp, reply);
        });
        let locator = self.clone();
        let ping = self.prepared(Search::new(domain, None, DcFlags(0))).ping();
        lp.timer(Duration::ZERO, move |lp| {
            locator.round(lp, &ping, &[address], None, DcFlags(0), answer);
        });
    }

    fn round(
        &self,
        lp: &mut Loop,
        ping: &Ping,
        addresses: &[SocketAddr],
        needs: Option<DcFlags>,
        prefers: DcFlags,
        answer: Answer,
    ) {
        if addresses.is_empty() {
            return later(lp, answer, Ok(Outcome::default()));
        }
        let pings = random_id(lp).and_then(|id| {
            let mut pings = Pings::new(ping, addresses, id, needs, self.stagger, self.timeout)?;
            pings.set_prefers(prefers);
            Ok(pings)
        });
        match pings {
            Ok(pings) => {
                let round = Rc::new(RefCell::new(Round {
                    pings: Some(pings),
                    sockets: HashMap::new(),
                    timer: None,
                    waiting: VecDeque::new(),
                    retry: None,
                    answer: Some(answer),
                }));
                advance(lp, &round);
            }
            Err(error) => later(lp, answer, Err(error)),
        }
    }
}

struct Finding {
    locator: Locator,
    search: Search,
    done: Found,
    from_cache: bool,
    keeps: bool,
}

impl Finding {
    fn step(mut self, lp: &mut Loop) {
        let next = match self.search.next() {
            Next::Resolve(name) => Step::Resolve(name.to_owned()),
            Next::Ping(addresses) => Step::Ping(addresses.to_vec()),
            Next::Done => Step::Done,
        };
        match next {
            Step::Resolve(name) => {
                let resolver = self.locator.resolver.clone();
                let then: Resolved = Box::new(move |lp, found| {
                    self.search.resolved(found);
                    self.step(lp);
                });
                addresses(lp, resolver, &name, then);
            }
            Step::Ping(addresses) => {
                let ping = self.search.ping();
                let (needs, prefers) = (self.search.needs(), self.search.prefers());
                let locator = self.locator.clone();
                let remembering = self.search.remembering();
                let answer: Answer = Box::new(move |lp, outcome| match outcome {
                    Ok(outcome) if remembering => {
                        let (locator, domain) = (self.locator.clone(), self.search.domain().to_owned());
                        locator.forget(lp, domain, outcome.silent, move |lp| {
                            if outcome.unknown {
                                self.search.answered_unknown();
                            }
                            self.search.pinged(outcome.found);
                            self.from_cache = matches!(self.search.next(), Next::Done);
                            self.step(lp);
                        });
                    }
                    Ok(outcome) => {
                        if outcome.unknown {
                            self.search.answered_unknown();
                        }
                        self.search.pinged(outcome.found);
                        self.step(lp);
                    }
                    Err(error) => {
                        self.search.failed(error);
                        self.step(lp);
                    }
                });
                locator.round(lp, &ping, &addresses, Some(needs), prefers, answer);
            }
            Step::Done => {
                let domain = self.search.domain().to_owned();
                let (locator, done) = (self.locator, self.done);
                match self.search.finish() {
                    Ok(found) if self.keeps && !self.from_cache => {
                        let kept = found.clone();
                        locator.keep(lp, domain, kept, move |lp| done(lp, Ok(found)));
                    }
                    found => done(lp, found),
                }
            }
        }
    }
}

enum Step {
    Resolve(String),
    Ping(Vec<SocketAddr>),
    Done,
}

struct Round {
    pings: Option<Pings>,
    sockets: HashMap<SocketAddr, SockId>,
    timer: Option<TimerId>,
    waiting: VecDeque<(SocketAddr, Vec<u8>)>,
    retry: Option<TimerId>,
    answer: Option<Answer>,
}

enum Move {
    Send(SocketAddr, Vec<u8>),
    Wait(Option<Instant>),
    Done,
}

fn advance(lp: &mut Loop, round: &Rc<RefCell<Round>>) {
    loop {
        let now = Instant::now();
        let next = {
            let mut held = round.borrow_mut();
            let Some(pings) = held.pings.as_mut() else {
                return;
            };
            match pings.poll(now) {
                Action::Send { to, datagram } => Move::Send(to, datagram.to_vec()),
                Action::Wait(until) => Move::Wait(until),
                Action::Done => Move::Done,
            }
        };
        match next {
            Move::Send(to, datagram) => {
                if !round.borrow().waiting.is_empty() {
                    round.borrow_mut().waiting.push_back((to, datagram));
                    continue;
                }
                send(lp, round, to, datagram);
            }
            Move::Wait(until) => {
                let mut held = round.borrow_mut();
                if let Some(timer) = held.timer.take() {
                    lp.cancel_timer(timer);
                }
                if let Some(until) = until {
                    let fired = Rc::clone(round);
                    held.timer = Some(lp.timer(until.saturating_duration_since(now), move |lp| {
                        fired.borrow_mut().timer = None;
                        advance(lp, &fired);
                    }));
                }
                return;
            }
            Move::Done => return end(lp, round),
        }
    }
}

fn send(lp: &mut Loop, round: &Rc<RefCell<Round>>, to: SocketAddr, datagram: Vec<u8>) {
    let sent = match socket(lp, round, to) {
        Ok(sock) => lp.send_datagram(sock, datagram),
        Err(err) if err.kind() == ErrorKind::WouldBlock => {
            round.borrow_mut().waiting.push_back((to, datagram));
            return arm_retry(lp, round);
        }
        Err(err) => Err(err),
    };
    if sent.is_err()
        && let Some(pings) = round.borrow_mut().pings.as_mut()
    {
        pings.send_failed(to);
    }
}

fn arm_retry(lp: &mut Loop, round: &Rc<RefCell<Round>>) {
    if round.borrow().retry.is_some() {
        return;
    }
    let retried = Rc::clone(round);
    let timer = lp.timer(RETRY, move |lp| {
        retried.borrow_mut().retry = None;
        let waiting = std::mem::take(&mut retried.borrow_mut().waiting);
        for (to, datagram) in waiting {
            if retried.borrow().waiting.is_empty() {
                send(lp, &retried, to, datagram);
            } else {
                retried.borrow_mut().waiting.push_back((to, datagram));
            }
        }
        advance(lp, &retried);
    });
    round.borrow_mut().retry = Some(timer);
}

fn socket(lp: &mut Loop, round: &Rc<RefCell<Round>>, to: SocketAddr) -> std::io::Result<SockId> {
    if let Some(sock) = round.borrow().sockets.get(&to) {
        return Ok(*sock);
    }
    let heard = Rc::clone(round);
    let sock = lp.open_udp(to, UdpOpts::default(), move |lp, datagram| {
        if let Some(pings) = heard.borrow_mut().pings.as_mut() {
            match datagram {
                Ok(datagram) => pings.received(to, &datagram),
                Err(_) => pings.send_failed(to),
            }
        }
        advance(lp, &heard);
    })?;
    round.borrow_mut().sockets.insert(to, sock);
    Ok(sock)
}

fn end(lp: &mut Loop, round: &Rc<RefCell<Round>>) {
    let (pings, sockets, timers, answer, unsent) = {
        let mut held = round.borrow_mut();
        let unsent: Vec<SocketAddr> = held.waiting.drain(..).map(|(to, _)| to).collect();
        (
            held.pings.take(),
            std::mem::take(&mut held.sockets),
            [held.timer.take(), held.retry.take()],
            held.answer.take(),
            unsent,
        )
    };
    for sock in sockets.into_values() {
        lp.close_udp(sock);
    }
    for timer in timers.into_iter().flatten() {
        lp.cancel_timer(timer);
    }
    if let (Some(pings), Some(answer)) = (pings, answer) {
        let mut silent = pings.silent();
        silent.retain(|address| !unsent.contains(address));
        let unknown = pings.answered_unknown();
        answer(
            lp,
            Ok(Outcome {
                found: pings.finish(),
                silent,
                unknown,
            }),
        );
    }
}

type Resolved = Box<dyn FnOnce(&mut Loop, Result<Vec<SocketAddr>>)>;

fn addresses(lp: &mut Loop, resolver: Resolver, name: &str, done: Resolved) {
    let lookup = resolver.clone();
    resolver.srv(lp, name, move |lp, targets| {
        let targets = match targets {
            Ok(targets) => targets,
            Err(err) => return done(lp, Err(Error::from(err))),
        };
        let found: Vec<Vec<SocketAddr>> = targets
            .iter()
            .map(|target| {
                let port = target.srv.port;
                target
                    .addresses
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, port))
                    .collect()
            })
            .collect();
        let missing: Vec<usize> = (0..targets.len())
            .filter(|at| targets[*at].addresses.is_empty())
            .collect();
        if missing.is_empty() {
            return done(lp, Ok(found.concat()));
        }
        let gathering = Rc::new(RefCell::new(Gathering {
            found,
            left: missing.len(),
            done: Some(done),
        }));
        for at in missing {
            let gathering = Rc::clone(&gathering);
            let port = targets[at].srv.port;
            lookup.resolve_name(lp, &targets[at].srv.target, move |lp, hosts| {
                let done = {
                    let mut held = gathering.borrow_mut();
                    if let Ok(hosts) = hosts {
                        held.found[at] = hosts
                            .addresses
                            .iter()
                            .map(|ip| SocketAddr::new(*ip, port))
                            .collect();
                    }
                    held.left -= 1;
                    if held.left > 0 {
                        None
                    } else {
                        held.done.take().map(|done| (done, held.found.concat()))
                    }
                };
                if let Some((done, found)) = done {
                    done(lp, Ok(found));
                }
            });
        }
    });
}

struct Gathering {
    found: Vec<Vec<SocketAddr>>,
    left: usize,
    done: Option<Resolved>,
}

fn random_id(lp: &mut Loop) -> Result<u32> {
    Ok(u32::from_le_bytes(random::<4>(lp)?) % MAX_MESSAGE_ID + 1)
}
