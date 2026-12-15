// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [`Resolver`]: lookups that run on a loop of `truenas_ros`'s io_uring client, through callbacks.
//!
//! A lookup runs a [`Resolution`], and each name that it asks runs a [`Walk`]. Each nameserver is asked over
//! a UDP socket of the loop's that is connected to it, from a port of its own, so a reply has to come from
//! the nameserver to the port that asked, as RFC 5452 §9.1 and §9.2 ask. A query sent again goes out on the
//! same socket.
//!
//! A query starts only when the loop has a UDP socket for each of its nameservers, so that no query holds one
//! socket while it waits for another. The lookups of a loop hold at most half of the loop's UDP sockets
//! between them, which leaves the rest to the loop's other users. A query that finds every socket in use all
//! the same waits for one.
//!
//! A truncated reply is asked again over TCP. The loop keeps one connection to a nameserver, which is opened
//! when a query first needs it and closed after a few idle seconds, and the queries for that nameserver share
//! it, as RFC 7766 §6.2 asks. On a loop whose client does not pair replies with requests the queries are
//! pipelined, and each reply goes to the query with its id. Otherwise they go one at a time. A query that a
//! connection did not answer before it closed is sent once more on a new one.
//!
//! A host's addresses come from the hosts file first. Otherwise DNS is asked for the AAAA and the A records
//! of each name of the search list in turn, both at once, until a name exists. IPv6 addresses come first
//! where the host has a global IPv6 address of its own, and IPv4 addresses come first otherwise.
//!
//! A lookup's callback never runs before the call that started it returns.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use truenas_ros::Errno;
use truenas_ros::net::client::{ClientLoop, Message, SockId, TimerId};
use truenas_ros::net::{CloseReason, ConnId, ConnectOpts, Framing, ServerAddr};

use crate::answer::{Answer, HostAnswers, Target, answer};
#[cfg(feature = "cache")]
use crate::cache::Cache;
use crate::conf::{RESOLV_CONF, ResolvConf};
use crate::dnssec::Dnssec;
use crate::error::{Error, Failure, Result};
use crate::hosts::{HOSTS, Hosts};
use crate::message::PORT;
use crate::message::{RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA, TYPE_SRV};
use crate::resolution::{Next, Resolution};
use crate::walk::{Config, Reply, Step, Walk};

/// The framer of one of a [`Loop`]'s connections.
pub type Framer = Box<dyn FnMut(&[u8]) -> Framing>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub type Frames = fn(&[u8], &mut Framer) -> Framing;

/// A loop of `truenas_ros`'s io_uring client whose connections each bring their own framer.
pub type Loop = ClientLoop<Framer, Frames>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub fn frames(buf: &[u8], framer: &mut Framer) -> Framing {
    framer(buf)
}

type Callback<T> = Box<dyn FnOnce(&mut Loop, Result<T>)>;

const RETRY: Duration = Duration::from_millis(5);

const IDLE: Duration = Duration::from_secs(5);

const RANDOM_CHUNK: usize = 4096;

const URANDOM: &str = "/dev/urandom";

const IF_INET6: &str = "/proc/net/if_inet6";

const SCOPE_GLOBAL: &str = "00";

const UNUSABLE: u8 = 0x40 | 0x08;

/// Nameservers to ask, the names to ask them under, and the hosts file to read first. A clone shares its
/// settings until one of them changes.
#[derive(Clone, Debug)]
pub struct Resolver {
    settings: Arc<Settings>,
}

#[derive(Clone, Debug)]
struct Settings {
    config: Config,
    search: ResolvConf,
    hosts: Option<PathBuf>,
    rotate: bool,
    #[cfg(feature = "cache")]
    cache: Option<Cache>,
}

impl Resolver {
    /// The nameservers, search list and options of `/etc/resolv.conf`, with `/etc/hosts` read first.
    pub fn system() -> Result<Resolver> {
        let mut resolver = Resolver::from_resolv_conf(Path::new(RESOLV_CONF))?;
        resolver.set_hosts(Some(PathBuf::from(HOSTS)));
        Ok(resolver)
    }

    /// The nameservers, on [`PORT`], search list and options of the `resolv.conf` at `path`, on this host.
    /// `timeout` sets the stagger, and `attempts` the rounds. A file that names no nameserver makes a
    /// resolver whose queries fail with [`Error::NoNameservers`].
    pub fn from_resolv_conf(path: &Path) -> Result<Resolver> {
        let conf = ResolvConf::read(path)?;
        let servers = conf
            .nameservers
            .iter()
            .map(|ip| SocketAddr::new(*ip, PORT))
            .collect();
        let mut resolver = Resolver::new(servers);
        let settings = Arc::make_mut(&mut resolver.settings);
        settings.config.dnssec.trust_ad = conf.trust_ad;
        settings.config.attempts = conf.attempts;
        if let Some(timeout) = conf.timeout {
            settings.config.stagger = timeout;
        }
        settings.rotate = conf.rotate;
        settings.search = conf;
        Ok(resolver)
    }

    /// The nameservers at `servers`, asked in their order, with no search list, no hosts file and no DNSSEC.
    /// Each has a query to itself for a second, and a query waits ten seconds in all.
    pub fn new(servers: Vec<SocketAddr>) -> Resolver {
        Resolver {
            settings: Arc::new(Settings {
                config: Config::new(servers),
                search: ResolvConf::parse(""),
                hosts: None,
                rotate: false,
                #[cfg(feature = "cache")]
                cache: None,
            }),
        }
    }

    /// Set how long a nameserver has a query to itself before the next is asked as well.
    pub fn set_stagger(&mut self, stagger: Duration) {
        Arc::make_mut(&mut self.settings).config.stagger = stagger;
    }

    /// Set how long a query waits for an answer, counted from its start.
    pub fn set_timeout(&mut self, timeout: Duration) {
        Arc::make_mut(&mut self.settings).config.timeout = timeout;
    }

    /// Set the search list that a host's name is asked under, and the dots that a name needs to be asked as
    /// it stands first, as resolv.conf(5) has them.
    pub fn set_search(&mut self, search: Vec<String>, ndots: usize) {
        let settings = Arc::make_mut(&mut self.settings);
        settings.search.search = search;
        settings.search.ndots = ndots;
    }

    /// Set the hosts file that a host's addresses are looked for in before DNS, or none.
    pub fn set_hosts(&mut self, hosts: Option<PathBuf>) {
        Arc::make_mut(&mut self.settings).hosts = hosts;
    }

    /// Set what a query asks of DNSSEC.
    pub fn set_dnssec(&mut self, dnssec: Dnssec) {
        Arc::make_mut(&mut self.settings).config.dnssec = dnssec;
    }

    /// Set how many rounds of sendings a query makes, or rounds until its timeout for `None`.
    pub fn set_attempts(&mut self, attempts: Option<u32>) {
        Arc::make_mut(&mut self.settings).config.attempts = attempts;
    }

    /// Set whether the queries of the loop take the nameservers in turn, so that each starts at the next.
    pub fn set_rotate(&mut self, rotate: bool) {
        Arc::make_mut(&mut self.settings).rotate = rotate;
    }

    /// How a query asks the nameservers.
    pub fn config(&self) -> &Config {
        &self.settings.config
    }

    /// Whether the queries of the loop take the nameservers in turn.
    pub fn rotates(&self) -> bool {
        self.settings.rotate
    }

    /// Set the cache that `resolve_name` reads before it asks DNS, and keeps what DNS answers in. The keeping
    /// runs on the loop's pool, and a lookup answers once it is done. A resolver without a cache passes it
    /// by.
    #[cfg(feature = "cache")]
    pub fn set_cache(&mut self, cache: Option<Cache>) {
        Arc::make_mut(&mut self.settings).cache = cache;
    }

    /// The cache of `resolve_name`.
    #[cfg(feature = "cache")]
    pub fn cache(&self) -> Option<&Cache> {
        self.settings.cache.as_ref()
    }

    /// The nameservers, in the order that they are asked.
    pub fn servers(&self) -> &[SocketAddr] {
        &self.settings.config.nameservers
    }

    /// Run `done` with the records of type `rdtype` of `qname`, which is asked as it stands, after its
    /// aliases.
    pub fn resolve(
        &self,
        lp: &mut Loop,
        qname: &str,
        rdtype: u16,
        done: impl FnOnce(&mut Loop, Result<Answer>) + 'static,
    ) {
        let mut resolution = Resolution::new(vec![qname.to_owned()], rdtype, self.settings.config.dnssec);
        let resolver = self.clone();
        let done: Callback<Answer> = Box::new(done);
        lp.timer(Duration::ZERO, move |lp| {
            let next = resolution.start();
            run(lp, resolver, resolution, rdtype, next, done);
        });
    }

    /// Run `done` with the hosts that offer the service named `name`, in the order that RFC 2782 gives them,
    /// each with the addresses that the reply gave it. A name that does not exist offers none, and so does
    /// one without SRV records and a record whose target is `.`.
    pub fn srv(
        &self,
        lp: &mut Loop,
        name: &str,
        done: impl FnOnce(&mut Loop, Result<Vec<Target>>) + 'static,
    ) {
        self.resolve(lp, name, TYPE_SRV, move |lp, answer| {
            let targets = match answer {
                Ok(answer) => answer.targets(&mut |bound| Ok(u32::from_le_bytes(random(lp)?) % bound)),
                Err(Error::NxDomain { .. } | Error::NoAnswer { .. }) => Ok(Vec::new()),
                Err(err) => Err(err),
            };
            done(lp, targets);
        });
    }

    /// Run `done` with the addresses of the host `host`. An address stands for itself, and the hosts file
    /// gives the addresses of a name that it holds, in its order. Otherwise DNS is asked for the AAAA and
    /// the A records of each name of the search list in turn, both at once. The first name that exists ends
    /// the lookup, with [`Error::NoAnswer`] where it has no address. A host none of whose names exists is
    /// [`Error::NxDomain`].
    pub fn resolve_name(
        &self,
        lp: &mut Loop,
        host: &str,
        done: impl FnOnce(&mut Loop, Result<HostAnswers>) + 'static,
    ) {
        let done: Callback<HostAnswers> = Box::new(done);
        let bare = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(address) = bare.parse::<IpAddr>() {
            let found = HostAnswers {
                canonical_name: bare.to_owned(),
                addresses: vec![address],
                v6: None,
                v4: None,
            };
            return later(lp, done, Ok(found));
        }
        if let Some(path) = &self.settings.hosts {
            match hosts(lp, path) {
                Ok(hosts) if !hosts.addresses(host).is_empty() => {
                    let found = HostAnswers {
                        canonical_name: host.to_owned(),
                        addresses: hosts.addresses(host).to_vec(),
                        v6: None,
                        v4: None,
                    };
                    return later(lp, done, Ok(found));
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return later(lp, done, Err(Error::Io(err))),
            }
        }
        let names: VecDeque<String> = self.settings.search.candidates(host).into();
        let resolver = self.clone();
        lp.timer(Duration::ZERO, move |lp| {
            next_name(lp, resolver, names, Vec::new(), done)
        });
    }

    fn walk(&self, lp: &mut Loop, name: &str, qtype: u16, done: Callback<Reply>) {
        let id = match random(lp) {
            Ok(bytes) => u16::from_le_bytes([bytes[0], bytes[1]]),
            Err(err) => return later(lp, done, Err(err)),
        };
        let rotated;
        let config = if self.settings.rotate && !self.settings.config.nameservers.is_empty() {
            let turn = {
                let held = state(lp);
                let turn = held.rotation;
                held.rotation = turn.wrapping_add(1);
                turn
            };
            let mut config = self.settings.config.clone();
            let len = config.nameservers.len();
            config.nameservers.rotate_left(turn % len);
            rotated = config;
            &rotated
        } else {
            &self.settings.config
        };
        let walk = match Walk::new(id, name, qtype, config, Instant::now()) {
            Ok(walk) => walk,
            Err(err) => return later(lp, done, Err(err)),
        };
        let need = walk.servers().len();
        let budget = budget(lp);
        if need > budget {
            let err = io::Error::new(
                ErrorKind::InvalidInput,
                "more nameservers than the loop has sockets for",
            );
            return later(lp, done, Err(Error::Io(err)));
        }
        let query = Rc::new(RefCell::new(Running {
            walk,
            admitted: false,
            reserved: 0,
            sockets: vec![None; need],
            links: Vec::new(),
            retried: false,
            timer: None,
            done: Some(done),
        }));
        let fits = {
            let held = state(lp);
            held.admitting.is_empty() && held.reserved + need <= budget
        };
        if fits {
            admit(lp, &query);
            return drive(lp, &query);
        }
        state(lp).admitting.push_back(Rc::clone(&query));
        let waited = Rc::clone(&query);
        let left = query
            .borrow()
            .walk
            .deadline()
            .saturating_duration_since(Instant::now());
        let timer = lp.timer(left, move |lp| {
            if !waited.borrow().admitted {
                finish(lp, &waited, Err(Error::Timeout { errors: Vec::new() }));
            }
        });
        query.borrow_mut().timer = Some(timer);
    }
}

fn run(
    lp: &mut Loop,
    resolver: Resolver,
    mut resolution: Resolution,
    rdtype: u16,
    next: Next,
    done: Callback<Answer>,
) {
    match next {
        Next::Ask(name) => {
            let walker = resolver.clone();
            let then: Callback<Reply> = Box::new(move |lp, outcome| {
                let next = resolution.next(outcome);
                run(lp, resolver, resolution, rdtype, next, done);
            });
            walker.walk(lp, &name, rdtype, then);
        }
        Next::Done(outcome) => done(lp, outcome),
    }
}

fn next_name(
    lp: &mut Loop,
    resolver: Resolver,
    mut names: VecDeque<String>,
    mut asked: Vec<String>,
    done: Callback<HostAnswers>,
) {
    let Some(name) = names.pop_front() else {
        return done(lp, Err(Error::NxDomain { qnames: asked }));
    };
    #[cfg(feature = "cache")]
    if let Some(cache) = &resolver.settings.cache
        && let Ok(Some(found)) = cache.host(&name, SystemTime::now())
    {
        return done(lp, Ok(found));
    }
    asked.push(name.clone());
    let pair = Rc::new(RefCell::new(Pair {
        v6: None,
        v4: None,
        rest: Some((resolver.clone(), names, asked, done)),
        name: name.clone(),
    }));
    for qtype in [TYPE_AAAA, TYPE_A] {
        let pair = Rc::clone(&pair);
        let then: Callback<Reply> = Box::new(move |lp, outcome| {
            let both = {
                let mut held = pair.borrow_mut();
                match qtype {
                    TYPE_AAAA => held.v6 = Some(outcome),
                    _ => held.v4 = Some(outcome),
                }
                held.v6.is_some() && held.v4.is_some()
            };
            if both {
                answered(lp, &pair);
            }
        });
        resolver.walk(lp, &name, qtype, then);
    }
}

struct Pair {
    v6: Option<Result<Reply>>,
    v4: Option<Result<Reply>>,
    rest: Option<Rest>,
    name: String,
}

type Rest = (Resolver, VecDeque<String>, Vec<String>, Callback<HostAnswers>);

fn answered(lp: &mut Loop, pair: &Rc<RefCell<Pair>>) {
    let (v6, v4, rest, name) = {
        let mut held = pair.borrow_mut();
        (
            held.v6.take(),
            held.v4.take(),
            held.rest.take(),
            std::mem::take(&mut held.name),
        )
    };
    let (Some(v6), Some(v4), Some((resolver, names, asked, done))) = (v6, v4, rest) else {
        return;
    };
    let missing =
        |outcome: &Result<Reply>| matches!(outcome, Ok(reply) if reply.response.rcode == RCODE_NXDOMAIN);
    if missing(&v6) && missing(&v4) {
        return next_name(lp, resolver, names, asked, done);
    }
    let trust_ad = resolver.settings.config.dnssec.trust_ad;
    #[cfg(feature = "cache")]
    let asked = name.clone();
    let mut failure = None;
    let mut family = |outcome: Result<Reply>, rdtype| match outcome {
        Ok(reply) if reply.response.rcode == RCODE_NXDOMAIN => None,
        Ok(reply) => answer(&name, rdtype, reply, trust_ad).unwrap_or_else(|err| {
            failure.get_or_insert(err);
            None
        }),
        Err(err) => {
            failure.get_or_insert(err);
            None
        }
    };
    let (v6, v4) = (family(v6, TYPE_AAAA), family(v4, TYPE_A));
    if v6.is_none() && v4.is_none() {
        return done(lp, Err(failure.unwrap_or(Error::NoAnswer { qname: name })));
    }
    let global = fs::read_to_string(IF_INET6).is_ok_and(|text| global_ipv6(&text));
    let found = HostAnswers {
        canonical_name: v6
            .as_ref()
            .or(v4.as_ref())
            .map_or(name, |answer| answer.canonical_name.clone()),
        addresses: ordered(addresses(v6.as_ref()), addresses(v4.as_ref()), global),
        v6,
        v4,
    };
    #[cfg(feature = "cache")]
    if failure.is_none()
        && let Some(cache) = resolver.settings.cache.clone()
    {
        let kept = found.clone();
        return lp.offload(
            move || cache.store_host(&asked, &kept, SystemTime::now()),
            move |lp, _| done(lp, Ok(found)),
        );
    }
    done(lp, Ok(found));
}

fn addresses(answer: Option<&Answer>) -> Vec<IpAddr> {
    answer.map_or_else(Vec::new, |answer| {
        answer
            .records
            .iter()
            .filter_map(|record| match record.data {
                crate::Data::A(ip) => Some(IpAddr::V4(ip)),
                crate::Data::Aaaa(ip) => Some(IpAddr::V6(ip)),
                _ => None,
            })
            .collect()
    })
}

struct Running {
    walk: Walk,
    admitted: bool,
    reserved: usize,
    sockets: Vec<Option<SockId>>,
    links: Vec<SocketAddr>,
    retried: bool,
    timer: Option<TimerId>,
    done: Option<Callback<Reply>>,
}

type Query = Rc<RefCell<Running>>;

#[derive(Default)]
struct State {
    random: Vec<u8>,
    rotation: usize,
    reserved: usize,
    admitting: VecDeque<Query>,
    waiting: VecDeque<(Query, usize, Over)>,
    retry: Option<TimerId>,
    links: HashMap<SocketAddr, Link>,
    hosts: Option<(PathBuf, Option<SystemTime>, Rc<Hosts>)>,
}

struct Link {
    conn: ConnId,
    up: bool,
    in_flight: HashMap<u16, (Query, usize)>,
    pending: VecDeque<(Query, usize)>,
    idle: Option<TimerId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Over {
    Udp,
    Tcp,
}

fn state(lp: &mut Loop) -> &mut State {
    if lp.local::<State>().is_none() {
        lp.insert_local(State::default());
    }
    lp.local_mut::<State>().expect("the state was just inserted")
}

fn budget(lp: &Loop) -> usize {
    (lp.config().udp_sockets as usize / 2).max(1)
}

fn later<T: 'static>(lp: &mut Loop, done: Callback<T>, outcome: Result<T>) {
    lp.timer(Duration::ZERO, move |lp| done(lp, outcome));
}

fn random(lp: &mut Loop) -> Result<[u8; 4]> {
    let held = state(lp);
    if held.random.len() < 4 {
        let mut chunk = vec![0; RANDOM_CHUNK];
        fs::File::open(URANDOM)?.read_exact(&mut chunk)?;
        held.random = chunk;
    }
    let at = held.random.len() - 4;
    let bytes = [
        held.random[at],
        held.random[at + 1],
        held.random[at + 2],
        held.random[at + 3],
    ];
    held.random.truncate(at);
    Ok(bytes)
}

fn hosts(lp: &mut Loop, path: &Path) -> io::Result<Rc<Hosts>> {
    let changed = fs::metadata(path)?.modified().ok();
    let held = state(lp);
    if let Some((read, at, hosts)) = &held.hosts
        && read == path
        && *at == changed
        && changed.is_some()
    {
        return Ok(Rc::clone(hosts));
    }
    let hosts = Rc::new(Hosts::read(path)?);
    held.hosts = Some((path.to_owned(), changed, Rc::clone(&hosts)));
    Ok(hosts)
}

fn admit(lp: &mut Loop, query: &Query) {
    let need = query.borrow().walk.servers().len();
    state(lp).reserved += need;
    let old = {
        let mut running = query.borrow_mut();
        running.admitted = true;
        running.reserved = need;
        running.timer.take()
    };
    if let Some(old) = old {
        lp.cancel_timer(old);
    }
}

fn admit_waiting(lp: &mut Loop) {
    let budget = budget(lp);
    loop {
        let Some(front) = state(lp).admitting.front().cloned() else {
            return;
        };
        if front.borrow().done.is_none() {
            state(lp).admitting.pop_front();
            continue;
        }
        let need = front.borrow().walk.servers().len();
        if state(lp).reserved + need > budget {
            return;
        }
        state(lp).admitting.pop_front();
        admit(lp, &front);
        let start = Rc::clone(&front);
        let timer = lp.timer(Duration::ZERO, move |lp| drive(lp, &start));
        front.borrow_mut().timer = Some(timer);
    }
}

fn drive(lp: &mut Loop, query: &Query) {
    loop {
        let (steps, wake) = query.borrow_mut().walk.poll(Instant::now());
        if steps.is_empty() {
            return wake_at(lp, query, wake);
        }
        for step in steps {
            match step {
                Step::Udp(at) => ask(lp, query, at, Over::Udp),
                Step::Tcp(at) => ask(lp, query, at, Over::Tcp),
                Step::Done(outcome) => return finish(lp, query, outcome),
            }
        }
    }
}

fn wake_at(lp: &mut Loop, query: &Query, wake: Option<Instant>) {
    let old = query.borrow_mut().timer.take();
    if let Some(old) = old {
        lp.cancel_timer(old);
    }
    if let Some(at) = wake {
        let woken = Rc::clone(query);
        let timer = lp.timer(at.saturating_duration_since(Instant::now()), move |lp| {
            drive(lp, &woken)
        });
        query.borrow_mut().timer = Some(timer);
    }
}

fn ask(lp: &mut Loop, query: &Query, at: usize, over: Over) {
    match start(lp, query, at, over) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::WouldBlock => {
            state(lp).waiting.push_back((Rc::clone(query), at, over));
            arm_retry(lp);
        }
        Err(err) => {
            let now = Instant::now();
            query
                .borrow_mut()
                .walk
                .on_failure(at, over == Over::Tcp, Failure::Io(err), now);
        }
    }
}

fn start(lp: &mut Loop, query: &Query, at: usize, over: Over) -> io::Result<()> {
    match over {
        Over::Udp => ask_udp(lp, query, at),
        Over::Tcp => ask_tcp(lp, query, at),
    }
}

fn arm_retry(lp: &mut Loop) {
    if state(lp).retry.is_none() {
        let timer = lp.timer(RETRY, retry);
        state(lp).retry = Some(timer);
    }
}

fn retry(lp: &mut Loop) {
    state(lp).retry = None;
    let waiting = std::mem::take(&mut state(lp).waiting);
    let mut left = VecDeque::new();
    let mut blocked = Vec::new();
    let mut moved = Vec::new();
    for (query, at, over) in waiting {
        if query.borrow().done.is_none() {
            continue;
        }
        if blocked.contains(&over) {
            left.push_back((query, at, over));
            continue;
        }
        match start(lp, &query, at, over) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                blocked.push(over);
                left.push_back((query, at, over));
                continue;
            }
            Err(err) => {
                let now = Instant::now();
                query
                    .borrow_mut()
                    .walk
                    .on_failure(at, over == Over::Tcp, Failure::Io(err), now);
            }
        }
        moved.push(query);
    }
    left.append(&mut state(lp).waiting);
    state(lp).waiting = left;
    if !state(lp).waiting.is_empty() {
        arm_retry(lp);
    }
    for query in moved {
        drive(lp, &query);
    }
}

fn ask_udp(lp: &mut Loop, query: &Query, at: usize) -> io::Result<()> {
    let (sock, server, bytes) = {
        let running = query.borrow();
        (
            running.sockets[at],
            running.walk.servers()[at],
            running.walk.query_for(at).to_vec(),
        )
    };
    if let Some(sock) = sock {
        return lp.send_datagram(sock, bytes);
    }
    let handled = Rc::clone(query);
    let sock = lp.open_udp(server, move |lp, datagram| {
        on_datagram(lp, &handled, at, datagram)
    })?;
    if let Err(err) = lp.send_datagram(sock, bytes) {
        lp.close_udp(sock);
        return Err(err);
    }
    query.borrow_mut().sockets[at] = Some(sock);
    Ok(())
}

fn on_datagram(lp: &mut Loop, query: &Query, at: usize, datagram: std::result::Result<Vec<u8>, Errno>) {
    let now = Instant::now();
    match datagram {
        Ok(bytes) => query.borrow_mut().walk.on_udp(at, &bytes, now),
        Err(errno) => {
            let failure = Failure::Io(io::Error::from(errno));
            query.borrow_mut().walk.on_failure(at, false, failure, now);
        }
    }
    drive(lp, query);
}

fn ask_tcp(lp: &mut Loop, query: &Query, at: usize) -> io::Result<()> {
    let server = query.borrow().walk.servers()[at];
    if let Some(link) = state(lp).links.get_mut(&server) {
        link.pending.push_back((Rc::clone(query), at));
        query.borrow_mut().links.push(server);
        flush(lp, server);
        return Ok(());
    }
    let addr = match server {
        SocketAddr::V4(v4) => ServerAddr::Tcp(v4),
        SocketAddr::V6(v6) => ServerAddr::Tcp6(v6),
    };
    let framer: Framer = Box::new(tcp_frame);
    let conn = lp.connect(addr, ConnectOpts::default(), framer, move |lp, result| {
        link_up(lp, server, result)
    })?;
    let link = Link {
        conn,
        up: false,
        in_flight: HashMap::new(),
        pending: VecDeque::from([(Rc::clone(query), at)]),
        idle: None,
    };
    state(lp).links.insert(server, link);
    query.borrow_mut().links.push(server);
    Ok(())
}

fn link_up(lp: &mut Loop, server: SocketAddr, result: std::result::Result<ConnId, Errno>) {
    match result {
        Ok(conn) => {
            let known = state(lp).links.get_mut(&server).filter(|link| link.conn == conn);
            let Some(link) = known else {
                return lp.close_now(conn);
            };
            link.up = true;
            if !lp.config().match_replies {
                lp.on_message(conn, move |lp, message| link_message(lp, server, conn, message));
            }
            lp.on_close(conn, move |lp, reason| link_closed(lp, server, conn, reason));
            flush(lp, server);
            let unused = state(lp).links.get(&server).is_some_and(|link| {
                link.conn == conn && link.in_flight.is_empty() && link.pending.is_empty()
            });
            if unused {
                close_link(lp, server);
            }
        }
        Err(errno) => {
            let Some(link) = state(lp).links.remove(&server) else {
                return;
            };
            for (query, at) in link.pending {
                fail_tcp(lp, &query, at, io::Error::from(errno));
            }
        }
    }
}

fn flush(lp: &mut Loop, server: SocketAddr) {
    let match_replies = lp.config().match_replies;
    loop {
        let (conn, query, at, id) = {
            let Some(link) = state(lp).links.get_mut(&server) else {
                return;
            };
            let front = link.pending.front().map(|(query, _)| {
                let running = query.borrow();
                (running.done.is_some(), running.walk.id())
            });
            let carrying = !link.in_flight.is_empty();
            match turn(
                link.up,
                match_replies,
                carrying,
                |id| link.in_flight.contains_key(&id),
                front,
            ) {
                Turn::Wait => break,
                Turn::Drop => {
                    link.pending.pop_front();
                    continue;
                }
                Turn::Send => {}
            }
            let Some((query, at)) = link.pending.pop_front() else {
                break;
            };
            let id = query.borrow().walk.id();
            (link.conn, query, at, id)
        };
        let pdu = {
            let running = query.borrow();
            let message = running.walk.query_for(at);
            let length = u16::try_from(message.len()).unwrap_or(u16::MAX).to_be_bytes();
            [&length[..], message].concat()
        };
        let sent = if match_replies {
            lp.request(conn, pdu, move |lp, reply| {
                link_reply(lp, server, conn, id, reply)
            })
            .map(|_| ())
        } else {
            lp.send(conn, pdu)
        };
        match sent {
            Ok(()) => {
                let idle = state(lp).links.get_mut(&server).and_then(|link| {
                    link.in_flight.insert(id, (Rc::clone(&query), at));
                    link.idle.take()
                });
                if let Some(idle) = idle {
                    lp.cancel_timer(idle);
                }
            }
            Err(err) => fail_tcp(lp, &query, at, err),
        }
    }
    arm_idle(lp, server);
}

#[derive(Debug, PartialEq, Eq)]
enum Turn {
    Send,
    Drop,
    Wait,
}

fn turn(
    up: bool,
    one_at_a_time: bool,
    carrying: bool,
    in_flight: impl Fn(u16) -> bool,
    front: Option<(bool, u16)>,
) -> Turn {
    match front {
        _ if !up || one_at_a_time && carrying => Turn::Wait,
        None => Turn::Wait,
        Some((false, _)) => Turn::Drop,
        Some((true, id)) if in_flight(id) => Turn::Wait,
        Some((true, _)) => Turn::Send,
    }
}

fn link_message(lp: &mut Loop, server: SocketAddr, conn: ConnId, mut message: Message) {
    let body = message.body.take();
    if let [high, low, ..] = body[..] {
        let id = u16::from_be_bytes([high, low]);
        let entry = state(lp)
            .links
            .get_mut(&server)
            .filter(|link| link.conn == conn)
            .and_then(|link| link.in_flight.remove(&id));
        if let Some((query, at)) = entry {
            query.borrow_mut().walk.on_tcp(at, &body, Instant::now());
            drive(lp, &query);
        }
    }
    flush(lp, server);
}

fn link_reply(
    lp: &mut Loop,
    server: SocketAddr,
    conn: ConnId,
    id: u16,
    reply: std::result::Result<Message, CloseReason>,
) {
    let Ok(mut message) = reply else {
        return;
    };
    let entry = state(lp)
        .links
        .get_mut(&server)
        .filter(|link| link.conn == conn)
        .and_then(|link| link.in_flight.remove(&id));
    if let Some((query, at)) = entry {
        query
            .borrow_mut()
            .walk
            .on_tcp(at, &message.body.take(), Instant::now());
        drive(lp, &query);
    }
    flush(lp, server);
}

fn link_closed(lp: &mut Loop, server: SocketAddr, conn: ConnId, reason: CloseReason) {
    let current = state(lp).links.get(&server).is_some_and(|link| link.conn == conn);
    let Some(link) = current.then(|| state(lp).links.remove(&server)).flatten() else {
        return;
    };
    if let Some(idle) = link.idle {
        lp.cancel_timer(idle);
    }
    for (query, at) in link.in_flight.into_values().chain(link.pending) {
        if query.borrow().done.is_none() {
            continue;
        }
        let again = !std::mem::replace(&mut query.borrow_mut().retried, true);
        if again {
            ask(lp, &query, at, Over::Tcp);
        } else {
            let err = io::Error::new(
                ErrorKind::ConnectionAborted,
                format!("closed before a reply: {reason:?}"),
            );
            fail_tcp(lp, &query, at, err);
        }
    }
}

fn arm_idle(lp: &mut Loop, server: SocketAddr) {
    let conn = {
        let Some(link) = state(lp).links.get_mut(&server) else {
            return;
        };
        link.pending.retain(|(query, _)| query.borrow().done.is_some());
        let running = link
            .in_flight
            .values()
            .any(|(query, _)| query.borrow().done.is_some());
        if !link.up || running || !link.pending.is_empty() || link.idle.is_some() {
            return;
        }
        link.conn
    };
    let timer = lp.timer(IDLE, move |lp| {
        let idle = state(lp)
            .links
            .get_mut(&server)
            .filter(|link| link.conn == conn)
            .is_some_and(|link| {
                link.idle = None;
                let running = link
                    .in_flight
                    .values()
                    .any(|(query, _)| query.borrow().done.is_some());
                !running && link.pending.is_empty()
            });
        if idle {
            close_link(lp, server);
        }
    });
    if let Some(link) = state(lp).links.get_mut(&server) {
        link.idle = Some(timer);
    }
}

fn close_link(lp: &mut Loop, server: SocketAddr) {
    if let Some(link) = state(lp).links.remove(&server) {
        if let Some(idle) = link.idle {
            lp.cancel_timer(idle);
        }
        lp.close(link.conn);
    }
}

fn fail_tcp(lp: &mut Loop, query: &Query, at: usize, err: io::Error) {
    query
        .borrow_mut()
        .walk
        .on_failure(at, true, Failure::Io(err), Instant::now());
    drive(lp, query);
}

fn tcp_frame(buf: &[u8]) -> Framing {
    match buf {
        [] => Framing::Need(2),
        [_] => Framing::NeedInMessage(1),
        [high, low, ..] => match u16::from_be_bytes([*high, *low]) {
            0 => Framing::Invalid,
            length => Framing::Complete {
                header_len: 2,
                body_len: usize::from(length),
            },
        },
    }
}

fn finish(lp: &mut Loop, query: &Query, outcome: Result<Reply>) {
    let (done, sockets, links, timer, reserved) = {
        let mut running = query.borrow_mut();
        (
            running.done.take(),
            std::mem::take(&mut running.sockets),
            std::mem::take(&mut running.links),
            running.timer.take(),
            std::mem::take(&mut running.reserved),
        )
    };
    for sock in sockets.into_iter().flatten() {
        lp.close_udp(sock);
    }
    if let Some(timer) = timer {
        lp.cancel_timer(timer);
    }
    for server in links {
        arm_idle(lp, server);
    }
    if reserved > 0 {
        state(lp).reserved -= reserved;
        admit_waiting(lp);
    }
    if let Some(done) = done {
        done(lp, outcome);
    }
}

fn ordered(v6: Vec<IpAddr>, v4: Vec<IpAddr>, global_ipv6: bool) -> Vec<IpAddr> {
    if global_ipv6 {
        [v6, v4].concat()
    } else {
        [v4, v6].concat()
    }
}

fn global_ipv6(text: &str) -> bool {
    text.lines().any(|line| {
        let mut fields = line.split_ascii_whitespace().skip(3);
        let (Some(scope), Some(Ok(flags))) =
            (fields.next(), fields.next().map(|f| u8::from_str_radix(f, 16)))
        else {
            return false;
        };
        scope == SCOPE_GLOBAL && flags & UNUSABLE == 0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_global_ipv6_address() {
        let loopback = "00000000000000000000000000000001 01 80 10 80       lo\n";
        let link = "fe800000000000000000000000000001 02 40 20 80     eth0\n";
        let tentative = "20010db8000000000000000000000001 02 40 00 c0     eth0\n";
        let global = "20010db8000000000000000000000002 02 40 00 80     eth0\n";
        assert!(!global_ipv6(""));
        assert!(!global_ipv6(&[loopback, link, tentative].concat()));
        assert!(global_ipv6(&[loopback, link, global].concat()));
    }

    /// RFC 7766 §6.2.1.
    #[test]
    fn the_turn_of_a_connections_queue() {
        let flying = |id| id == 7;
        let idle = |_| false;
        assert_eq!(turn(true, false, true, flying, Some((true, 7))), Turn::Wait);
        assert_eq!(turn(true, false, true, flying, Some((true, 8))), Turn::Send);
        assert_eq!(turn(true, false, true, flying, Some((false, 7))), Turn::Drop);
        assert_eq!(turn(false, false, false, idle, Some((true, 8))), Turn::Wait);
        assert_eq!(turn(true, true, true, flying, Some((true, 8))), Turn::Wait);
        assert_eq!(turn(true, true, false, idle, Some((true, 8))), Turn::Send);
        assert_eq!(turn(true, false, false, idle, None), Turn::Wait);
    }

    #[test]
    fn the_order_of_the_families() {
        let v6: Vec<IpAddr> = vec!["2001:db8::2".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let v4: Vec<IpAddr> = vec!["192.0.2.2".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        assert_eq!(
            ordered(v6.clone(), v4.clone(), true),
            [v6.clone(), v4.clone()].concat()
        );
        assert_eq!(ordered(v6.clone(), v4.clone(), false), [v4, v6].concat());
    }
}
