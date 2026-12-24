// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [`Walk`]: one name's walk over the nameservers, without I/O.
//!
//! The first nameserver is asked over UDP at once. After each stagger without an answer the next is asked as
//! well, and a nameserver that fails gives way to the next at once. Once every nameserver has been asked,
//! those that have not failed are asked again in the same order, with the wait between them doubled each
//! round, until the walk's time is up. A query that is sent again is the same query, so a reply to any of its
//! sendings counts.
//!
//! A reply counts only if it is a reply to this query, with its id, its opcode and its question. A reply that
//! reports a failure may leave the question out. The first reply that is a success, or that says that the
//! name does not exist, ends the walk if its aliases can be followed. Any other response code fails its
//! nameserver alone. A truncated reply is asked again of the same nameserver over TCP. The walk fails once
//! every nameserver has failed, or when its time is up.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::answer::chain;
use crate::dnssec::Dnssec;
use crate::error::{Error, Failure, Result, ServerError};
use crate::message::{
    self, CLASS_IN, OPCODE_QUERY, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED,
    RCODE_SERVFAIL, Response, same_name,
};

const MAX_DOUBLINGS: u32 = 16;

const STAGGER: Duration = Duration::from_secs(1);

const TIMEOUT: Duration = Duration::from_secs(10);

const MIN_STAGGER: Duration = Duration::from_millis(10);

/// How a walk asks its nameservers.
#[derive(Clone, Debug)]
pub struct Config {
    /// The nameservers, in the order that they are asked. One named twice is asked once.
    pub nameservers: Vec<SocketAddr>,
    /// How long a nameserver has the query to itself before the next is asked as well, and the first wait
    /// before a query is sent again. It is at least 10 ms.
    pub stagger: Duration,
    /// How long the walk may take from its start.
    pub timeout: Duration,
    /// What the query asks of DNSSEC.
    pub dnssec: Dnssec,
    /// How many rounds of sendings a walk makes, as `options attempts` of `resolv.conf` has it, or rounds
    /// until the timeout where it is `None`.
    pub attempts: Option<u32>,
}

impl Config {
    /// The nameservers at `nameservers`, each of which has a query to itself for a second, with ten seconds
    /// for a walk in all and nothing asked of DNSSEC.
    pub fn new(nameservers: Vec<SocketAddr>) -> Config {
        Config {
            nameservers,
            stagger: STAGGER,
            timeout: TIMEOUT,
            dnssec: Dnssec::default(),
            attempts: None,
        }
    }

    #[cfg(feature = "client")]
    pub(crate) fn time_of_rounds(&self, rounds: u32) -> Duration {
        let stagger = self.stagger.max(MIN_STAGGER);
        let servers =
            u32::try_from(self.nameservers.iter().collect::<HashSet<_>>().len()).unwrap_or(u32::MAX);
        (0..rounds).fold(Duration::ZERO, |time, round| {
            time.saturating_add(gap(stagger, round).saturating_mul(servers))
        })
    }
}

/// A reply that ends a walk, with the nameserver that sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The nameserver.
    pub server: SocketAddr,
    /// Whether the reply came over TCP.
    pub tcp: bool,
    /// The reply.
    pub response: Response,
}

/// What a walk asks of the I/O that runs it.
#[derive(Debug)]
pub enum Step {
    /// Send the query over UDP to the nameserver at this index, again where it was sent before.
    Udp(usize),
    /// Send the query over TCP to the nameserver at this index.
    Tcp(usize),
    /// The walk ends with this outcome.
    Done(Result<Reply>),
}

/// One name's walk over its nameservers.
#[derive(Debug)]
pub struct Walk {
    query: Vec<u8>,
    plain: Vec<u8>,
    edns: Vec<bool>,
    unanswered: Vec<u32>,
    fallback: bool,
    resend: Vec<usize>,
    attempts: Option<u32>,
    id: u16,
    name: String,
    qtype: u16,
    servers: Vec<SocketAddr>,
    stagger: Duration,
    deadline: Instant,
    round: u32,
    next: usize,
    next_at: Instant,
    failed: Vec<bool>,
    over_tcp: HashSet<usize>,
    tcp_due: Vec<usize>,
    errors: Vec<ServerError>,
    outcome: Option<Result<Reply>>,
    ended: bool,
}

enum Judged {
    Other,
    Failure(u8),
    Reply,
}

impl Walk {
    /// A walk of the query `id` for the records of type `qtype` of `name` over the nameservers of `config`,
    /// which starts at `now`.
    pub fn new(id: u16, name: &str, qtype: u16, config: &Config, now: Instant) -> Result<Walk> {
        let mut seen = HashSet::new();
        let mut servers = config.nameservers.clone();
        servers.retain(|server| seen.insert(*server));
        let failed = vec![false; servers.len()];
        Ok(Walk {
            query: message::query_with(id, name, qtype, config.dnssec)?,
            plain: message::query_plain(id, name, qtype, config.dnssec)?,
            edns: vec![true; failed.len()],
            unanswered: vec![0; failed.len()],
            fallback: !config.dnssec.dnssec_ok,
            resend: Vec::new(),
            attempts: config.attempts,
            id,
            name: name.to_owned(),
            qtype,
            servers,
            stagger: config.stagger.max(MIN_STAGGER),
            deadline: later(now, config.timeout),
            round: 0,
            next: 0,
            next_at: now,
            failed,
            over_tcp: HashSet::new(),
            tcp_due: Vec::new(),
            errors: Vec::new(),
            outcome: None,
            ended: false,
        })
    }

    /// The query's id.
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The query as it is sent to a nameserver that takes the OPT record.
    pub fn query(&self) -> &[u8] {
        &self.query
    }

    /// The query as it is sent to the nameserver at `server`, which is without the OPT record where that
    /// nameserver refused it.
    pub fn query_for(&self, server: usize) -> &[u8] {
        match self.edns.get(server) {
            Some(false) => &self.plain,
            _ => &self.query,
        }
    }

    /// The nameservers, in the order that they are asked.
    pub fn servers(&self) -> &[SocketAddr] {
        &self.servers
    }

    /// When the walk's time is up.
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// What is due at `now`, and when the walk is next due where it has not ended.
    pub fn poll(&mut self, now: Instant) -> (Vec<Step>, Option<Instant>) {
        if self.ended {
            return (Vec::new(), None);
        }
        if let Some(outcome) = self.outcome.take() {
            return self.end(outcome);
        }
        if self.failed.iter().all(|failed| *failed) {
            let errors = std::mem::take(&mut self.errors);
            return self.end(Err(Error::NoNameservers { errors }));
        }
        if now >= self.deadline {
            let errors = std::mem::take(&mut self.errors);
            return self.end(Err(Error::Timeout { errors }));
        }
        let mut steps: Vec<Step> = self.tcp_due.drain(..).map(Step::Tcp).collect();
        steps.extend(self.resend.drain(..).map(Step::Udp));
        while now >= self.next_at {
            let Some(at) = self.next_to_ask() else {
                break;
            };
            steps.push(Step::Udp(at));
            self.next = at + 1;
            self.next_at = later(now, gap(self.stagger, self.round));
        }
        for step in &steps {
            if let Step::Udp(at) = step
                && self.edns[*at]
            {
                self.unanswered[*at] += 1;
            }
        }
        let askable = (0..self.servers.len()).any(|at| self.askable(at));
        let wake = if askable {
            self.next_at.min(self.deadline)
        } else {
            self.deadline
        };
        (steps, Some(wake))
    }

    /// Take the datagram `bytes` that the nameserver at `server` sent over UDP.
    pub fn on_udp(&mut self, server: usize, bytes: &[u8], now: Instant) {
        if self.ended || self.failed.get(server) != Some(&false) || self.over_tcp.contains(&server) {
            return;
        }
        let Ok(response) = message::parse(bytes) else {
            return;
        };
        match self.judge(&response) {
            Judged::Other => {}
            Judged::Failure(rcode) => self.refused(server, false, rcode, now),
            Judged::Reply if response.truncated => {
                self.over_tcp.insert(server);
                self.tcp_due.push(server);
            }
            Judged::Reply => self.answered(server, false, response, now),
        }
    }

    /// Take the message `bytes` that the nameserver at `server` sent over TCP in reply to this query.
    pub fn on_tcp(&mut self, server: usize, bytes: &[u8], now: Instant) {
        if self.ended || !self.over_tcp.contains(&server) {
            return;
        }
        let response = match message::parse(bytes) {
            Ok(response) => response,
            Err(Error::Malformed(why)) => return self.fail(server, true, Failure::Malformed(why), now),
            Err(_) => {
                return self.fail(
                    server,
                    true,
                    Failure::Malformed("a reply that does not decode"),
                    now,
                );
            }
        };
        match self.judge(&response) {
            Judged::Other => self.fail(server, true, Failure::Malformed("a reply to another query"), now),
            Judged::Failure(rcode) => self.refused(server, true, rcode, now),
            Judged::Reply if response.truncated => {
                self.fail(
                    server,
                    true,
                    Failure::Malformed("a truncated reply over TCP"),
                    now,
                );
            }
            Judged::Reply => self.answered(server, true, response, now),
        }
    }

    /// Fail the nameserver at `server` with `failure`, as when it cannot be reached, over TCP where `tcp`.
    pub fn on_failure(&mut self, server: usize, tcp: bool, failure: Failure, now: Instant) {
        if self.ended || self.failed.get(server) != Some(&false) {
            return;
        }
        self.fail(server, tcp, failure, now);
    }

    fn judge(&self, response: &Response) -> Judged {
        if response.id != self.id || response.opcode != OPCODE_QUERY {
            return Judged::Other;
        }
        match &response.question {
            None if matches!(
                response.rcode,
                RCODE_FORMERR | RCODE_SERVFAIL | RCODE_NOTIMP | RCODE_REFUSED
            ) =>
            {
                Judged::Failure(response.rcode)
            }
            None => Judged::Other,
            Some(question)
                if question.qtype == self.qtype
                    && question.qclass == CLASS_IN
                    && same_name(&question.name, &self.name) =>
            {
                Judged::Reply
            }
            Some(_) => Judged::Other,
        }
    }

    fn answered(&mut self, server: usize, tcp: bool, response: Response, now: Instant) {
        match response.rcode {
            RCODE_NOERROR | RCODE_NXDOMAIN => match chain(&response, &self.name, self.qtype) {
                Ok(_) => {
                    self.outcome = Some(Ok(Reply {
                        server: self.servers[server],
                        tcp,
                        response,
                    }));
                }
                Err(why) => self.fail(server, tcp, Failure::Malformed(why), now),
            },
            rcode => self.refused(server, tcp, rcode, now),
        }
    }

    fn refused(&mut self, server: usize, tcp: bool, rcode: u8, now: Instant) {
        if rcode == RCODE_FORMERR && self.fallback {
            let owed = !tcp && self.unanswered[server] > 0;
            if owed {
                self.unanswered[server] -= 1;
            }
            if self.edns[server] {
                self.edns[server] = false;
                if tcp {
                    self.tcp_due.push(server);
                } else {
                    self.resend.push(server);
                }
                return;
            }
            if owed {
                return;
            }
        }
        self.fail(server, tcp, Failure::Rcode(rcode), now);
    }

    fn fail(&mut self, server: usize, tcp: bool, failure: Failure, now: Instant) {
        self.failed[server] = true;
        self.over_tcp.remove(&server);
        self.errors.push(ServerError {
            server: self.servers[server],
            tcp,
            failure,
        });
        self.next_at = now;
    }

    fn askable(&self, at: usize) -> bool {
        !self.failed[at] && !self.over_tcp.contains(&at)
    }

    fn next_to_ask(&mut self) -> Option<usize> {
        if let Some(at) = (self.next..self.servers.len()).find(|at| self.askable(*at)) {
            return Some(at);
        }
        if self.attempts.is_some_and(|attempts| self.round + 1 >= attempts) {
            self.next_at = self.deadline;
            return None;
        }
        let first = (0..self.servers.len()).find(|at| self.askable(*at))?;
        self.round += 1;
        Some(first)
    }

    fn end(&mut self, outcome: Result<Reply>) -> (Vec<Step>, Option<Instant>) {
        self.ended = true;
        (vec![Step::Done(outcome)], None)
    }
}

fn gap(stagger: Duration, round: u32) -> Duration {
    stagger.saturating_mul(1 << round.min(MAX_DOUBLINGS))
}

fn later(now: Instant, after: Duration) -> Instant {
    now.checked_add(after)
        .unwrap_or_else(|| now + Duration::from_secs(u32::MAX.into()))
}
