// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The walk over the nameservers, without I/O.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use truenas_dns::message::{self, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_SRV};
use truenas_dns::{Config, Data, Dnssec, Error, Failure, Reply, ServerError, Step, Walk};

const NAME: &str = "dc1.example.test";
const ID: u16 = 0x4d2a;

const STAGGER: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(10);

/// RFC 1035 §4.1.1.
const QR_RD_RA: u16 = 0x8180;
const TC: u16 = 0x0200;

/// RFC 1035 §4.1.1.
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;

/// RFC 1035 §4.1.1.
const HEADER_LEN: usize = 12;

/// RFC 6891 §6.1.2.
const OPT_LEN: usize = 11;

/// RFC 1035 §4.1.4.
const TO_QUESTION: [u8; 2] = [0xc0, 0x0c];

/// RFC 1035 §4.1.3.
const A_FIELDS: [u8; 10] = [0, 1, 0, 1, 0, 0, 0, 60, 0, 4];

const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

fn servers(count: u8) -> Vec<SocketAddr> {
    (1..=count)
        .map(|n| SocketAddr::from(([192, 0, 2, 100 + n], 53)))
        .collect()
}

fn config(nameservers: Vec<SocketAddr>, timeout: Duration) -> Config {
    Config {
        nameservers,
        stagger: STAGGER,
        timeout,
        dnssec: Dnssec::default(),
        attempts: None,
    }
}

fn reply(query: &[u8], rcode: u8, truncated: bool, answer: bool) -> Vec<u8> {
    let flags = QR_RD_RA | u16::from(rcode) | if truncated { TC } else { 0 };
    let mut bytes = query[..size_of::<u16>()].to_vec();
    bytes.extend_from_slice(&flags.to_be_bytes());
    // One question, the answers, and no authority or additional records.
    for count in [1, u16::from(answer), 0, 0] {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    let opt = u16::from_be_bytes([query[10], query[11]]) > 0;
    let end = if opt { query.len() - OPT_LEN } else { query.len() };
    bytes.extend_from_slice(&query[HEADER_LEN..end]);
    if answer {
        bytes.extend_from_slice(&TO_QUESTION);
        bytes.extend_from_slice(&A_FIELDS);
        bytes.extend_from_slice(&ADDRESS.octets());
    }
    bytes
}

fn bare(query: &[u8], rcode: u8) -> Vec<u8> {
    let mut bytes = query[..size_of::<u16>()].to_vec();
    bytes.extend_from_slice(&(QR_RD_RA | u16::from(rcode)).to_be_bytes());
    bytes.extend_from_slice(&[0; 8]);
    bytes
}

#[derive(Debug, PartialEq)]
enum Ask {
    Udp(usize),
    Tcp(usize),
}

fn asks(steps: Vec<Step>) -> Vec<Ask> {
    steps
        .into_iter()
        .map(|step| match step {
            Step::Udp(at) => Ask::Udp(at),
            Step::Tcp(at) => Ask::Tcp(at),
            Step::Done(outcome) => panic!("the walk ended: {outcome:?}"),
        })
        .collect()
}

fn ended(steps: Vec<Step>) -> truenas_dns::Result<Reply> {
    let mut steps = steps.into_iter();
    match (steps.next(), steps.next()) {
        (Some(Step::Done(outcome)), None) => outcome,
        other => panic!("the walk did not end: {other:?}"),
    }
}

fn trace(errors: &[ServerError]) -> Vec<(SocketAddr, bool, Option<u8>)> {
    errors
        .iter()
        .map(|error| {
            let rcode = match error.failure {
                Failure::Rcode(rcode) => Some(rcode),
                _ => None,
            };
            (error.server, error.tcp, rcode)
        })
        .collect()
}

fn walk(servers: Vec<SocketAddr>, timeout: Duration, now: Instant) -> Walk {
    Walk::new(ID, NAME, TYPE_A, &config(servers, timeout), now).unwrap()
}

#[test]
fn one_more_nameserver_after_each_stagger() {
    let now = Instant::now();
    let mut walk = walk(servers(3), TIMEOUT, now);
    let (steps, wake) = walk.poll(now);
    assert_eq!(asks(steps), [Ask::Udp(0)]);
    assert_eq!(wake, Some(now + STAGGER));
    let (steps, wake) = walk.poll(now + STAGGER / 2);
    assert_eq!(asks(steps), []);
    assert_eq!(wake, Some(now + STAGGER));
    let (steps, wake) = walk.poll(now + STAGGER);
    assert_eq!(asks(steps), [Ask::Udp(1)]);
    assert_eq!(wake, Some(now + 2 * STAGGER));
    let (steps, wake) = walk.poll(now + 2 * STAGGER);
    assert_eq!(asks(steps), [Ask::Udp(2)]);
    assert_eq!(wake, Some(now + 3 * STAGGER));
}

/// RFC 1123 §6.1.3.3 and RFC 1035 §7.3.
#[test]
fn a_silent_nameserver_is_asked_again_with_backoff() {
    let now = Instant::now();
    let mut walk = walk(servers(1), TIMEOUT, now);
    let query = walk.query().to_vec();
    let mut sent = Vec::new();
    let mut at = now;
    for _ in 0..4 {
        let (steps, wake) = walk.poll(at);
        assert_eq!(asks(steps), [Ask::Udp(0)]);
        sent.push(at - now);
        at = wake.unwrap();
    }
    assert_eq!(sent, [Duration::ZERO, STAGGER, 3 * STAGGER, 7 * STAGGER]);
    assert_eq!(at, now + TIMEOUT);
    let later = now + 8 * STAGGER;
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, false, true), later);
    assert_eq!(ended(walk.poll(later).0).unwrap().response.answers.len(), 1);
}

#[test]
fn a_failed_nameserver_is_not_asked_again() {
    let now = Instant::now();
    let mut walk = walk(servers(2), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, SERVFAIL, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
    let (steps, wake) = walk.poll(now + STAGGER);
    assert_eq!(asks(steps), [Ask::Udp(1)]);
    assert_eq!(wake, Some(now + 3 * STAGGER));
}

#[test]
fn a_failing_nameserver_gives_way_at_once() {
    let now = Instant::now();
    let mut walk = walk(servers(2), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    let soon = now + STAGGER / 10;
    walk.on_udp(0, &reply(&query, SERVFAIL, false, false), soon);
    let (steps, wake) = walk.poll(soon);
    assert_eq!(asks(steps), [Ask::Udp(1)]);
    assert_eq!(wake, Some(soon + STAGGER));
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, false, true), soon);
    let (steps, wake) = walk.poll(soon);
    assert_eq!(asks(steps), []);
    assert_eq!(wake, Some(soon + STAGGER));
}

#[test]
fn the_first_answer_ends_the_walk() {
    let now = Instant::now();
    let servers = servers(2);
    let mut walk = walk(servers.clone(), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.poll(now + STAGGER);
    let then = now + STAGGER + STAGGER / 10;
    walk.on_udp(1, &reply(&query, RCODE_NOERROR, false, true), then);
    let reply_ = ended(walk.poll(then).0).unwrap();
    assert_eq!((reply_.server, reply_.tcp), (servers[1], false));
    assert_eq!(reply_.response.rcode, RCODE_NOERROR);
    assert!(matches!(reply_.response.answers[0].data, Data::A(address) if address == ADDRESS));
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, false, true), then);
    let (steps, wake) = walk.poll(then);
    assert!(steps.is_empty() && wake.is_none(), "{steps:?} {wake:?}");
}

#[test]
fn a_name_that_does_not_exist_is_an_answer() {
    let now = Instant::now();
    let mut walk = walk(servers(2), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, RCODE_NXDOMAIN, false, false), now);
    assert_eq!(ended(walk.poll(now).0).unwrap().response.rcode, RCODE_NXDOMAIN);
}

/// RFC 5452 §9.1.
#[test]
fn only_the_reply_to_the_query_counts() {
    let now = Instant::now();
    let mut walk = walk(servers(1), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    let mut other_id = reply(&query, RCODE_NOERROR, false, true);
    other_id[1] ^= 1;
    let mut other_name = reply(&query, RCODE_NOERROR, false, true);
    other_name[HEADER_LEN + 1] = b'e';
    let other_type = reply(
        &message::query(ID, NAME, TYPE_SRV).unwrap(),
        RCODE_NOERROR,
        false,
        false,
    );
    let mut other_opcode = reply(&query, RCODE_NOERROR, false, true);
    other_opcode[2] |= 2 << 3;
    let mut not_a_reply = reply(&query, RCODE_NOERROR, false, true);
    not_a_reply[2] &= 0x7f;
    for datagram in [
        other_id,
        other_name,
        other_type,
        other_opcode,
        not_a_reply,
        vec![0xff; 5],
    ] {
        walk.on_udp(0, &datagram, now);
        let (steps, wake) = walk.poll(now);
        assert_eq!(asks(steps), []);
        assert_eq!(wake, Some(now + STAGGER));
    }
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, false, true), now);
    assert_eq!(ended(walk.poll(now).0).unwrap().response.answers.len(), 1);
}

/// RFC 7766 §7.
#[test]
fn a_failure_without_the_question_fails_its_nameserver() {
    let now = Instant::now();
    let servers = servers(2);
    let mut walk = walk(servers.clone(), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &bare(&query, RCODE_NOERROR), now);
    assert_eq!(asks(walk.poll(now).0), []);
    walk.on_udp(0, &bare(&query, REFUSED), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
    walk.on_udp(1, &bare(&query, SERVFAIL), now);
    match ended(walk.poll(now).0) {
        Err(Error::NoNameservers { errors }) => assert_eq!(
            trace(&errors),
            [
                (servers[0], false, Some(REFUSED)),
                (servers[1], false, Some(SERVFAIL))
            ]
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_reply_that_cannot_be_taken_fails_its_nameserver() {
    let now = Instant::now();
    let mut walk = walk(servers(2), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, RCODE_NXDOMAIN, false, true), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
}

#[test]
fn a_truncated_reply_is_asked_again_over_tcp() {
    let now = Instant::now();
    let mut walk = walk(servers(1), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, true, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Tcp(0)]);
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, false, true), now);
    let (steps, wake) = walk.poll(now + 5 * STAGGER);
    assert_eq!(asks(steps), []);
    assert_eq!(wake, Some(now + TIMEOUT));
    walk.on_tcp(0, &reply(&query, RCODE_NOERROR, false, true), now);
    let reply_ = ended(walk.poll(now).0).unwrap();
    assert!(reply_.tcp);
    assert_eq!(reply_.response.answers.len(), 1);
}

#[test]
fn a_bad_reply_over_tcp_fails_its_nameserver() {
    let now = Instant::now();
    let servers = servers(3);
    let mut walk = walk(servers.clone(), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_tcp(0, &reply(&query, RCODE_NOERROR, false, true), now);
    assert_eq!(asks(walk.poll(now).0), []);
    walk.on_udp(0, &reply(&query, RCODE_NOERROR, true, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Tcp(0)]);
    walk.on_tcp(0, &reply(&query, RCODE_NOERROR, true, true), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
    walk.on_udp(1, &reply(&query, RCODE_NOERROR, true, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Tcp(1)]);
    let mut other_id = reply(&query, RCODE_NOERROR, false, true);
    other_id[1] ^= 1;
    walk.on_tcp(1, &other_id, now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(2)]);
    walk.on_udp(2, &reply(&query, SERVFAIL, false, false), now);
    match ended(walk.poll(now).0) {
        Err(Error::NoNameservers { errors }) => assert_eq!(
            trace(&errors),
            [
                (servers[0], true, None),
                (servers[1], true, None),
                (servers[2], false, Some(SERVFAIL))
            ]
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_nameserver_failing_ends_the_walk_with_each_failure() {
    let now = Instant::now();
    let servers = servers(2);
    let mut walk = walk(servers.clone(), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, SERVFAIL, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
    walk.on_failure(
        1,
        false,
        Failure::Io(io::ErrorKind::ConnectionRefused.into()),
        now,
    );
    match ended(walk.poll(now).0) {
        Err(Error::NoNameservers { errors }) => {
            assert_eq!(
                trace(&errors),
                [(servers[0], false, Some(SERVFAIL)), (servers[1], false, None)]
            );
            let refused = |err: &io::Error| err.kind() == io::ErrorKind::ConnectionRefused;
            assert!(matches!(&errors[1].failure, Failure::Io(err) if refused(err)));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_walk_ends_at_its_timeout() {
    let now = Instant::now();
    let timeout = 3 * STAGGER;
    let servers = servers(10);
    let mut walk = walk(servers.clone(), timeout, now);
    let query = walk.query().to_vec();
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(0)]);
    walk.on_udp(0, &reply(&query, SERVFAIL, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
    assert_eq!(asks(walk.poll(now + STAGGER).0), [Ask::Udp(2)]);
    let (steps, wake) = walk.poll(now + 2 * STAGGER);
    assert_eq!(asks(steps), [Ask::Udp(3)]);
    assert_eq!(wake, Some(now + timeout));
    match ended(walk.poll(now + timeout).0) {
        Err(Error::Timeout { errors }) => assert_eq!(trace(&errors), [(servers[0], false, Some(SERVFAIL))]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_nameserver_named_twice_is_asked_once() {
    let now = Instant::now();
    let server = servers(1)[0];
    let mut walk = walk(vec![server, server], TIMEOUT, now);
    assert_eq!(walk.servers(), [server]);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, SERVFAIL, false, false), now);
    match ended(walk.poll(now).0) {
        Err(Error::NoNameservers { errors }) => assert_eq!(trace(&errors), [(server, false, Some(SERVFAIL))]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_walk_without_nameservers_ends_at_once() {
    let now = Instant::now();
    let mut walk = walk(Vec::new(), TIMEOUT, now);
    assert!(matches!(ended(walk.poll(now).0), Err(Error::NoNameservers { errors }) if errors.is_empty()));
}

/// RFC 3225 §3.
#[test]
fn the_query_asks_what_the_configuration_says() {
    let mut config = config(servers(1), TIMEOUT);
    config.dnssec.dnssec_ok = true;
    let walk = Walk::new(ID, NAME, TYPE_A, &config, Instant::now()).unwrap();
    let dnssec = Dnssec {
        dnssec_ok: true,
        ..Dnssec::default()
    };
    assert_eq!(
        walk.query(),
        message::query_with(ID, NAME, TYPE_A, dnssec).unwrap()
    );
}

#[test]
fn attempts_cap_the_rounds() {
    let now = Instant::now();
    let mut config = config(servers(1), TIMEOUT);
    config.attempts = Some(2);
    let mut walk = Walk::new(ID, NAME, TYPE_A, &config, now).unwrap();
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(0)]);
    let (steps, wake) = walk.poll(now + STAGGER);
    assert_eq!(asks(steps), [Ask::Udp(0)]);
    assert_eq!(wake, Some(now + 3 * STAGGER));
    let (steps, wake) = walk.poll(now + 3 * STAGGER);
    assert_eq!(asks(steps), []);
    assert_eq!(wake, Some(now + TIMEOUT));
}

/// RFC 6891 §6.2.2.
#[test]
fn a_nameserver_without_edns_is_asked_without_the_opt_record() {
    let now = Instant::now();
    let mut walk = walk(servers(2), TIMEOUT, now);
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, FORMERR, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(0)]);
    let plain = walk.query_for(0).to_vec();
    assert_eq!(
        plain,
        message::query_plain(ID, NAME, TYPE_A, Dnssec::default()).unwrap()
    );
    walk.on_udp(0, &reply(&plain, RCODE_NOERROR, false, true), now);
    assert_eq!(ended(walk.poll(now).0).unwrap().response.answers.len(), 1);

    let mut walk = self::walk(servers(2), TIMEOUT, now);
    walk.poll(now);
    walk.on_udp(0, &reply(&query, FORMERR, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(0)]);
    walk.on_udp(0, &reply(&plain, FORMERR, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
    assert_eq!(walk.query_for(1), &query[..]);
}

/// RFC 6891 §6.2.2 and §7, with the sendings of RFC 1035 §7.3, any of which a reply over UDP may answer.
#[test]
fn a_late_formerr_to_a_sending_with_the_opt_record_is_passed_over() {
    let now = Instant::now();
    let server = servers(1)[0];
    let mut walk = walk(vec![server], TIMEOUT, now);
    let query = walk.query().to_vec();
    let formerr = reply(&query, FORMERR, false, false);
    let late = now + STAGGER + STAGGER / 2;
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(0)]);
    assert_eq!(asks(walk.poll(now + STAGGER).0), [Ask::Udp(0)]);
    walk.on_udp(0, &formerr, late);
    assert_eq!(asks(walk.poll(late).0), [Ask::Udp(0)]);
    let plain = walk.query_for(0).to_vec();
    walk.on_udp(0, &formerr, late);
    let (steps, wake) = walk.poll(late);
    assert_eq!(asks(steps), []);
    assert_eq!(wake, Some(now + 3 * STAGGER));
    walk.on_udp(0, &reply(&plain, RCODE_NOERROR, false, true), late);
    assert_eq!(ended(walk.poll(late).0).unwrap().response.answers.len(), 1);

    let mut walk = self::walk(vec![server], TIMEOUT, now);
    walk.poll(now);
    walk.poll(now + STAGGER);
    walk.on_udp(0, &formerr, late);
    walk.poll(late);
    walk.on_udp(0, &formerr, late);
    walk.on_udp(0, &formerr, late);
    match ended(walk.poll(late).0) {
        Err(Error::NoNameservers { errors }) => assert_eq!(trace(&errors), [(server, false, Some(FORMERR))]),
        other => panic!("{other:?}"),
    }

    let mut walk = self::walk(vec![server], TIMEOUT, now);
    walk.poll(now);
    walk.poll(now + STAGGER);
    walk.on_udp(0, &formerr, late);
    walk.poll(late);
    walk.on_udp(0, &reply(&plain, RCODE_NOERROR, true, false), late);
    assert_eq!(asks(walk.poll(late).0), [Ask::Tcp(0)]);
    walk.on_tcp(0, &reply(&plain, FORMERR, false, false), late);
    match ended(walk.poll(late).0) {
        Err(Error::NoNameservers { errors }) => assert_eq!(trace(&errors), [(server, true, Some(FORMERR))]),
        other => panic!("{other:?}"),
    }
}

/// RFC 6891 §6.2.2.
#[test]
fn a_query_for_dnssec_keeps_its_opt_record() {
    let now = Instant::now();
    let mut config = config(servers(2), TIMEOUT);
    config.dnssec.dnssec_ok = true;
    let mut walk = Walk::new(ID, NAME, TYPE_A, &config, now).unwrap();
    let query = walk.query().to_vec();
    walk.poll(now);
    walk.on_udp(0, &reply(&query, FORMERR, false, false), now);
    assert_eq!(asks(walk.poll(now).0), [Ask::Udp(1)]);
}
