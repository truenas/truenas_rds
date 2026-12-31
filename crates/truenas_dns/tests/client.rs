// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The resolver on an io_uring loop against scripted nameservers on the IPv4 and IPv6 loopback addresses.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};
use truenas_testkit::dns_name;
use truenas_testkit::event_loop::{
    Answer, free_on_second_ask, freed, held_loop, new_loop_configured, turn_until, wait,
};

use truenas_dns::client::{Loop, Resolver};
use truenas_dns::message::{RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA, TYPE_SRV};
use truenas_dns::{Data, Dnssec, Error, Failure, Step, Target, Walk};
use truenas_ros::net::ClientConfig;
use truenas_ros::net::client::UdpOpts;

const NAME: &str = "_ldap._tcp.dc._msdcs.example.test";

const DC1: &str = "dc1.example.test";
const DC2: &str = "dc2.example.test";
const DC1_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

const PORT: u16 = 389;

/// RFC 1035 §4.1.1 and RFC 4035 §3.2.3.
const QR_RD_RA: u16 = 0x8180;
const TC: u16 = 0x0200;
const AD: u16 = 0x0020;

/// RFC 1035 §4.1.1.
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;

/// RFC 1035 §4.1.1.
const HEADER_LEN: usize = 12;

/// RFC 6891 §6.1.2.
const OPT_LEN: usize = 11;

/// RFC 3225 §3.
const OPT_TTL_FROM_END: usize = 6;
const DO: u32 = 0x8000;

/// RFC 1035 §4.1.4.
const TO_QUESTION: [u8; 2] = [0xc0, 0x0c];

/// RFC 1035 §4.1.3 and RFC 3596 §2.1.
const SRV_IN: [u8; 4] = [0x00, 0x21, 0x00, 0x01];
const A_IN: [u8; 4] = [0x00, 0x01, 0x00, 0x01];
const AAAA_IN: [u8; 4] = [0x00, 0x1c, 0x00, 0x01];
const TTL: [u8; 4] = [0, 0, 0, 60];

const UDP_LIMIT: usize = 4096;

const PROMPTLY: Duration = Duration::from_secs(5);

const IDLE: Duration = Duration::from_secs(5);

const LIMIT: Duration = Duration::from_secs(120);

const LOOPBACKS: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST)];

fn config(match_replies: bool) -> ClientConfig {
    ClientConfig {
        match_replies,
        ..ClientConfig::default()
    }
}

fn wait_all<T: 'static>(
    lp: &mut Loop,
    count: usize,
    start: impl FnOnce(&mut Loop, &dyn Fn() -> Answer<T>),
) -> Vec<T> {
    let outcomes: Rc<RefCell<Vec<T>>> = Rc::default();
    let callback = || -> Answer<T> {
        let outcomes = Rc::clone(&outcomes);
        Box::new(move |_, value| outcomes.borrow_mut().push(value))
    };
    start(lp, &callback);
    let deadline = Instant::now() + LIMIT;
    while outcomes.borrow().len() < count {
        assert!(
            Instant::now() < deadline,
            "{} of {count} answered in time",
            outcomes.borrow().len()
        );
        lp.turn(Some(Duration::from_millis(50))).unwrap();
    }
    outcomes.take()
}

/// RFC 1035 §4.1.2.
fn question(query: &[u8]) -> (String, u16) {
    let mut at = HEADER_LEN;
    let mut labels = Vec::new();
    while query[at] != 0 {
        let len = usize::from(query[at]);
        labels.push(String::from_utf8(query[at + 1..at + 1 + len].to_vec()).unwrap());
        at += 1 + len;
    }
    (
        labels.join("."),
        u16::from_be_bytes([query[at + 1], query[at + 2]]),
    )
}

fn number(name: &str) -> u8 {
    name[1..].split('.').next().unwrap().parse().unwrap()
}

fn flags(rcode: u8, truncated: bool) -> u16 {
    QR_RD_RA | u16::from(rcode) | if truncated { TC } else { 0 }
}

fn reply(query: &[u8], flags: u16, records: &[Vec<u8>], answers: u16) -> Vec<u8> {
    let mut bytes = query[..size_of::<u16>()].to_vec();
    bytes.extend_from_slice(&flags.to_be_bytes());
    let additional = records.len() as u16 - answers;
    for count in [1, answers, 0, additional] {
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    let opt = u16::from_be_bytes([query[10], query[11]]) > 0;
    let end = if opt { query.len() - OPT_LEN } else { query.len() };
    bytes.extend_from_slice(&query[HEADER_LEN..end]);
    for record in records {
        bytes.extend_from_slice(record);
    }
    bytes
}

fn answer(fields: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut bytes = [TO_QUESTION.as_slice(), &fields, &TTL].concat();
    bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn srv(priority: u16, weight: u16, target: &str) -> Vec<u8> {
    let mut data = priority.to_be_bytes().to_vec();
    data.extend_from_slice(&weight.to_be_bytes());
    data.extend_from_slice(&PORT.to_be_bytes());
    data.extend_from_slice(&dns_name(target));
    answer(SRV_IN, &data)
}

fn a(name: &str, ip: Ipv4Addr) -> Vec<u8> {
    let mut bytes = dns_name(name);
    bytes.extend_from_slice(&A_IN);
    bytes.extend_from_slice(&TTL);
    bytes.extend_from_slice(&4_u16.to_be_bytes());
    bytes.extend_from_slice(&ip.octets());
    bytes
}

fn dcs(query: &[u8]) -> Vec<Vec<u8>> {
    let records = [
        srv(10, 0, DC2),
        srv(0, 0, DC1),
        srv(20, 0, "."),
        a(DC1, DC1_ADDRESS),
    ];
    vec![reply(query, flags(RCODE_NOERROR, false), &records, 3)]
}

fn numbered(query: &[u8]) -> Vec<u8> {
    let (name, _) = question(query);
    reply(
        query,
        flags(RCODE_NOERROR, false),
        &[answer(A_IN, &[192, 0, 2, number(&name)])],
        1,
    )
}

fn udp_seeing(ip: IpAddr, script: impl Fn(&[u8], SocketAddr) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
    let socket = UdpSocket::bind((ip, 0)).unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; UDP_LIMIT];
        while let Ok((size, from)) = socket.recv_from(&mut buffer) {
            for datagram in script(&buffer[..size], from) {
                let _ = socket.send_to(&datagram, from);
            }
        }
    });
    address
}

fn udp(ip: IpAddr, script: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
    udp_seeing(ip, move |query, _| script(query))
}

fn silent(ip: IpAddr) -> SocketAddr {
    udp(ip, |_| Vec::new())
}

fn both(ip: IpAddr) -> (UdpSocket, TcpListener) {
    loop {
        let socket = UdpSocket::bind((ip, 0)).unwrap();
        if let Ok(listener) = TcpListener::bind(socket.local_addr().unwrap()) {
            return (socket, listener);
        }
    }
}

fn cut_short(socket: UdpSocket) {
    std::thread::spawn(move || {
        let mut buffer = [0; UDP_LIMIT];
        while let Ok((size, from)) = socket.recv_from(&mut buffer) {
            let cut = reply(&buffer[..size], flags(RCODE_NOERROR, true), &[], 0);
            let _ = socket.send_to(&cut, from);
        }
    });
}

/// RFC 1035 §4.2.2.
fn read_message(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut size = [0; size_of::<u16>()];
    stream.read_exact(&mut size).ok()?;
    let mut message = vec![0; usize::from(u16::from_be_bytes(size))];
    stream.read_exact(&mut message).ok()?;
    Some(message)
}

/// RFC 1035 §4.2.2.
fn framed(message: &[u8]) -> Vec<u8> {
    [&(message.len() as u16).to_be_bytes(), message].concat()
}

fn truncating_with(ip: IpAddr, serve: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let (socket, listener) = both(ip);
    let address = socket.local_addr().unwrap();
    cut_short(socket);
    let serve = Arc::new(serve);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let serve = Arc::clone(&serve);
            let stream = stream.unwrap();
            std::thread::spawn(move || serve(stream));
        }
    });
    address
}

fn truncating(ip: IpAddr, answer: impl Fn(&mut TcpStream, &[u8]) + Send + Sync + 'static) -> SocketAddr {
    truncating_with(ip, move |mut stream| {
        while let Some(query) = read_message(&mut stream) {
            answer(&mut stream, &query);
        }
    })
}

fn write_dcs(stream: &mut TcpStream, query: &[u8]) {
    let records = [srv(0, 0, DC1), srv(5, 0, DC2)];
    let full = reply(query, flags(RCODE_NOERROR, false), &records, 2);
    let _ = stream.write_all(&framed(&full));
}

fn targets(found: &[Target]) -> Vec<(&str, u16)> {
    found
        .iter()
        .map(|target| (target.srv.target.as_str(), target.srv.priority))
        .collect()
}

fn scratch(case: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("truenas_dns-client-{}-{case}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// RFC 2782.
#[test]
fn answers_over_ipv4_and_ipv6() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    for ip in LOOPBACKS {
        let resolver = Resolver::new(vec![udp(ip, dcs)]);
        let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done)).unwrap();
        assert_eq!(targets(&found), [(DC1, 0), (DC2, 10)], "{ip}");
        assert_eq!(found[0].addresses, [IpAddr::V4(DC1_ADDRESS)]);
        assert!(found[1].addresses.is_empty());
    }
}

#[test]
fn a_silent_nameserver_costs_one_stagger() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let stagger = Duration::from_millis(300);
    let mut resolver = Resolver::new(vec![silent(LOOPBACKS[1]), udp(LOOPBACKS[0], dcs)]);
    resolver.set_stagger(stagger);
    let start = Instant::now();
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done)).unwrap();
    let waited = start.elapsed();
    assert_eq!(targets(&found), [(DC1, 0), (DC2, 10)]);
    assert!(waited >= stagger, "{waited:?}");
    assert!(waited < PROMPTLY, "{waited:?}");
}

/// RFC 1035 §7.3.
#[test]
fn a_lost_datagram_is_sent_again_on_the_same_socket() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let sources = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&sources);
    let server = udp_seeing(LOOPBACKS[0], move |query, from| {
        let mut seen = seen.lock().unwrap();
        seen.push(from);
        if seen.len() == 1 {
            return Vec::new();
        }
        dcs(query)
    });
    let stagger = Duration::from_millis(300);
    let mut resolver = Resolver::new(vec![server]);
    resolver.set_stagger(stagger);
    let start = Instant::now();
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done)).unwrap();
    let waited = start.elapsed();
    assert_eq!(targets(&found), [(DC1, 0), (DC2, 10)]);
    assert!(waited >= stagger, "{waited:?}");
    assert!(waited < PROMPTLY, "{waited:?}");
    let sources = sources.lock().unwrap();
    assert_eq!(sources.len(), 2);
    assert_eq!(sources[0], sources[1]);
}

#[test]
fn a_failing_nameserver_gives_way_at_once() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let failing = udp(LOOPBACKS[0], |query| {
        vec![reply(query, flags(SERVFAIL, false), &[], 0)]
    });
    let mut resolver = Resolver::new(vec![failing, udp(LOOPBACKS[1], dcs)]);
    resolver.set_stagger(Duration::from_secs(60));
    let start = Instant::now();
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done)).unwrap();
    assert_eq!(targets(&found), [(DC1, 0), (DC2, 10)]);
    assert!(start.elapsed() < PROMPTLY, "{:?}", start.elapsed());

    let missing = udp(LOOPBACKS[1], |query| {
        vec![reply(query, flags(RCODE_NXDOMAIN, false), &[], 0)]
    });
    let resolver = Resolver::new(vec![missing]);
    let found = wait(&mut lp, |lp, done| resolver.resolve(lp, NAME, TYPE_SRV, done));
    assert!(
        matches!(&found, Err(Error::NxDomain { qnames }) if qnames == &[NAME]),
        "{found:?}"
    );
    assert!(
        wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn every_nameserver_failing() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let failing = udp(LOOPBACKS[0], |query| {
        vec![reply(query, flags(SERVFAIL, false), &[], 0)]
    });
    let refusing = udp(LOOPBACKS[1], |query| {
        vec![reply(query, flags(REFUSED, false), &[], 0)]
    });
    let resolver = Resolver::new(vec![failing, refusing]);
    match wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done)) {
        Err(Error::NoNameservers { errors }) => {
            let codes: Vec<(SocketAddr, Option<u8>)> = errors
                .iter()
                .map(|error| match error.failure {
                    Failure::Rcode(code) => (error.server, Some(code)),
                    _ => (error.server, None),
                })
                .collect();
            assert_eq!(codes, [(failing, Some(SERVFAIL)), (refusing, Some(REFUSED))]);
        }
        other => panic!("{other:?}"),
    }

    let mut resolver = Resolver::new(vec![silent(LOOPBACKS[0])]);
    resolver.set_timeout(Duration::from_millis(300));
    let start = Instant::now();
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done));
    assert!(matches!(found, Err(Error::Timeout { .. })), "{found:?}");
    assert!(start.elapsed() < PROMPTLY, "{:?}", start.elapsed());

    let found = wait(&mut lp, |lp, done| Resolver::new(Vec::new()).srv(lp, NAME, done));
    assert!(
        matches!(&found, Err(Error::NoNameservers { errors }) if errors.is_empty()),
        "{found:?}"
    );
}

#[test]
fn a_truncated_reply_is_asked_again_over_tcp() {
    for match_replies in [false, true] {
        let Some(mut lp) = new_loop_configured(config(match_replies)) else {
            return;
        };
        for ip in LOOPBACKS {
            let resolver = Resolver::new(vec![truncating(ip, write_dcs)]);
            let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done));
            let found = found.unwrap_or_else(|err| panic!("{ip}, match_replies {match_replies}: {err}"));
            assert_eq!(targets(&found), [(DC1, 0), (DC2, 5)]);
        }
    }
}

/// RFC 7766 §6.2.2.
#[test]
fn queries_for_a_nameserver_share_one_connection() {
    const QUERIES: usize = 8;
    for match_replies in [false, true] {
        let Some(mut lp) = new_loop_configured(config(match_replies)) else {
            return;
        };
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        let server = truncating_with(LOOPBACKS[1], move |mut stream| {
            counted.fetch_add(1, Ordering::Relaxed);
            while let Some(query) = read_message(&mut stream) {
                let _ = stream.write_all(&framed(&numbered(&query)));
            }
        });
        let resolver = Resolver::new(vec![server]);
        let found = wait_all(&mut lp, QUERIES, |lp, callback| {
            for host in 0..QUERIES {
                resolver.resolve(lp, &format!("h{host}.example.test"), TYPE_A, callback());
            }
        });
        for answer in found {
            let answer = answer.unwrap_or_else(|err| panic!("match_replies {match_replies}: {err}"));
            let host = number(&answer.qname);
            assert!(matches!(answer.records[0].data, Data::A(ip) if ip == Ipv4Addr::new(192, 0, 2, host)));
        }
        assert_eq!(
            connections.load(Ordering::Relaxed),
            1,
            "match_replies {match_replies}"
        );
    }
}

/// RFC 7766 §7.
#[test]
fn pipelined_replies_may_come_out_of_order() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let server = truncating_with(LOOPBACKS[0], |mut stream| {
        let (Some(first), Some(second)) = (read_message(&mut stream), read_message(&mut stream)) else {
            return;
        };
        let _ = stream.write_all(&framed(&numbered(&second)));
        let _ = stream.write_all(&framed(&numbered(&first)));
        while read_message(&mut stream).is_some() {}
    });
    let resolver = Resolver::new(vec![server]);
    let found = wait_all(&mut lp, 2, |lp, callback| {
        for host in [1, 2] {
            resolver.resolve(lp, &format!("h{host}.example.test"), TYPE_A, callback());
        }
    });
    for answer in found {
        let answer = answer.unwrap();
        let host = number(&answer.qname);
        assert!(matches!(answer.records[0].data, Data::A(ip) if ip == Ipv4Addr::new(192, 0, 2, host)));
    }
}

/// RFC 7766 §6.2.4.
#[test]
fn a_connection_that_closes_before_replying_is_opened_again_once() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    let flaky = truncating_with(LOOPBACKS[1], move |mut stream| {
        let first = counted.fetch_add(1, Ordering::Relaxed) == 0;
        while let Some(query) = read_message(&mut stream) {
            if first {
                return;
            }
            write_dcs(&mut stream, &query);
        }
    });
    let found = wait(&mut lp, |lp, done| Resolver::new(vec![flaky]).srv(lp, NAME, done));
    assert_eq!(targets(&found.unwrap()), [(DC1, 0), (DC2, 5)]);
    assert_eq!(connections.load(Ordering::Relaxed), 2);

    let connections = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&connections);
    let closing = truncating_with(LOOPBACKS[0], move |mut stream| {
        counted.fetch_add(1, Ordering::Relaxed);
        let _ = read_message(&mut stream);
    });
    match wait(&mut lp, |lp, done| {
        Resolver::new(vec![closing]).srv(lp, NAME, done)
    }) {
        Err(Error::NoNameservers { errors }) => {
            assert!(errors.len() == 1 && errors[0].tcp, "{errors:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(connections.load(Ordering::Relaxed), 2);
}

#[test]
fn a_slow_reply_over_tcp_ends_at_the_timeout() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let server = truncating_with(LOOPBACKS[1], |mut stream| {
        let _ = read_message(&mut stream);
        let _ = stream.write_all(&30_u16.to_be_bytes());
        let mut byte = [0; 1];
        let _ = stream.read(&mut byte);
    });
    let mut resolver = Resolver::new(vec![server]);
    resolver.set_timeout(Duration::from_secs(1));
    let start = Instant::now();
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done));
    assert!(matches!(found, Err(Error::Timeout { .. })), "{found:?}");
    assert!(start.elapsed() < PROMPTLY, "{:?}", start.elapsed());
}

/// RFC 7766 §6.2.3.
#[test]
fn an_idle_connection_closes() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let (closed, close) = mpsc::channel();
    let server = truncating_with(LOOPBACKS[0], move |mut stream| {
        while let Some(query) = read_message(&mut stream) {
            write_dcs(&mut stream, &query);
        }
        let _ = closed.send(Instant::now());
    });
    let found = wait(&mut lp, |lp, done| {
        Resolver::new(vec![server]).srv(lp, NAME, done)
    });
    assert_eq!(targets(&found.unwrap()), [(DC1, 0), (DC2, 5)]);
    let answered = Instant::now();
    let mut closed = None;
    turn_until(&mut lp, IDLE + PROMPTLY, || {
        closed = close.try_recv().ok();
        closed.is_some()
    });
    let at = closed.unwrap();
    assert!(at.duration_since(answered) < IDLE + PROMPTLY);
}

#[test]
fn a_connect_that_completes_after_the_end_is_closed() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let (socket, listener) = both(LOOPBACKS[0]);
    let address = socket.local_addr().unwrap();
    cut_short(socket);
    // SAFETY: the descriptor is the listener's own, which stays open for the call, and listen(2) on a
    // listening socket changes its backlog alone.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let filler = TcpStream::connect(address).unwrap();
    let mut resolver = Resolver::new(vec![address]);
    resolver.set_timeout(Duration::from_secs(2));
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done));
    assert!(matches!(found, Err(Error::Timeout { .. })), "{found:?}");
    drop(listener.accept().unwrap());
    drop(filler);
    listener.set_nonblocking(true).unwrap();
    let mut accepted = None;
    turn_until(&mut lp, LIMIT, || match listener.accept() {
        Ok((stream, _)) => {
            accepted = Some(stream);
            true
        }
        Err(err) if err.kind() == ErrorKind::WouldBlock => false,
        Err(err) => panic!("{err}"),
    });
    let mut late = accepted.unwrap();
    late.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let closing = Instant::now() + IDLE / 2;
    let mut buffer = [0; UDP_LIMIT];
    let sent = loop {
        lp.turn(Some(Duration::from_millis(20))).unwrap();
        match late.read(&mut buffer) {
            Ok(size) => break buffer[..size].to_vec(),
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                assert!(Instant::now() < closing, "the late connection stayed open");
            }
            Err(err) if err.kind() == ErrorKind::ConnectionReset => break Vec::new(),
            Err(err) => panic!("{err}"),
        }
    };
    assert!(sent.is_empty(), "the late connection sent {sent:?}");
}

#[test]
fn a_fallback_waits_for_a_connection() {
    let Some(mut lp) = new_loop_configured(ClientConfig {
        pool_size: 1,
        ..config(false)
    }) else {
        return;
    };
    let answer_and_close = |mut stream: TcpStream| {
        if let Some(query) = read_message(&mut stream) {
            write_dcs(&mut stream, &query);
        }
    };
    let first = Resolver::new(vec![truncating_with(LOOPBACKS[0], answer_and_close)]);
    let second = Resolver::new(vec![truncating_with(LOOPBACKS[1], answer_and_close)]);
    let found = wait_all(&mut lp, 2, |lp, callback| {
        first.srv(lp, NAME, callback());
        second.srv(lp, NAME, callback());
    });
    for targets_found in found {
        assert_eq!(targets(&targets_found.unwrap()), [(DC1, 0), (DC2, 5)]);
    }
}

/// The module doc of `client`: a fallback whose connect finds every connection of the loop in use asks the
/// loop's evictor for one each time, so the connection that the evictor lets go at a later ask makes way for
/// it.
#[test]
fn a_fallback_has_the_loop_make_room() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    free_on_second_ask(&mut lp, move |lp| lp.close_now(held));
    let resolver = Resolver::new(vec![truncating(LOOPBACKS[0], write_dcs)]);
    let found = wait(&mut lp, |lp, done| resolver.srv(lp, NAME, done));
    assert_eq!(targets(&found.unwrap()), [(DC1, 0), (DC2, 5)]);
    assert!(freed(&lp));
}

#[test]
fn queries_past_the_budget_wait_to_start() {
    const QUERIES: usize = 24;
    let Some(mut lp) = new_loop_configured(ClientConfig {
        udp_sockets: 2,
        ..config(false)
    }) else {
        return;
    };
    let resolver = Resolver::new(vec![udp(LOOPBACKS[1], |query| vec![numbered(query)])]);
    let found = wait_all(&mut lp, QUERIES, |lp, callback| {
        for host in 0..QUERIES {
            resolver.resolve(lp, &format!("h{host}.example.test"), TYPE_A, callback());
        }
    });
    for answer in found {
        let answer = answer.unwrap();
        let host = number(&answer.qname);
        assert!(matches!(answer.records[0].data, Data::A(ip) if ip == Ipv4Addr::new(192, 0, 2, host)));
    }
}

#[test]
fn a_dead_first_nameserver_does_not_stall_the_loop() {
    const QUERIES: usize = 6;
    let Some(mut lp) = new_loop_configured(ClientConfig {
        udp_sockets: 4,
        ..config(false)
    }) else {
        return;
    };
    let mut resolver = Resolver::new(vec![
        silent(LOOPBACKS[1]),
        udp(LOOPBACKS[0], |query| vec![numbered(query)]),
    ]);
    resolver.set_stagger(Duration::from_millis(100));
    let found = wait_all(&mut lp, QUERIES, |lp, callback| {
        for host in 0..QUERIES {
            resolver.resolve(lp, &format!("h{host}.example.test"), TYPE_A, callback());
        }
    });
    for answer in found {
        answer.unwrap();
    }
}

#[test]
fn a_query_waits_for_a_socket_that_another_holds() {
    let Some(mut lp) = new_loop_configured(ClientConfig {
        udp_sockets: 4,
        ..config(false)
    }) else {
        return;
    };
    let elsewhere = silent(LOOPBACKS[0]);
    let held: Vec<_> = (0..3)
        .map(|_| lp.open_udp(elsewhere, UdpOpts::default(), |_, _| {}).unwrap())
        .collect();
    let resolver = Resolver::new(vec![udp(LOOPBACKS[0], |query| vec![numbered(query)])]);
    let found = wait_all(&mut lp, 2, |lp, callback| {
        for host in [1, 2] {
            resolver.resolve(lp, &format!("h{host}.example.test"), TYPE_A, callback());
        }
    });
    for answer in found {
        answer.unwrap();
    }
    for sock in held {
        lp.close_udp(sock);
    }
}

#[test]
fn an_address_stands_for_itself() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let resolver = Resolver::new(Vec::new());
    for (host, ip) in [
        ("192.0.2.7", "192.0.2.7"),
        ("2001:db8::7", "2001:db8::7"),
        ("[2001:db8::7]", "2001:db8::7"),
    ] {
        let found = wait(&mut lp, |lp, done| resolver.resolve_name(lp, host, done)).unwrap();
        assert_eq!(found.addresses, [ip.parse::<IpAddr>().unwrap()], "{host}");
    }
}

#[test]
fn the_hosts_file_comes_first() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let dir = scratch("hosts");
    let path = dir.join("hosts");
    std::fs::write(&path, "192.0.2.7 nas.example.test nas\n").unwrap();
    let mut resolver = Resolver::new(Vec::new());
    resolver.set_hosts(Some(path.clone()));
    let found = wait(&mut lp, |lp, done| {
        resolver.resolve_name(lp, "NAS.example.test.", done)
    });
    assert_eq!(found.unwrap().addresses, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
    std::fs::write(&path, "2001:db8::8 nas.example.test nas\n").unwrap();
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(SystemTime::now() + Duration::from_secs(5))
        .unwrap();
    drop(file);
    let found = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "nas", done));
    assert_eq!(
        found.unwrap().addresses,
        ["2001:db8::8".parse::<IpAddr>().unwrap()]
    );
    resolver.set_hosts(Some(dir.join("absent")));
    let found = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "nas", done));
    assert!(matches!(found, Err(Error::NoNameservers { .. })), "{found:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `Resolver::resolve_name`, which reads the hosts file again whenever its time of change, its size or its
/// inode changes.
#[test]
fn a_hosts_file_changed_within_its_time_of_change_is_read_again() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let dir = scratch("hosts-stamp");
    let path = dir.join("hosts");
    let mut resolver = Resolver::new(Vec::new());
    resolver.set_hosts(Some(path.clone()));
    let found = |lp: &mut Loop| {
        let found = wait(lp, |lp, done| resolver.resolve_name(lp, "nas", done));
        found.unwrap().addresses
    };
    std::fs::write(&path, "192.0.2.7 nas\n").unwrap();
    assert_eq!(found(&mut lp), ["192.0.2.7".parse::<IpAddr>().unwrap()]);
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let mut rewritten = std::fs::File::create(&path).unwrap();
    rewritten.write_all(b"2001:db8::8 nas\n").unwrap();
    rewritten.set_modified(modified).unwrap();
    drop(rewritten);
    assert_eq!(found(&mut lp), ["2001:db8::8".parse::<IpAddr>().unwrap()]);
    let other = dir.join("hosts.new");
    std::fs::write(&other, "2001:db8::9 nas\n").unwrap();
    let replacement = std::fs::File::options().write(true).open(&other).unwrap();
    replacement.set_modified(modified).unwrap();
    drop(replacement);
    std::fs::rename(&other, &path).unwrap();
    assert_eq!(found(&mut lp), ["2001:db8::9".parse::<IpAddr>().unwrap()]);
    std::fs::remove_dir_all(&dir).unwrap();
}

type Asked = Arc<Mutex<Vec<(String, u16)>>>;

fn zone_server(zone: Vec<(&'static str, u16, Vec<u8>)>) -> (SocketAddr, Asked) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    let server = udp(LOOPBACKS[0], move |query| {
        let (name, qtype) = question(query);
        log.lock().unwrap().push((name.clone(), qtype));
        let known = zone.iter().any(|(owner, _, _)| *owner == name);
        let records: Vec<Vec<u8>> = zone
            .iter()
            .filter(|(owner, rtype, _)| *owner == name && *rtype == qtype)
            .map(|(_, rtype, data)| answer(if *rtype == TYPE_A { A_IN } else { AAAA_IN }, data))
            .collect();
        let rcode = if known { RCODE_NOERROR } else { RCODE_NXDOMAIN };
        vec![reply(query, flags(rcode, false), &records, records.len() as u16)]
    });
    (server, asked)
}

#[test]
fn the_search_list_is_asked_in_turn() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let (server, asked) = zone_server(vec![
        ("host.two.test", TYPE_AAAA, v6.octets().to_vec()),
        ("host.two.test", TYPE_A, vec![192, 0, 2, 7]),
    ]);
    let mut resolver = Resolver::new(vec![server]);
    resolver.set_search(vec!["one.test".into(), "two.test".into(), "three.test".into()], 1);
    let found = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "host", done)).unwrap();
    let mut addresses = found.addresses.clone();
    addresses.sort();
    let expected: [IpAddr; 2] = ["192.0.2.7".parse().unwrap(), v6.into()];
    assert_eq!(addresses, expected);
    assert_eq!(found.canonical_name, "host.two.test");
    assert!(found.v6.is_some() && found.v4.is_some());
    let asked = asked.lock().unwrap().clone();
    let names: Vec<&str> = asked.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        ["host.one.test", "host.one.test", "host.two.test", "host.two.test"]
    );
    for pair in asked.chunks(2) {
        let mut types = [pair[0].1, pair[1].1];
        types.sort();
        assert_eq!(types, [TYPE_A, TYPE_AAAA], "{asked:?}");
    }
}

#[test]
fn the_search_stops_at_a_name_that_exists() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let (server, asked) = zone_server(vec![
        ("host.one.test", TYPE_SRV, Vec::new()),
        ("host.two.test", TYPE_A, vec![192, 0, 2, 7]),
    ]);
    let mut resolver = Resolver::new(vec![server]);
    resolver.set_search(vec!["one.test".into(), "two.test".into()], 1);
    let found = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "host", done));
    assert!(
        matches!(&found, Err(Error::NoAnswer { qname }) if qname == "host.one.test"),
        "{found:?}"
    );
    assert!(
        asked
            .lock()
            .unwrap()
            .iter()
            .all(|(name, _)| name == "host.one.test")
    );
}

#[test]
fn a_host_without_addresses() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let (missing, _) = zone_server(Vec::new());
    let mut resolver = Resolver::new(vec![missing]);
    resolver.set_search(vec!["one.test".into()], 1);
    let found = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "host", done));
    assert!(
        matches!(&found, Err(Error::NxDomain { qnames }) if qnames == &["host.one.test", "host"]),
        "{found:?}"
    );

    let failing = udp(LOOPBACKS[1], |query| {
        vec![reply(query, flags(SERVFAIL, false), &[], 0)]
    });
    let resolver = Resolver::new(vec![failing]);
    let found = wait(&mut lp, |lp, done| {
        resolver.resolve_name(lp, "host.example.test", done)
    });
    assert!(matches!(found, Err(Error::NoNameservers { .. })), "{found:?}");
}

/// RFC 3225 §3 and RFC 6840 §5.7 and RFC 4035 §4.9.3.
#[test]
fn dnssec_bits_on_the_wire() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let server = udp(LOOPBACKS[1], move |query| {
        let ad = u16::from_be_bytes([query[2], query[3]]) & AD != 0;
        let ttl_at = query.len() - OPT_TTL_FROM_END;
        let ttl = u32::from_be_bytes(query[ttl_at..ttl_at + 4].try_into().unwrap());
        log.lock().unwrap().push((ad, ttl & DO != 0));
        let records = [answer(A_IN, &[192, 0, 2, 9])];
        vec![reply(query, flags(RCODE_NOERROR, false) | AD, &records, 1)]
    });
    let mut resolver = Resolver::new(vec![server]);
    resolver.set_dnssec(Dnssec {
        dnssec_ok: true,
        trust_ad: true,
        checking_disabled: false,
    });
    let answer = wait(&mut lp, |lp, done| {
        resolver.resolve(lp, "host.example.test", TYPE_A, done)
    })
    .unwrap();
    assert!(answer.authenticated);
    resolver.set_dnssec(Dnssec::default());
    let answer = wait(&mut lp, |lp, done| {
        resolver.resolve(lp, "host.example.test", TYPE_A, done)
    })
    .unwrap();
    assert!(!answer.authenticated);
    assert_eq!(*seen.lock().unwrap(), [(true, true), (false, false)]);
}

/// resolv.conf(5).
#[test]
fn queries_take_the_nameservers_in_turn() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let first = udp(LOOPBACKS[0], |query| vec![numbered(query)]);
    let second = udp(LOOPBACKS[1], |query| vec![numbered(query)]);
    let mut resolver = Resolver::new(vec![first, second]);
    resolver.set_rotate(true);
    let mut asked = Vec::new();
    for host in [1, 2, 3, 4] {
        let name = format!("h{host}.example.test");
        let answer = wait(&mut lp, |lp, done| resolver.resolve(lp, &name, TYPE_A, done)).unwrap();
        asked.push(answer.nameserver);
    }
    assert_eq!(asked[0], first);
    assert_ne!(asked[0], asked[1]);
    assert_eq!(asked[0], asked[2]);
    assert_eq!(asked[1], asked[3]);
}

/// RFC 6891 §6.2.2.
#[test]
fn a_nameserver_without_edns_answers_a_plain_query() {
    let Some(mut lp) = new_loop_configured(config(false)) else {
        return;
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let server = udp_seeing(LOOPBACKS[1], move |query, from| {
        let edns = u16::from_be_bytes([query[10], query[11]]) > 0;
        log.lock().unwrap().push((from, edns));
        if edns {
            let mut refused = query[..size_of::<u16>()].to_vec();
            refused.extend_from_slice(&flags(1, false).to_be_bytes());
            refused.extend_from_slice(&[0; 8]);
            return vec![refused];
        }
        let (name, _) = question(query);
        let mut bytes = query[..size_of::<u16>()].to_vec();
        bytes.extend_from_slice(&flags(RCODE_NOERROR, false).to_be_bytes());
        for count in [1_u16, 1, 0, 0] {
            bytes.extend_from_slice(&count.to_be_bytes());
        }
        bytes.extend_from_slice(&query[HEADER_LEN..]);
        bytes.extend(answer(A_IN, &[192, 0, 2, number(&name)]));
        vec![bytes]
    });
    let resolver = Resolver::new(vec![server]);
    let answer = wait(&mut lp, |lp, done| {
        resolver.resolve(lp, "h5.example.test", TYPE_A, done)
    })
    .unwrap();
    assert!(matches!(answer.records[0].data, Data::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 5)));
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.iter().map(|(_, edns)| *edns).collect::<Vec<_>>(),
        [true, false]
    );
    assert_eq!(seen[0].0, seen[1].0);
}

/// RFC 6891 §7, under which a nameserver without EDNS answers a query that carries the OPT record with
/// FORMERR, §6.2.2, under which it is asked again without the record, and RFC 7766 §6.2.1, under which that
/// query goes on the connection that the first went on.
#[test]
fn a_formerr_over_tcp_is_asked_again_on_the_same_connection() {
    for match_replies in [false, true] {
        let Some(mut lp) = new_loop_configured(config(match_replies)) else {
            return;
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        let server = truncating_with(LOOPBACKS[0], move |mut stream| {
            counted.fetch_add(1, Ordering::Relaxed);
            while let Some(query) = read_message(&mut stream) {
                let edns = u16::from_be_bytes([query[10], query[11]]) > 0;
                log.lock().unwrap().push(edns);
                let answer = if edns {
                    reply(&query, flags(FORMERR, false), &[], 0)
                } else {
                    numbered(&query)
                };
                let _ = stream.write_all(&framed(&answer));
            }
        });
        let mut resolver = Resolver::new(vec![server]);
        resolver.set_stagger(Duration::from_secs(60));
        let answer = wait(&mut lp, |lp, done| {
            resolver.resolve(lp, "h5.example.test", TYPE_A, done)
        });
        let answer = answer.unwrap_or_else(|err| panic!("match_replies {match_replies}: {err}"));
        assert!(matches!(answer.records[0].data, Data::A(ip) if ip == Ipv4Addr::new(192, 0, 2, 5)));
        assert_eq!(answer.nameserver, server, "match_replies {match_replies}");
        assert_eq!(
            *seen.lock().unwrap(),
            [true, false],
            "match_replies {match_replies}"
        );
        assert_eq!(
            connections.load(Ordering::Relaxed),
            1,
            "match_replies {match_replies}"
        );
    }
}

/// resolv.conf(5) and RFC 4007 §11.
#[test]
fn a_resolver_from_resolv_conf_takes_its_options() {
    let dir = scratch("resolv");
    let path = dir.join("resolv.conf");
    std::fs::write(
        &path,
        "nameserver 192.0.2.53\nnameserver fe80::53%2\noptions rotate timeout:3 attempts:2\n",
    )
    .unwrap();
    let resolver = Resolver::from_resolv_conf(&path).unwrap();
    let scoped = SocketAddrV6::new("fe80::53".parse().unwrap(), 53, 0, 2);
    assert_eq!(
        resolver.servers(),
        ["192.0.2.53:53".parse::<SocketAddr>().unwrap(), scoped.into()]
    );
    assert_eq!(resolver.config().stagger, Duration::from_secs(3));
    assert_eq!(resolver.config().attempts, Some(2));
    assert!(resolver.rotates());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// resolv.conf(5) on `timeout` and `attempts`, with the rounds of RFC 1123 §6.1.3.3.
#[test]
fn a_resolver_from_resolv_conf_waits_out_its_rounds() {
    let dir = scratch("rounds");
    let path = dir.join("resolv.conf");
    let read = |text: &str| {
        std::fs::write(&path, text).unwrap();
        Resolver::from_resolv_conf(&path).unwrap().config().clone()
    };
    let seconds = Duration::from_secs;
    let two = read("nameserver 192.0.2.53\nnameserver 192.0.2.54\noptions timeout:10\n");
    assert_eq!(two.timeout, seconds(60));
    let begun = Instant::now();
    let mut walk = Walk::new(1, "host.example.test", TYPE_A, &two, begun).unwrap();
    let mut asked = Vec::new();
    let mut at = begun;
    loop {
        let (steps, wake) = walk.poll(at);
        if let [Step::Done(outcome)] = &steps[..] {
            assert!(matches!(outcome, Err(Error::Timeout { .. })), "{outcome:?}");
            break;
        }
        for step in steps {
            match step {
                Step::Udp(server) => asked.push((at - begun, server)),
                other => panic!("{other:?}"),
            }
        }
        at = wake.unwrap();
    }
    assert_eq!(
        asked,
        [
            (seconds(0), 0),
            (seconds(10), 1),
            (seconds(20), 0),
            (seconds(40), 1)
        ]
    );
    assert_eq!(at - begun, seconds(60));
    let three = "nameserver 192.0.2.53\nnameserver 192.0.2.54\nnameserver 192.0.2.55\n";
    assert_eq!(read(&format!("{three}options attempts:3\n")).timeout, seconds(21));
    let twice = "nameserver 192.0.2.53\nnameserver 192.0.2.53\n";
    assert_eq!(read(&format!("{twice}options timeout:5\n")).timeout, seconds(15));
    assert_eq!(
        read("nameserver 192.0.2.53\noptions timeout:2 attempts:1\n").timeout,
        seconds(10)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[cfg(feature = "cache")]
mod cached {
    use truenas_dns::cache::Cache;

    use super::*;

    #[test]
    fn a_host_is_read_from_the_cache() {
        let Some(mut lp) = new_loop_configured(config(false)) else {
            return;
        };
        let dir = scratch("cache-read");
        let (server, asked) = zone_server(vec![("h7.example.test", TYPE_A, vec![192, 0, 2, 7])]);
        let mut resolver = Resolver::new(vec![server]);
        resolver.set_cache(Some(Cache::open(&dir).unwrap()));
        let found = wait(&mut lp, |lp, done| {
            resolver.resolve_name(lp, "h7.example.test", done)
        })
        .unwrap();
        assert_eq!(found.addresses, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
        assert_eq!(asked.lock().unwrap().len(), 2);
        let mut other = Resolver::new(vec![server]);
        other.set_cache(Some(Cache::open(&dir).unwrap()));
        let again = wait(&mut lp, |lp, done| {
            other.resolve_name(lp, "H7.example.test.", done)
        })
        .unwrap();
        assert_eq!(again.addresses, found.addresses);
        assert_eq!(again.canonical_name, "h7.example.test");
        assert_eq!(asked.lock().unwrap().len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_lookup_where_a_family_failed_is_not_kept() {
        let Some(mut lp) = new_loop_configured(config(false)) else {
            return;
        };
        let dir = scratch("cache-failed");
        let count = Arc::new(AtomicUsize::new(0));
        let log = Arc::clone(&count);
        let server = udp(LOOPBACKS[0], move |query| {
            log.fetch_add(1, Ordering::SeqCst);
            if question(query).1 == TYPE_AAAA {
                return vec![reply(query, flags(SERVFAIL, false), &[], 0)];
            }
            vec![numbered(query)]
        });
        let mut resolver = Resolver::new(vec![server]);
        resolver.set_cache(Some(Cache::open(&dir).unwrap()));
        let found = wait(&mut lp, |lp, done| {
            resolver.resolve_name(lp, "h3.example.test", done)
        })
        .unwrap();
        assert_eq!(found.addresses, ["192.0.2.3".parse::<IpAddr>().unwrap()]);
        let first = count.load(Ordering::SeqCst);
        wait(&mut lp, |lp, done| {
            resolver.resolve_name(lp, "h3.example.test", done)
        })
        .unwrap();
        assert!(count.load(Ordering::SeqCst) > first);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_later_name_in_the_cache_does_not_hide_an_earlier_one() {
        let Some(mut lp) = new_loop_configured(config(false)) else {
            return;
        };
        let dir = scratch("cache-search");
        let (server, _) = zone_server(vec![
            ("host.one.test", TYPE_A, vec![192, 0, 2, 1]),
            ("host", TYPE_A, vec![192, 0, 2, 99]),
        ]);
        let mut resolver = Resolver::new(vec![server]);
        resolver.set_search(vec!["one.test".into()], 1);
        resolver.set_cache(Some(Cache::open(&dir).unwrap()));
        let absolute = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "host.", done)).unwrap();
        assert_eq!(absolute.addresses, ["192.0.2.99".parse::<IpAddr>().unwrap()]);
        let searched = wait(&mut lp, |lp, done| resolver.resolve_name(lp, "host", done)).unwrap();
        assert_eq!(searched.addresses, ["192.0.2.1".parse::<IpAddr>().unwrap()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_hosts_file_comes_before_the_cache() {
        let Some(mut lp) = new_loop_configured(config(false)) else {
            return;
        };
        let dir = scratch("cache-hosts");
        let (server, _) = zone_server(vec![("nas.example.test", TYPE_A, vec![192, 0, 2, 5])]);
        let mut resolver = Resolver::new(vec![server]);
        resolver.set_cache(Some(Cache::open(dir.join("cache")).unwrap()));
        let found = wait(&mut lp, |lp, done| {
            resolver.resolve_name(lp, "nas.example.test", done)
        })
        .unwrap();
        assert_eq!(found.addresses, ["192.0.2.5".parse::<IpAddr>().unwrap()]);
        let path = dir.join("hosts");
        std::fs::write(&path, "192.0.2.7 nas.example.test\n").unwrap();
        resolver.set_hosts(Some(path));
        let found = wait(&mut lp, |lp, done| {
            resolver.resolve_name(lp, "nas.example.test", done)
        })
        .unwrap();
        assert_eq!(found.addresses, ["192.0.2.7".parse::<IpAddr>().unwrap()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
