// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The calls of `event_loop` on a loop of io_uring. The tests of a handshake need kernel TLS as well, and
//! `TRUENAS_REQUIRE_KTLS=1` turns their skip into a failure.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::{X509, X509NameBuilder};
use truenas_ktls::Connector;
use truenas_rds_common::event_loop::{
    Dial, Dialing, Framer, Handshake, Loop, Options, Outcome, dial, dials_waiting, install_tls_handshakes,
    later, make_room, new_loop, on_tls_handshake, random, set_evictor, tcp, tls_handshakes_waiting,
};
use truenas_ros::net::{ConnId, ConnectOpts, Framing, ServerAddr};

const KTLS: &str = "TRUENAS_REQUIRE_KTLS";

const LIMIT: Duration = Duration::from_secs(30);

fn required(gate: &str) -> bool {
    std::env::var_os(gate).is_some_and(|value| value == "1")
}

fn skipped(why: &str) {
    let thread = thread::current();
    let test = thread.name().unwrap_or("main");
    let name = format!("{}::{}::{test}", env!("CARGO_PKG_NAME"), env!("CARGO_CRATE_NAME"));
    let _ = writeln!(std::io::stderr().lock(), "test {name} ... ignored, {why}");
}

fn a_loop() -> Option<Loop> {
    a_loop_with(&Options::default())
}

fn a_loop_with(options: &Options) -> Option<Loop> {
    match new_loop(options) {
        Ok(lp) => Some(lp),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM | libc::EACCES | libc::ENOMEM)
            ) =>
        {
            assert!(
                !required("TRUENAS_REQUIRE_IO_URING"),
                "io_uring is unavailable: {err}"
            );
            skipped(&format!("io_uring is unavailable: {err}"));
            None
        }
        Err(err) => panic!("the loop: {err}"),
    }
}

#[test]
fn a_later_callback_runs_on_a_later_turn() {
    let Some(mut lp) = a_loop() else { return };
    let ran = Rc::new(RefCell::new(None));
    let put = Rc::clone(&ran);
    later(&mut lp, move |_, value: u32| *put.borrow_mut() = Some(value), 7);
    assert_eq!(*ran.borrow(), None);
    for _ in 0..100 {
        if ran.borrow().is_some() {
            break;
        }
        lp.turn(Some(Duration::from_millis(10))).unwrap();
    }
    assert_eq!(*ran.borrow(), Some(7));
}

#[test]
fn random_bytes_go_on_past_a_chunk() {
    let Some(mut lp) = a_loop() else { return };
    let mut seen = Vec::new();
    for _ in 0..1100 {
        seen.extend(random::<4>(&mut lp).unwrap());
    }
    let first = &seen[..2048];
    let later_half = &seen[2048..4096];
    let past_the_chunk = &seen[4096..];
    assert_ne!(first, later_half);
    assert!(past_the_chunk.iter().any(|byte| *byte != 0), "{past_the_chunk:?}");
    assert_ne!(&seen[..past_the_chunk.len()], past_the_chunk);
}

struct Asked(Vec<&'static str>);

fn freeing(lp: &mut Loop) -> bool {
    lp.local_mut::<Asked>().unwrap().0.push("freeing");
    true
}

fn holding(lp: &mut Loop) -> bool {
    lp.local_mut::<Asked>().unwrap().0.push("holding");
    false
}

/// [`make_room`] and [`set_evictor`]: a loop with no evictor frees no place, and a loop's evictor is asked
/// each time and gives the answer until another replaces it.
#[test]
fn the_evictor_of_a_loop_makes_room() {
    let Some(mut lp) = a_loop() else { return };
    lp.insert_local(Asked(Vec::new()));
    assert!(!make_room(&mut lp));
    set_evictor(&mut lp, freeing);
    assert!(make_room(&mut lp));
    assert!(make_room(&mut lp));
    set_evictor(&mut lp, holding);
    assert!(!make_room(&mut lp));
    assert_eq!(lp.local::<Asked>().unwrap().0, ["freeing", "freeing", "holding"]);
}

fn tls_server() -> (SocketAddr, JoinHandle<()>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "localhost").unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_certificate(&certificate.build()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_num_tickets(0).unwrap();
    let acceptor = acceptor.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        if let Ok(mut tls) = acceptor.accept(stream) {
            let _ = tls.read(&mut [0; 1]);
        }
    });
    (address, server)
}

type Ran = Arc<Mutex<Vec<(usize, SocketAddr, Result<(), Option<String>>)>>>;

type Taken = Rc<RefCell<Vec<(usize, Option<ConnId>, Option<Outcome<(), ()>>)>>>;

type Registered = Rc<RefCell<HashMap<usize, Handshake<(), ()>>>>;

/// [`on_tls_handshake`] and [`Handshake::take`]: each connection with TLS runs the handshake registered for
/// it on its own socket, and the outcome comes through that handshake. The loop keeps a connection whose
/// handshake engages kernel TLS and gives `Ok`, and refuses one whose handshake gives an error with the
/// kernel's keys in place. It refuses a connection whose handshake was taken before it ran or was never
/// registered, and it keeps each handshake until its outcome is taken.
#[test]
fn a_handshake_runs_for_its_own_connection() {
    let Some(mut lp) = a_loop() else { return };
    let servers: Vec<(SocketAddr, JoinHandle<()>)> = (0..6).map(|_| tls_server()).collect();
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let ran: Ran = Arc::default();
    let taken: Taken = Rc::default();
    let registered: Registered = Rc::default();
    install_tls_handshakes(&mut lp);
    let connect = |lp: &mut Loop, n: usize, address: SocketAddr| {
        let (put, held) = (Rc::clone(&taken), Rc::clone(&registered));
        lp.connect(
            tcp(address),
            ConnectOpts::default().tls(),
            framer(),
            move |lp, result| {
                let handshake = held.borrow_mut().remove(&n);
                let outcome = handshake.and_then(|handshake| handshake.take(lp));
                put.borrow_mut().push((n, result.ok(), outcome));
            },
        )
    };
    let handshake = |n: usize, gives: bool| {
        let ran = Arc::clone(&ran);
        move |socket: OwnedFd| {
            let stream = TcpStream::from(socket);
            stream.set_nonblocking(false).unwrap();
            let peer = stream.peer_addr().unwrap();
            let connector = Connector::builder().unwrap().accept_any_certificate().build();
            let engaged = match connector.connect(stream.as_fd(), "localhost") {
                Ok(_) => Ok(()),
                Err(truenas_ktls::Error::NotEngaged { .. }) => Err(None),
                Err(err) => Err(Some(err.to_string())),
            };
            let kept = engaged.is_ok() && gives;
            ran.lock().unwrap().push((n, peer, engaged));
            if kept { Ok(()) } else { Err(()) }
        }
    };
    for (n, (address, _)) in servers.iter().enumerate() {
        let conn = match connect(&mut lp, n, *address) {
            Ok(conn) => conn,
            Err(err) if err.kind() == ErrorKind::Unsupported => {
                assert!(!required(KTLS), "the loop does not take kernel TLS: {err}");
                return skipped(&format!("the loop does not take kernel TLS: {err}"));
            }
            Err(err) => panic!("the connect: {err}"),
        };
        let held = on_tls_handshake(&mut lp, conn, handshake(n, n % 2 == 0));
        registered.borrow_mut().insert(n, held);
    }
    let forgotten = connect(&mut lp, 6, plain.local_addr().unwrap()).unwrap();
    let early = on_tls_handshake(&mut lp, forgotten, handshake(6, true));
    assert!(early.take(&mut lp).is_none());
    connect(&mut lp, 7, plain.local_addr().unwrap()).unwrap();
    assert_eq!(tls_handshakes_waiting(&lp), 6);
    let deadline = Instant::now() + Duration::from_secs(60);
    while taken.borrow().len() < 8 {
        assert!(Instant::now() < deadline, "{:?}", taken.borrow());
        lp.turn(Some(Duration::from_millis(50))).unwrap();
    }
    assert_eq!(tls_handshakes_waiting(&lp), 0);

    let mut ran = ran.lock().unwrap().clone();
    ran.sort_by_key(|(n, ..)| *n);
    let peers: Vec<(usize, SocketAddr)> = ran.iter().map(|(n, peer, _)| (*n, *peer)).collect();
    let own: Vec<(usize, SocketAddr)> = servers.iter().enumerate().map(|(n, (at, _))| (n, *at)).collect();
    assert_eq!(peers, own);
    for (n, _, engaged) in &ran {
        if let Err(Some(why)) = engaged {
            panic!("the handshake of connection {n}: {why}");
        }
    }
    let mut found: Vec<(usize, bool, Option<bool>)> = taken
        .borrow()
        .iter()
        .map(|(n, conn, outcome)| {
            let gave = outcome
                .as_ref()
                .map(|outcome| matches!(outcome, Outcome::Ran(Ok(()))));
            (*n, conn.is_some(), gave)
        })
        .collect();
    found.sort_unstable();
    if ran.iter().all(|(_, _, engaged)| engaged.is_ok()) {
        assert_eq!(
            found,
            [
                (0, true, Some(true)),
                (1, false, Some(false)),
                (2, true, Some(true)),
                (3, false, Some(false)),
                (4, true, Some(true)),
                (5, false, Some(false)),
                (6, false, None),
                (7, false, None)
            ]
        );
    } else {
        assert!(!required(KTLS), "kernel TLS did not engage: {ran:?}");
        skipped("kernel TLS did not engage, so no connection could be kept");
        assert!(found.iter().all(|(_, kept, _)| !kept), "{found:?}");
    }

    for conn in taken.borrow().iter().filter_map(|(_, conn, _)| *conn) {
        lp.close_now(conn);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while !servers.iter().all(|(_, server)| server.is_finished()) {
        assert!(Instant::now() < deadline, "a server did not see its client close");
        lp.turn(Some(Duration::from_millis(50))).unwrap();
    }
    for (_, server) in servers {
        server.join().unwrap();
    }
    drop(plain);
}

fn framer() -> Framer {
    Box::new(|_| Framing::More)
}

fn turn_until(lp: &mut Loop, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !done() {
        assert!(Instant::now() < deadline, "nothing happened within {LIMIT:?}");
        lp.turn(Some(Duration::from_millis(10))).unwrap();
    }
}

fn turn_for(lp: &mut Loop, span: Duration) {
    let until = Instant::now() + span;
    while Instant::now() < until {
        lp.turn(Some(Duration::from_millis(10))).unwrap();
    }
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let at = listener.local_addr().unwrap();
    (listener, at)
}

fn addresses(at: &[SocketAddr]) -> VecDeque<ServerAddr> {
    at.iter().copied().map(tcp).collect()
}

fn to(at: &[SocketAddr]) -> Dial {
    Dial {
        addresses: addresses(at),
        ..Dial::default()
    }
}

fn held_loop() -> Option<(Loop, ConnId, TcpListener)> {
    let mut options = Options::default();
    options.connections = 1;
    let mut lp = a_loop_with(&options)?;
    let (holder, at) = listener();
    let up: Rc<Cell<Option<ConnId>>> = Rc::default();
    let put = Rc::clone(&up);
    lp.connect(tcp(at), ConnectOpts::default(), framer(), move |_, result| {
        put.set(result.ok())
    })
    .unwrap();
    turn_until(&mut lp, || up.get().is_some());
    Some((lp, up.get().unwrap(), holder))
}

fn hole() -> (SocketAddr, TcpListener, Vec<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let mut queued = Vec::new();
    loop {
        match TcpStream::connect_timeout(&at, Duration::from_millis(200)) {
            Ok(stream) => queued.push(stream),
            Err(err) if err.kind() == ErrorKind::TimedOut => return (at, listener, queued),
            Err(err) => panic!("filling the accept queue at {at}: {err}"),
        }
        assert!(queued.len() <= 1024, "the accept queue at {at} never filled");
    }
}

type Up = Rc<RefCell<Option<io::Result<(ConnId, usize)>>>>;

fn start(lp: &mut Loop, request: Dial, started: impl FnMut(&mut Loop, ConnId) + 'static) -> (Dialing, Up) {
    let up: Up = Rc::default();
    let put = Rc::clone(&up);
    let dialing = dial(lp, request, framer, started, move |_, result| {
        *put.borrow_mut() = Some(result)
    });
    assert!(up.borrow().is_none(), "the callback ran before the dial returned");
    (dialing, up)
}

fn dialed(lp: &mut Loop, request: Dial) -> io::Result<(ConnId, usize)> {
    let (_, up) = start(lp, request, |_, _| {});
    turn_until(lp, || up.borrow().is_some());
    up.take().unwrap()
}

struct Asks {
    asked: u32,
    held: Option<ConnId>,
}

fn free_on_second_ask(lp: &mut Loop) -> bool {
    let held = {
        let asks = lp.local_mut::<Asks>().unwrap();
        asks.asked += 1;
        if asks.asked < 2 {
            return false;
        }
        asks.held.take()
    };
    let Some(held) = held else {
        return false;
    };
    lp.close_now(held);
    true
}

fn asked(lp: &Loop) -> u32 {
    lp.local::<Asks>().unwrap().asked
}

/// [`dial`]: a dial that finds every place of the loop in use asks [`make_room`] as it begins to wait and
/// each time that it is tried again and finds none, so the place that the evictor frees only when it is asked
/// again makes way for it.
#[test]
fn a_dial_asks_for_a_place_at_each_wait() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    lp.insert_local(Asks {
        asked: 0,
        held: Some(held),
    });
    set_evictor(&mut lp, free_on_second_ask);
    let (_server, at) = listener();
    let (_, up) = start(&mut lp, to(&[at]), |_, _| {});
    assert_eq!(asked(&lp), 1);
    turn_until(&mut lp, || up.borrow().is_some());
    let up = up.take().unwrap();
    assert!(up.is_ok(), "{up:?}");
    assert!(asked(&lp) >= 2, "{}", asked(&lp));
}

/// [`Dial::deadline`]: each address but the last has an equal share of what is left of the deadline to
/// connect in, so an address that answers nothing leaves time for the next, and the last has the whole
/// connect timeout.
#[test]
fn a_deadline_gives_each_address_but_the_last_a_share() {
    let (mut long, mut short) = (Options::default(), Options::default());
    long.connect_timeout = Some(Duration::from_secs(6));
    short.connect_timeout = Some(Duration::from_secs(2));
    let (Some(mut lp), Some(mut quick)) = (a_loop_with(&long), a_loop_with(&short)) else {
        return;
    };
    let (hole, _hole, _queued) = hole();
    let (_server, at) = listener();
    let begun = Instant::now();
    let request = Dial {
        deadline: Some(begun + Duration::from_secs(4)),
        ..to(&[hole, at])
    };
    let up = dialed(&mut lp, request);
    let took = begun.elapsed();
    assert!(matches!(up, Ok((_, 1))), "{up:?}");
    assert!(
        took >= Duration::from_millis(1900) && took < Duration::from_millis(3500),
        "{took:?}"
    );
    let begun = Instant::now();
    let request = Dial {
        deadline: Some(begun + Duration::from_millis(600)),
        ..to(&[hole, hole])
    };
    let up = dialed(&mut quick, request);
    let took = begun.elapsed();
    assert!(
        matches!(&up, Err(err) if err.kind() == ErrorKind::TimedOut),
        "{up:?}"
    );
    assert!(took >= Duration::from_millis(2200), "{took:?}");
}

/// [`dial`]: dials that find every place of the loop in use get places in the order that they came, so each
/// later dial waits behind the earlier ones.
#[test]
fn dials_get_places_in_the_order_that_they_came() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    let (_server, at) = listener();
    let up: Rc<RefCell<Vec<(usize, ConnId)>>> = Rc::default();
    for n in 0..3 {
        let put = Rc::clone(&up);
        dial(
            &mut lp,
            to(&[at]),
            framer,
            |_, _| {},
            move |_, result| put.borrow_mut().push((n, result.unwrap().0)),
        );
    }
    assert_eq!(dials_waiting(&lp), 3);
    lp.close_now(held);
    for n in 0..3 {
        turn_until(&mut lp, || up.borrow().len() > n);
        let (came, conn) = up.borrow()[n];
        assert_eq!(came, n, "{:?}", up.borrow());
        lp.close_now(conn);
    }
    assert_eq!(dials_waiting(&lp), 0);
}

/// [`dial`]: the dials of every client of a loop wait in one order, so a dial that comes while another waits
/// waits behind it, even where a place has just come free. One dial here has no deadline and the other has
/// one, as the clients of two crates dial.
#[test]
fn the_dials_of_two_clients_wait_in_one_order() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    let ((_one, one), (_other, other)) = (listener(), listener());
    let up: Rc<RefCell<Vec<(&'static str, ConnId)>>> = Rc::default();
    let put = Rc::clone(&up);
    dial(
        &mut lp,
        to(&[one]),
        framer,
        |_, _| {},
        move |_, result| put.borrow_mut().push(("one", result.unwrap().0)),
    );
    let put = Rc::clone(&up);
    lp.on_close(held, move |lp, _| {
        let request = Dial {
            deadline: Some(Instant::now() + LIMIT),
            ..to(&[other])
        };
        dial(
            lp,
            request,
            framer,
            |_, _| {},
            move |_, result| put.borrow_mut().push(("other", result.unwrap().0)),
        );
    });
    lp.close_now(held);
    turn_until(&mut lp, || !up.borrow().is_empty());
    let (first, conn) = up.borrow()[0];
    assert_eq!(first, "one");
    assert_eq!(dials_waiting(&lp), 1);
    lp.close_now(conn);
    turn_until(&mut lp, || up.borrow().len() == 2);
    assert_eq!(up.borrow()[1].0, "other");
}

/// [`Dial::wait`] and [`Dialing::set_wait`]: a dial that waits for a place for longer than its bound ends
/// with an error of kind `TimedOut` and waits no more, and a bound set once the dial has begun to wait bounds
/// that wait.
#[test]
fn a_wait_that_outlasts_its_bound_ends_the_dial() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    let (server, at) = listener();
    let begun = Instant::now();
    let (dialing, up) = start(&mut lp, to(&[at]), |_, _| {});
    dialing.set_wait(&mut lp, Some(Duration::from_millis(200)));
    turn_until(&mut lp, || up.borrow().is_some());
    assert!(
        begun.elapsed() >= Duration::from_millis(200),
        "{:?}",
        begun.elapsed()
    );
    let up = up.take().unwrap();
    assert!(
        matches!(&up, Err(err) if err.kind() == ErrorKind::TimedOut),
        "{up:?}"
    );
    assert_eq!(dials_waiting(&lp), 0);
    lp.close_now(held);
    turn_for(&mut lp, Duration::from_millis(200));
    let dialed = server.accept().map(drop);
    assert_eq!(dialed.unwrap_err().kind(), ErrorKind::WouldBlock);
}

/// [`Dialing::abandon`]: an abandoned dial leaves no wait for a place and no handshake behind, its callback
/// never runs, and the connection that its connect in flight makes is closed once it is up.
#[test]
fn an_abandoned_dial_leaves_nothing_behind() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    let (server, at) = listener();
    let (waiting, up) = start(&mut lp, to(&[at]), |_, _| {});
    assert_eq!(dials_waiting(&lp), 1);
    waiting.abandon(&mut lp);
    assert_eq!(dials_waiting(&lp), 0);
    let freed = Rc::new(Cell::new(false));
    let put = Rc::clone(&freed);
    lp.on_close(held, move |_, _| put.set(true));
    lp.close_now(held);
    turn_until(&mut lp, || freed.get());
    let kept: Rc<RefCell<Vec<Handshake<(), ()>>>> = Rc::default();
    let keep = Rc::clone(&kept);
    let (connecting, connected) = start(&mut lp, to(&[at]), move |lp, conn| {
        keep.borrow_mut().push(on_tls_handshake(lp, conn, |_| Ok(())));
    });
    assert_eq!((kept.borrow().len(), tls_handshakes_waiting(&lp)), (1, 1));
    connecting.abandon(&mut lp);
    assert_eq!(tls_handshakes_waiting(&lp), 0);
    let mut accepted = None;
    turn_until(&mut lp, || {
        accepted = accepted.take().or_else(|| server.accept().ok());
        accepted.is_some()
    });
    let (mut stream, _) = accepted.unwrap();
    stream.set_nonblocking(true).unwrap();
    turn_until(&mut lp, || match stream.read(&mut [0; 1]) {
        Ok(0) => true,
        Err(err) if err.kind() == ErrorKind::WouldBlock => false,
        other => panic!("{other:?}"),
    });
    assert!(up.borrow().is_none() && connected.borrow().is_none());
    assert_eq!((dials_waiting(&lp), tls_handshakes_waiting(&lp)), (0, 0));
}

/// [`dial`]: a connect whose handshake did not run moves on to the next address, but one whose handshake gave
/// an error ends the dial, so the address after it is never tried, and the outcome comes through the
/// handshake.
#[test]
fn a_refused_handshake_ends_the_walk() {
    let Some(mut lp) = a_loop() else { return };
    let refused = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let ((_first, first), (next, after)) = (listener(), listener());
    let handshake: Rc<RefCell<Option<Handshake<(), &'static str>>>> = Rc::default();
    let registered = Rc::clone(&handshake);
    let request = Dial {
        opts: ConnectOpts::default().tls(),
        ..to(&[refused, first, after])
    };
    let (_, up) = start(&mut lp, request, move |lp, conn| {
        *registered.borrow_mut() = Some(on_tls_handshake(lp, conn, |_| Err("refused")));
    });
    turn_until(&mut lp, || up.borrow().is_some());
    let up = up.take().unwrap();
    if let Err(err) = &up
        && err.kind() == ErrorKind::Unsupported
    {
        assert!(!required(KTLS), "the loop does not take kernel TLS: {err}");
        return skipped(&format!("the loop does not take kernel TLS: {err}"));
    }
    assert!(up.is_err(), "{up:?}");
    let outcome = handshake.take().map(|handshake| handshake.take(&mut lp));
    assert!(
        matches!(outcome, Some(Some(Outcome::Ran(Err("refused"))))),
        "{outcome:?}"
    );
    let tried = next.accept().map(drop);
    assert_eq!(
        tried.unwrap_err().kind(),
        ErrorKind::WouldBlock,
        "the next address was tried"
    );
    assert_eq!(tls_handshakes_waiting(&lp), 0);
}
