// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The pool of connections on a loop, against servers on loopback ports.

#![cfg(feature = "client")]

use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use truenas_testkit::event_loop::{turn_for, turn_until, turn_until_with, wait};

use truenas_ldap::client::pool::{Opened, POOL_SIZE, evict};
use truenas_ldap::client::{Ldap, Lease, Loop, Options, Pool, Resolver, Url};
use truenas_ldap::{Error, Result};
use truenas_rds_common::event_loop::make_room;

/// RFC 4511 §4.3.
const UNBIND_END: [u8; 2] = [0x42, 0x00];

/// RFC 4511 §4.2, the simple bind of message 1 as `cn=admin` with the password `secret`.
const BIND_1: [u8; 28] = [
    0x30, 0x1a, 0x02, 0x01, 0x01, 0x60, 0x15, 0x02, 0x01, 0x03, 0x04, 0x08, b'c', b'n', b'=', b'a', b'd',
    b'm', b'i', b'n', 0x80, 0x06, b's', b'e', b'c', b'r', b'e', b't',
];

/// RFC 4511 §4.2.2, the success of message 1.
const BIND_1_DONE: [u8; 14] = [
    0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
];

/// RFC 4511 §4.3, the unbind of message 2.
const UNBIND_2: [u8; 7] = [0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00];

const LIMIT: Duration = Duration::from_secs(60);

const SOON: Duration = Duration::from_secs(10);

fn new_loop(connections: u32) -> Option<Loop> {
    let mut options = Options::default();
    options.connections = connections;
    truenas_testkit::event_loop::new_loop_with(&options)
}

fn assert_accepted(lp: &mut Loop, server: &Server, count: usize) {
    turn_until(lp, LIMIT, || server.accepted() >= count);
    turn_for(lp, Duration::from_millis(50));
    assert_eq!(server.accepted(), count);
}

fn get(lp: &mut Loop, pool: &Pool) -> Result<Lease> {
    wait(lp, |lp, done| pool.get(lp, done))
}

fn until_gone(lp: &mut Loop, ldap: Ldap) {
    let deadline = Instant::now() + LIMIT;
    while ldap.set_timeout(lp, None).is_ok() {
        assert!(Instant::now() < deadline, "the connection did not close in time");
        lp.turn(Some(Duration::from_millis(1))).unwrap();
    }
}

struct Server {
    url: Url,
    accepted: Arc<AtomicUsize>,
    closed: Arc<AtomicUsize>,
    endings: Arc<Mutex<Vec<Vec<u8>>>>,
    streams: Arc<Mutex<Vec<TcpStream>>>,
}

impl Server {
    fn start() -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ldap://127.0.0.1:{}", listener.local_addr().unwrap().port())
            .parse()
            .unwrap();
        let server = Server {
            url,
            accepted: Arc::default(),
            closed: Arc::default(),
            endings: Arc::default(),
            streams: Arc::default(),
        };
        let (accepted, closed) = (Arc::clone(&server.accepted), Arc::clone(&server.closed));
        let (endings, streams) = (Arc::clone(&server.endings), Arc::clone(&server.streams));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                accepted.fetch_add(1, Ordering::SeqCst);
                streams.lock().unwrap().push(stream.try_clone().unwrap());
                let (closed, endings) = (Arc::clone(&closed), Arc::clone(&endings));
                thread::spawn(move || {
                    let mut sent = Vec::new();
                    let mut buffer = [0; 512];
                    while let Ok(size) = stream.read(&mut buffer) {
                        if size == 0 {
                            break;
                        }
                        sent.extend_from_slice(&buffer[..size]);
                    }
                    endings.lock().unwrap().push(sent);
                    closed.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        server
    }

    fn opener(&self) -> impl FnMut(&mut Loop, Opened) + 'static {
        let url = self.url.clone();
        move |lp, done| {
            Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, done);
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn closed(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }

    fn hang_up(&self) {
        for stream in self.streams.lock().unwrap().iter() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    fn hang_up_one(&self, accepted: usize) {
        let _ = self.streams.lock().unwrap()[accepted].shutdown(Shutdown::Both);
    }
}

#[test]
fn a_connection_given_back_is_lent_again() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(POOL_SIZE, server.opener());
    let first = get(&mut lp, &pool).unwrap();
    let ldap = first.ldap();
    first.release(&mut lp);
    assert_eq!(pool.idle(), 1);
    let second = get(&mut lp, &pool).unwrap();
    assert_eq!(second.ldap(), ldap);
    assert_accepted(&mut lp, &server, 1);
    second.release(&mut lp);
}

#[test]
fn requests_past_the_size_wait_in_order() {
    let Some(mut lp) = new_loop(16) else { return };
    assert_eq!(POOL_SIZE, 10);
    let server = Server::start();
    let pool = Pool::new(2, server.opener());
    let order: Rc<RefCell<Vec<usize>>> = Rc::default();
    let leases: Rc<RefCell<Vec<Lease>>> = Rc::default();
    for request in 0..4 {
        let (order, leases) = (Rc::clone(&order), Rc::clone(&leases));
        pool.get(&mut lp, move |_, lease| {
            order.borrow_mut().push(request);
            leases.borrow_mut().push(lease.unwrap());
        });
    }
    turn_until(&mut lp, LIMIT, || order.borrow().len() == 2);
    turn_for(&mut lp, Duration::from_millis(100));
    assert_eq!(*order.borrow(), [0, 1]);
    assert_eq!(pool.held(), 2);
    assert_accepted(&mut lp, &server, 2);
    for served in 3..=4 {
        let lease = leases.borrow_mut().remove(0);
        lease.release(&mut lp);
        turn_until(&mut lp, LIMIT, || order.borrow().len() == served);
    }
    assert_eq!(*order.borrow(), [0, 1, 2, 3]);
    assert_accepted(&mut lp, &server, 2);
    for lease in leases.take() {
        lease.release(&mut lp);
    }
}

#[test]
fn a_request_waits_no_longer_than_the_pool_waits() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(1, server.opener());
    let held = get(&mut lp, &pool).unwrap();
    pool.set_wait(Some(Duration::from_millis(200)));
    let start = Instant::now();
    let waited = get(&mut lp, &pool);
    assert!(
        matches!(&waited, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut),
        "{waited:?}"
    );
    assert!(start.elapsed() >= Duration::from_millis(200));
    held.release(&mut lp);
}

#[test]
fn an_idle_connection_is_unbound() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(POOL_SIZE, server.opener());
    pool.set_idle_close(Duration::from_millis(100));
    get(&mut lp, &pool).unwrap().release(&mut lp);
    turn_until(&mut lp, LIMIT, || server.closed() == 1);
    assert!(server.endings.lock().unwrap()[0].ends_with(&UNBIND_END));
    assert_eq!((pool.held(), pool.idle()), (0, 0));
    let lease = get(&mut lp, &pool).unwrap();
    assert_accepted(&mut lp, &server, 2);
    lease.release(&mut lp);
}

#[test]
fn a_connection_that_closed_is_not_lent_again() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(1, server.opener());
    let lease = get(&mut lp, &pool).unwrap();
    let dead = lease.ldap();
    turn_until(&mut lp, LIMIT, || server.accepted() == 1);
    server.hang_up();
    turn_until_with(&mut lp, LIMIT, |lp| !dead.is_open(lp));
    let next: Rc<RefCell<Option<Result<Lease>>>> = Rc::default();
    let put = Rc::clone(&next);
    pool.get(&mut lp, move |_, lease| *put.borrow_mut() = Some(lease));
    lease.release(&mut lp);
    turn_until(&mut lp, LIMIT, || next.borrow().is_some());
    let lease = next.take().unwrap().unwrap();
    assert_ne!(lease.ldap(), dead);
    assert!(lease.ldap().is_open(&lp));
    assert_accepted(&mut lp, &server, 2);
    lease.release(&mut lp);
}

/// [`Lease::release`]: a connection that is no longer open is let go when it is given back, though it has not
/// yet left the loop, so the request that waits gets a new one.
#[test]
fn a_connection_given_back_as_it_closes_is_not_lent_again() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(1, server.opener());
    let lease = get(&mut lp, &pool).unwrap();
    let closing = lease.ldap();
    let next: Rc<RefCell<Option<Result<Lease>>>> = Rc::default();
    let put = Rc::clone(&next);
    pool.get(&mut lp, move |_, lease| *put.borrow_mut() = Some(lease));
    closing.unbind(&mut lp);
    assert!(!closing.is_open(&lp));
    assert!(closing.set_timeout(&mut lp, None).is_ok());
    lease.release(&mut lp);
    turn_until(&mut lp, LIMIT, || next.borrow().is_some());
    let lease = next.take().unwrap().unwrap();
    assert_ne!(lease.ldap(), closing);
    assert!(lease.ldap().is_open(&lp));
    assert_accepted(&mut lp, &server, 2);
    lease.release(&mut lp);
}

/// [`Lease::release`]: a connection that its lessee bound again is unbound rather than lent again, so the
/// next lessee has the identity that the pool's function bound.
#[test]
fn a_connection_bound_again_is_not_lent_again() {
    let Some(mut lp) = new_loop(16) else { return };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url: Url = format!("ldap://127.0.0.1:{}", listener.local_addr().unwrap().port())
        .parse()
        .unwrap();
    let server = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let mut bind = [0; BIND_1.len()];
        first.read_exact(&mut bind).unwrap();
        assert_eq!(bind, BIND_1);
        first.write_all(&BIND_1_DONE).unwrap();
        let mut rest = Vec::new();
        first.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, UNBIND_2);
        let (mut second, _) = listener.accept().unwrap();
        second.read_to_end(&mut rest).unwrap();
    });
    let pool = Pool::new(1, move |lp: &mut Loop, done: Opened| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, done);
    });
    let lease = get(&mut lp, &pool).unwrap();
    let first = lease.ldap();
    let bound: Result<()> = wait(&mut lp, |lp, done| {
        first.bind_simple(lp, "cn=admin", b"secret", done)
    });
    bound.unwrap();
    lease.release(&mut lp);
    let next = get(&mut lp, &pool).unwrap();
    assert_ne!(next.ldap(), first);
    next.ldap().close(&mut lp);
    next.release(&mut lp);
    turn_until(&mut lp, LIMIT, || server.is_finished());
    server.join().unwrap();
}

#[test]
fn a_failed_opening_gives_its_place_back() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let failing = Rc::new(Cell::new(true));
    let mut opener = server.opener();
    let fails = Rc::clone(&failing);
    let pool = Pool::new(1, move |lp: &mut Loop, done: Opened| {
        if fails.get() {
            done(lp, Err(Error::Refused("a scripted failure")));
        } else {
            opener(lp, done);
        }
    });
    let failed = get(&mut lp, &pool);
    assert!(matches!(failed, Err(Error::Refused(_))), "{failed:?}");
    assert_eq!(pool.held(), 0);
    failing.set(false);
    get(&mut lp, &pool).unwrap().release(&mut lp);
    assert_accepted(&mut lp, &server, 1);
}

#[test]
fn a_dropped_lease_gives_its_place_back() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(1, server.opener());
    drop(get(&mut lp, &pool).unwrap());
    let lease = get(&mut lp, &pool).unwrap();
    assert_accepted(&mut lp, &server, 2);
    turn_until(&mut lp, LIMIT, || server.closed() == 1);
    lease.release(&mut lp);
}

/// [`Pool`]: a pool whose last handle is dropped closes as [`Pool::close`] closes it, so its idle connection
/// is unbound and its waiting request fails, and a lease given back or dropped after it lets its connection
/// go.
#[test]
fn a_dropped_pool_lets_its_connections_go() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(2, server.opener());
    let lent = get(&mut lp, &pool).unwrap();
    get(&mut lp, &pool).unwrap().release(&mut lp);
    assert_accepted(&mut lp, &server, 2);
    drop(pool);
    turn_until(&mut lp, SOON, || server.closed() == 1);
    lent.release(&mut lp);
    turn_until(&mut lp, SOON, || server.closed() == 2);
    for ending in server.endings.lock().unwrap().iter() {
        assert!(ending.ends_with(&UNBIND_END), "{ending:02x?}");
    }

    let pool = Pool::new(1, server.opener());
    let kept = get(&mut lp, &pool).unwrap();
    let waiting: Rc<RefCell<Option<Result<Lease>>>> = Rc::default();
    let put = Rc::clone(&waiting);
    pool.get(&mut lp, move |_, lease| *put.borrow_mut() = Some(lease));
    turn_for(&mut lp, Duration::from_millis(100));
    assert!(waiting.borrow().is_none());
    drop(pool);
    turn_until(&mut lp, SOON, || waiting.borrow().is_some());
    let waited = waiting.take().unwrap();
    assert!(matches!(waited, Err(Error::State(_))), "{waited:?}");
    drop(kept);
    turn_until(&mut lp, SOON, || server.closed() == 3);
}

#[test]
fn a_connect_waits_no_longer_than_its_timeout() {
    let Some(mut lp) = new_loop(1) else { return };
    let server = Server::start();
    let first: Ldap = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
    })
    .unwrap();
    let begun = Instant::now();
    let up: Result<Ldap> = wait(&mut lp, |lp, done| {
        let ldap = Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
        ldap.set_timeout(lp, Some(Duration::from_millis(200))).unwrap();
    });
    assert!(
        matches!(&up, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut),
        "{up:?}"
    );
    assert!(begun.elapsed() < SOON, "{:?}", begun.elapsed());
    first.close(&mut lp);
}

/// [`Ldap::connect`]: a connect to a host's name dials once the name has been looked up, and the connection's
/// timeout, set before then, bounds its wait for a place.
#[test]
fn a_connect_to_a_name_waits_no_longer_than_its_timeout() {
    let Some(mut lp) = new_loop(1) else { return };
    let server = Server::start();
    let first: Ldap = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
    })
    .unwrap();
    let Url::Ldap { port, .. } = &server.url else {
        panic!("the server's URL is {:?}", server.url);
    };
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(hosts.path(), "127.0.0.1 ldap.example.test\n").unwrap();
    let mut resolver = Resolver::new(Vec::new());
    resolver.set_hosts(Some(hosts.path().to_path_buf()));
    let url: Url = format!("ldap://ldap.example.test:{port}").parse().unwrap();
    let begun = Instant::now();
    let up: Result<Ldap> = wait(&mut lp, |lp, done| {
        let ldap = Ldap::connect(lp, &resolver, &url, None, done);
        ldap.set_timeout(lp, Some(Duration::from_millis(200))).unwrap();
    });
    assert!(
        matches!(&up, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut),
        "{up:?}"
    );
    assert!(begun.elapsed() < SOON, "{:?}", begun.elapsed());
    first.close(&mut lp);
}

/// [`Ldap::close`]: a connect that is closed while it waits for a place on the loop ends its dial, so it
/// makes no connection once a place comes free.
#[test]
fn a_connect_closed_while_it_waits_makes_no_connection() {
    let Some(mut lp) = new_loop(1) else { return };
    let (one, other) = (Server::start(), Server::start());
    let first: Ldap = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &one.url, None, done);
    })
    .unwrap();
    let up: Rc<RefCell<Option<Result<Ldap>>>> = Rc::default();
    let put = Rc::clone(&up);
    let waiting = Ldap::connect(
        &mut lp,
        &Resolver::new(Vec::new()),
        &other.url,
        None,
        move |_, ldap| *put.borrow_mut() = Some(ldap),
    );
    turn_for(&mut lp, Duration::from_millis(100));
    waiting.close(&mut lp);
    turn_until(&mut lp, SOON, || up.borrow().is_some());
    let up = up.take();
    assert!(matches!(up, Some(Err(Error::State(_)))), "{up:?}");
    first.close(&mut lp);
    turn_for(&mut lp, Duration::from_millis(200));
    assert_eq!(other.accepted(), 0);
}

/// [`evict`]: one connection goes at a time, the one idle longest that is still open, and a connection that
/// the server closed while it was idle leaves its pool on the way.
#[test]
fn an_eviction_lets_the_oldest_open_connection_go() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    let pool = Pool::new(3, server.opener());
    let leases: Vec<Lease> = (0..3).map(|_| get(&mut lp, &pool).unwrap()).collect();
    assert_accepted(&mut lp, &server, 3);
    let ldaps: Vec<Ldap> = leases.iter().map(Lease::ldap).collect();
    for lease in leases {
        lease.release(&mut lp);
    }
    server.hang_up_one(0);
    until_gone(&mut lp, ldaps[0]);
    assert_eq!(pool.idle(), 3);
    assert!(evict(&mut lp));
    assert_eq!((pool.idle(), pool.held()), (1, 1));
    assert!(!ldaps[1].is_open(&lp));
    assert!(evict(&mut lp));
    assert!(ldaps[2].is_open(&lp));
    until_gone(&mut lp, ldaps[1]);
    assert!(evict(&mut lp));
    assert!(!ldaps[2].is_open(&lp));
    until_gone(&mut lp, ldaps[2]);
    assert!(!evict(&mut lp));
    assert_eq!((pool.idle(), pool.held()), (0, 0));
    turn_until(&mut lp, LIMIT, || server.closed() == 3);
    let endings = server.endings.lock().unwrap();
    let unbound = endings.iter().filter(|ending| ending.ends_with(&UNBIND_END));
    assert_eq!(unbound.count(), 2);
}

/// [`Pool`]: a loop that a pool has taken a request on has [`evict`] as its evictor, so a client of another
/// crate that asks the loop to make room unbinds the connection that has been idle longest.
#[test]
fn a_pool_is_the_evictor_of_its_loop() {
    let Some(mut lp) = new_loop(16) else { return };
    let server = Server::start();
    assert!(!make_room(&mut lp));
    let pool = Pool::new(2, server.opener());
    let leases = [get(&mut lp, &pool).unwrap(), get(&mut lp, &pool).unwrap()];
    assert_accepted(&mut lp, &server, 2);
    let oldest = leases[0].ldap();
    for lease in leases {
        lease.release(&mut lp);
    }
    assert!(make_room(&mut lp));
    assert_eq!((pool.idle(), pool.held()), (1, 1));
    assert!(!oldest.is_open(&lp));
    turn_until(&mut lp, LIMIT, || server.closed() == 1);
    assert!(server.endings.lock().unwrap()[0].ends_with(&UNBIND_END));
}

#[test]
fn a_connect_takes_the_place_of_an_idle_connection() {
    let Some(mut lp) = new_loop(2) else { return };
    let (one, other) = (Server::start(), Server::start());
    let pool = Pool::new(2, one.opener());
    let leases = [get(&mut lp, &pool).unwrap(), get(&mut lp, &pool).unwrap()];
    for lease in leases {
        lease.release(&mut lp);
    }
    assert_eq!(pool.idle(), 2);
    let up: Result<Ldap> = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &other.url, None, done);
    });
    let ldap = up.unwrap();
    assert_eq!((pool.idle(), pool.held()), (1, 1));
    turn_until(&mut lp, LIMIT, || one.closed() == 1);
    assert!(one.endings.lock().unwrap()[0].ends_with(&UNBIND_END));
    ldap.close(&mut lp);
}
