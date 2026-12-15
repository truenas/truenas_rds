// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The pool of connections on a loop, against servers on loopback ports.

#![cfg(feature = "client")]

use std::cell::{Cell, RefCell};
use std::io::Read;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use truenas_ldap::client::pool::{Opened, POOL_SIZE};
use truenas_ldap::client::{self, Ldap, Lease, Loop, Options, Pool, Resolver, Url};
use truenas_ldap::{Error, Result};

/// RFC 4511 §4.3.
const UNBIND_END: [u8; 2] = [0x42, 0x00];

const LIMIT: Duration = Duration::from_secs(60);

fn required(gate: &str) -> bool {
    std::env::var_os(gate).is_some_and(|v| v == "1")
}

fn new_loop(connections: u32) -> Option<Loop> {
    let mut options = Options::default();
    options.connections = connections;
    match client::new_loop(&options) {
        Ok(lp) => Some(lp),
        Err(Error::Io(err))
            if matches!(
                err.raw_os_error(),
                Some(
                    truenas_ros::libc::ENOSYS
                        | truenas_ros::libc::EPERM
                        | truenas_ros::libc::EACCES
                        | truenas_ros::libc::ENOMEM
                )
            ) =>
        {
            assert!(
                !required("TRUENAS_LDAP_REQUIRE_IO_URING"),
                "io_uring is unavailable: {err}"
            );
            None
        }
        Err(err) => panic!("the loop: {err}"),
    }
}

type Answer<T> = Box<dyn FnOnce(&mut Loop, T)>;

fn run<T: 'static>(lp: &mut Loop, start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    let slot: Rc<RefCell<Option<T>>> = Rc::default();
    let put = Rc::clone(&slot);
    start(lp, Box::new(move |_, value| *put.borrow_mut() = Some(value)));
    assert!(slot.borrow().is_none(), "a callback ran before its call returned");
    turn_until(lp, || slot.borrow().is_some());
    slot.take().unwrap()
}

fn turn_until(lp: &mut Loop, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !done() {
        assert!(Instant::now() < deadline, "nothing happened in time");
        lp.turn(Some(Duration::from_millis(20))).unwrap();
    }
}

fn assert_accepted(lp: &mut Loop, server: &Server, count: usize) {
    turn_until(lp, || server.accepted() >= count);
    turn_for(lp, Duration::from_millis(50));
    assert_eq!(server.accepted(), count);
}

fn turn_for(lp: &mut Loop, span: Duration) {
    let until = Instant::now() + span;
    while Instant::now() < until {
        lp.turn(Some(Duration::from_millis(20))).unwrap();
    }
}

fn get(lp: &mut Loop, pool: &Pool) -> Result<Lease> {
    run(lp, |lp, done| pool.get(lp, done))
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
    turn_until(&mut lp, || order.borrow().len() == 2);
    turn_for(&mut lp, Duration::from_millis(100));
    assert_eq!(*order.borrow(), [0, 1]);
    assert_eq!(pool.held(), 2);
    assert_accepted(&mut lp, &server, 2);
    for served in 3..=4 {
        let lease = leases.borrow_mut().remove(0);
        lease.release(&mut lp);
        turn_until(&mut lp, || order.borrow().len() == served);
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
    turn_until(&mut lp, || server.closed() == 1);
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
    turn_until(&mut lp, || server.accepted() == 1);
    server.hang_up();
    let deadline = Instant::now() + LIMIT;
    while dead.is_open(&lp) {
        assert!(Instant::now() < deadline, "the hang-up was not seen in time");
        lp.turn(Some(Duration::from_millis(20))).unwrap();
    }
    let next: Rc<RefCell<Option<Result<Lease>>>> = Rc::default();
    let put = Rc::clone(&next);
    pool.get(&mut lp, move |_, lease| *put.borrow_mut() = Some(lease));
    lease.release(&mut lp);
    turn_until(&mut lp, || next.borrow().is_some());
    let lease = next.take().unwrap().unwrap();
    assert_ne!(lease.ldap(), dead);
    assert!(lease.ldap().is_open(&lp));
    assert_accepted(&mut lp, &server, 2);
    lease.release(&mut lp);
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
    turn_until(&mut lp, || server.closed() == 1);
    lease.release(&mut lp);
}

#[test]
fn a_connect_waits_for_a_place_on_the_loop() {
    let Some(mut lp) = new_loop(1) else { return };
    let server = Server::start();
    let first: Ldap = run(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
    })
    .unwrap();
    let second: Rc<RefCell<Option<Result<Ldap>>>> = Rc::default();
    let put = Rc::clone(&second);
    Ldap::connect(
        &mut lp,
        &Resolver::new(Vec::new()),
        &server.url,
        None,
        move |_, up| {
            *put.borrow_mut() = Some(up);
        },
    );
    turn_for(&mut lp, Duration::from_millis(200));
    assert!(second.borrow().is_none());
    first.close(&mut lp);
    turn_until(&mut lp, || second.borrow().is_some());
    let second = second.take().unwrap().unwrap();
    assert!(second.is_open(&lp));
    second.close(&mut lp);
}

#[test]
fn connects_that_wait_go_in_order() {
    let Some(mut lp) = new_loop(1) else { return };
    let server = Server::start();
    let first: Ldap = run(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
    })
    .unwrap();
    let up: Rc<RefCell<Vec<(usize, Ldap)>>> = Rc::default();
    for connect in [1, 2] {
        let up = Rc::clone(&up);
        Ldap::connect(
            &mut lp,
            &Resolver::new(Vec::new()),
            &server.url,
            None,
            move |_, ldap| {
                up.borrow_mut().push((connect, ldap.unwrap()));
            },
        );
    }
    turn_for(&mut lp, Duration::from_millis(100));
    first.close(&mut lp);
    turn_until(&mut lp, || up.borrow().len() == 1);
    assert_eq!(up.borrow()[0].0, 1);
    let second = up.borrow()[0].1;
    second.close(&mut lp);
    turn_until(&mut lp, || up.borrow().len() == 2);
    assert_eq!(up.borrow()[1].0, 2);
    let third = up.borrow()[1].1;
    third.close(&mut lp);
}

#[test]
fn a_connect_waits_no_longer_than_its_timeout() {
    let Some(mut lp) = new_loop(1) else { return };
    let server = Server::start();
    let first: Ldap = run(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
    })
    .unwrap();
    let up: Result<Ldap> = run(&mut lp, |lp, done| {
        let ldap = Ldap::connect(lp, &Resolver::new(Vec::new()), &server.url, None, done);
        ldap.set_timeout(lp, Some(Duration::from_millis(200))).unwrap();
    });
    assert!(
        matches!(&up, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut),
        "{up:?}"
    );
    first.close(&mut lp);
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
    let up: Result<Ldap> = run(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &other.url, None, done);
    });
    let ldap = up.unwrap();
    assert_eq!((pool.idle(), pool.held()), (1, 1));
    turn_until(&mut lp, || one.closed() == 1);
    assert!(one.endings.lock().unwrap()[0].ends_with(&UNBIND_END));
    ldap.close(&mut lp);
}
