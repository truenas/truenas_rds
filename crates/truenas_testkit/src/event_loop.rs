// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Loops of `truenas_rds_common` for the tests of the clients that run on them.

use std::cell::RefCell;
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::rc::Rc;
use std::time::{Duration, Instant};

use truenas_rds_common::event_loop::{self, ClientConfig, Framer, Frames, Loop, Options, frames, tcp};
use truenas_ros::net::{ConnId, ConnectOpts, Framing};

const LIMIT: Duration = Duration::from_secs(120);

const TURN: Duration = Duration::from_millis(20);

/// The callback that [`wait`] hands to the call that it starts.
pub type Answer<T> = Box<dyn FnOnce(&mut Loop, T)>;

/// A loop as `event_loop::new_loop` makes one, or `None` where io_uring is unavailable, after the calling
/// test is printed as [`skipped`](crate::skipped). `TRUENAS_REQUIRE_IO_URING=1` turns that into a failure.
pub fn new_loop() -> Option<Loop> {
    new_loop_with(&Options::default())
}

/// A loop as `event_loop::new_loop` makes one with `options`, or `None` as [`new_loop`] gives it.
pub fn new_loop_with(options: &Options) -> Option<Loop> {
    available(event_loop::new_loop(options))
}

/// A loop whose client is configured as `config`, or `None` as [`new_loop`] gives it.
pub fn new_loop_configured(config: ClientConfig) -> Option<Loop> {
    available(Loop::new(config, frames as Frames).map_err(io::Error::from))
}

fn available(made: io::Result<Loop>) -> Option<Loop> {
    match made {
        Ok(lp) => Some(lp),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EPERM | libc::EACCES | libc::ENOMEM)
            ) =>
        {
            assert!(
                std::env::var_os("TRUENAS_REQUIRE_IO_URING").is_none_or(|gate| gate != "1"),
                "io_uring is unavailable: {err}"
            );
            crate::skipped(&format!("io_uring is unavailable: {err}"));
            None
        }
        Err(err) => panic!("the loop: {err}"),
    }
}

/// Start a call with `start`, which hands the call an [`Answer`], and turn `lp` until the answer comes. The
/// answer must not come before the call returns, and it must come within two minutes.
pub fn wait<T: 'static>(lp: &mut Loop, start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    wait_within(lp, LIMIT, start)
}

/// [`wait`] for an answer that must come within `limit`.
pub fn wait_within<T: 'static>(
    lp: &mut Loop,
    limit: Duration,
    start: impl FnOnce(&mut Loop, Answer<T>),
) -> T {
    let slot: Rc<RefCell<Option<T>>> = Rc::default();
    let put = Rc::clone(&slot);
    start(lp, Box::new(move |_, value| *put.borrow_mut() = Some(value)));
    assert!(slot.borrow().is_none(), "a callback ran before its call returned");
    turn_until(lp, limit, || slot.borrow().is_some());
    slot.take().expect("the answer")
}

/// Turn `lp` until `done` holds, which must happen within `limit`.
pub fn turn_until(lp: &mut Loop, limit: Duration, mut done: impl FnMut() -> bool) {
    turn_until_with(lp, limit, |_| done());
}

/// Turn `lp` until `done` holds of it, which must happen within `limit`.
pub fn turn_until_with(lp: &mut Loop, limit: Duration, mut done: impl FnMut(&Loop) -> bool) {
    let deadline = Instant::now() + limit;
    while !done(lp) {
        assert!(Instant::now() < deadline, "nothing happened within {limit:?}");
        lp.turn(Some(TURN)).expect("a turn of the loop");
    }
}

/// Turn `lp` for `span`, whatever its connections do meanwhile.
pub fn turn_for(lp: &mut Loop, span: Duration) {
    let until = Instant::now() + span;
    while Instant::now() < until {
        lp.turn(Some(TURN)).expect("a turn of the loop");
    }
}

/// A loop of one place, which a connection to the listener given with it holds, or `None` as [`new_loop`]
/// gives it. The connection stays open while the listener is held, since the listener never accepts it.
pub fn held_loop() -> Option<(Loop, ConnId, TcpListener)> {
    let mut options = Options::default();
    options.connections = 1;
    let mut lp = new_loop_with(&options)?;
    let holder = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener");
    let at = holder.local_addr().expect("the listener's address");
    let held = wait(&mut lp, |lp, done| {
        let framer: Framer = Box::new(|_| Framing::More);
        lp.connect(tcp(at), ConnectOpts::default(), framer, done)
            .expect("a connect");
    });
    Some((lp, held.expect("the held connection"), holder))
}

type Free = Box<dyn FnOnce(&mut Loop)>;

struct SecondAsk {
    asked: u32,
    free: Option<Free>,
}

/// Set an evictor on `lp` that frees no place when it is first asked and runs `free` when it is asked again,
/// so that only a client that asks at each wait for a place has one freed.
pub fn free_on_second_ask(lp: &mut Loop, free: impl FnOnce(&mut Loop) + 'static) {
    lp.insert_local(SecondAsk {
        asked: 0,
        free: Some(Box::new(free)),
    });
    event_loop::set_evictor(lp, second_ask);
}

/// Whether the evictor of [`free_on_second_ask`] has run its `free`.
pub fn freed(lp: &Loop) -> bool {
    lp.local::<SecondAsk>().is_some_and(|ask| ask.free.is_none())
}

fn second_ask(lp: &mut Loop) -> bool {
    let free = {
        let Some(ask) = lp.local_mut::<SecondAsk>() else {
            return false;
        };
        ask.asked += 1;
        if ask.asked < 2 {
            return false;
        }
        ask.free.take()
    };
    let Some(free) = free else {
        return false;
    };
    free(lp);
    true
}
