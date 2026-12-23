// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Loops of `truenas_rds_common` for the tests of the clients that run on them.

use std::cell::RefCell;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use truenas_rds_common::event_loop::{self, ClientConfig, Frames, Loop, Options, frames};

const LIMIT: Duration = Duration::from_secs(120);

const TURN: Duration = Duration::from_millis(20);

/// The callback that [`wait`] hands to the call that it starts.
pub type Answer<T> = Box<dyn FnOnce(&mut Loop, T)>;

/// A loop as `event_loop::new_loop` makes one, or `None` where io_uring is unavailable, which
/// `TRUENAS_REQUIRE_IO_URING=1` turns into a failure.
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
            eprintln!("skipped: io_uring is unavailable: {err}");
            None
        }
        Err(err) => panic!("the loop: {err}"),
    }
}

/// Start a call with `start`, which hands the call an [`Answer`], and turn `lp` until the answer comes. The
/// answer must not come before the call returns, and it must come within two minutes.
pub fn wait<T: 'static>(lp: &mut Loop, start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    let slot: Rc<RefCell<Option<T>>> = Rc::default();
    let put = Rc::clone(&slot);
    start(lp, Box::new(move |_, value| *put.borrow_mut() = Some(value)));
    assert!(slot.borrow().is_none(), "a callback ran before its call returned");
    turn_until(lp, LIMIT, || slot.borrow().is_some());
    slot.take().expect("the answer")
}

/// Turn `lp` until `done` holds, which must happen within `limit`.
pub fn turn_until(lp: &mut Loop, limit: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "nothing happened within {limit:?}");
        lp.turn(Some(TURN)).expect("a turn of the loop");
    }
}
