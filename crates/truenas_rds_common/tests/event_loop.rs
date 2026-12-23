// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The calls of `event_loop` on a loop of io_uring.

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use truenas_rds_common::event_loop::{Loop, Options, later, new_loop, random};

fn a_loop() -> Option<Loop> {
    match new_loop(&Options::default()) {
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
