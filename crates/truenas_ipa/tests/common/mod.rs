// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use truenas_ldap::client::{self, Loop, Options};

pub type Answer<T> = Box<dyn FnOnce(&mut Loop, T)>;

pub fn new_loop() -> Option<Loop> {
    match client::new_loop(&Options::default()) {
        Ok(lp) => Some(lp),
        Err(truenas_ldap::Error::Io(err))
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
                std::env::var_os("TRUENAS_LDAP_REQUIRE_IO_URING").is_none_or(|gate| gate != "1"),
                "io_uring is unavailable: {err}"
            );
            eprintln!("skipped: io_uring is unavailable: {err}");
            None
        }
        Err(err) => panic!("the loop: {err}"),
    }
}

pub fn wait<T: 'static>(lp: &mut Loop, start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    let slot: Rc<RefCell<Option<T>>> = Rc::default();
    let put = Rc::clone(&slot);
    start(lp, Box::new(move |_, value| *put.borrow_mut() = Some(value)));
    assert!(slot.borrow().is_none(), "a callback ran before its call returned");
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut wait = Duration::ZERO;
    while slot.borrow().is_none() {
        assert!(Instant::now() < deadline, "no answer within two minutes");
        lp.turn(Some(wait)).unwrap();
        wait = Duration::from_millis(100);
    }
    slot.take().unwrap()
}
