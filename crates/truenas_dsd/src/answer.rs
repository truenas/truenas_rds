// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::mem;
use std::rc::Rc;

use truenas_ros::net::server::Deferred;

#[derive(Debug)]
enum Slot {
    Open,
    Given(Vec<u8>),
    Deferred(Deferred),
}

#[derive(Debug)]
pub struct Answer(Rc<RefCell<Slot>>);

#[derive(Debug)]
pub struct Pending(Rc<RefCell<Slot>>);

pub fn awaited() -> (Answer, Pending) {
    let slot = Rc::new(RefCell::new(Slot::Open));
    (Answer(Rc::clone(&slot)), Pending(slot))
}

impl Answer {
    pub fn put(self, bytes: Vec<u8>) {
        let held = mem::replace(&mut *self.0.borrow_mut(), Slot::Open);
        match held {
            Slot::Deferred(deferred) => deferred.reply(bytes),
            Slot::Open | Slot::Given(_) => *self.0.borrow_mut() = Slot::Given(bytes),
        }
    }
}

impl Pending {
    pub fn given(&self) -> Option<Vec<u8>> {
        match mem::replace(&mut *self.0.borrow_mut(), Slot::Open) {
            Slot::Given(bytes) => Some(bytes),
            Slot::Open | Slot::Deferred(_) => None,
        }
    }

    pub fn defer(self, deferred: Deferred) {
        *self.0.borrow_mut() = Slot::Deferred(deferred);
    }
}
