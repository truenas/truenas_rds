// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::cell::RefCell;
use std::time::Instant;

use crate::entry::{Grp, Passwd};

pub(crate) struct Listing<T> {
    pub(crate) entries: Vec<T>,
    pub(crate) at: usize,
    pub(crate) after: Option<String>,
}

impl<T> Default for Listing<T> {
    fn default() -> Listing<T> {
        Listing {
            entries: Vec::new(),
            at: 0,
            after: Some(String::new()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Name(Vec<u8>),
    Gid(u32),
}

pub(crate) struct Kept {
    pub(crate) asked: Asked,
    pub(crate) since: Instant,
    pub(crate) group: Grp,
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) users: Listing<Passwd>,
    pub(crate) groups: Listing<Grp>,
    pub(crate) kept: Option<Kept>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

pub(crate) fn with<T>(run: impl FnOnce(&mut State) -> T) -> Option<T> {
    STATE
        .try_with(|state| state.try_borrow_mut().ok().map(|mut state| run(&mut state)))
        .ok()
        .flatten()
}
