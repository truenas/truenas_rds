// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [`Pool`]: connections to one directory that requests share.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use truenas_ros::net::client::TimerId;

use super::{Ldap, Loop};
use crate::{Error, Result};

/// How many connections a pool holds at most, unless it is made with another size.
pub const POOL_SIZE: usize = 10;

/// How long a connection stays idle before it is unbound, unless the pool is set otherwise. It is well under
/// the 900 seconds of Active Directory's MaxConnIdleTime, after which a DC drops the connection itself.
pub const IDLE_CLOSE: Duration = Duration::from_secs(300);

/// How long a request waits for a connection, unless the pool is set otherwise.
pub const WAIT: Duration = Duration::from_secs(30);

/// The callback of an opening of a connection.
pub type Opened = Box<dyn FnOnce(&mut Loop, Result<Ldap>)>;

type Opener = Box<dyn FnMut(&mut Loop, Opened)>;

type Lent = Box<dyn FnOnce(&mut Loop, Result<Lease>)>;

/// Connections to one directory that requests share, at most a size of them at once.
///
/// A pool opens a connection through the function that it was made with, which connects and binds as the
/// directory requires, so every connection is ready for requests when it is lent. A request is given an idle
/// connection, the one given back last, or a new one while the pool holds fewer than its size, or else the
/// next one given back, after the requests that asked before it. A connection that stays idle is unbound.
///
/// The pools of a loop share its connections. A connect that finds the loop's connections all in use unbinds
/// the connection that has been idle longest in any of them, and waits for its place.
#[derive(Clone)]
pub struct Pool(Rc<RefCell<Shared>>);

struct Shared {
    open: Option<Opener>,
    size: usize,
    idle_close: Duration,
    wait: Option<Duration>,
    idle: VecDeque<Idle>,
    held: usize,
    opening: usize,
    waiters: VecDeque<Waiter>,
    next_waiter: u64,
    abandoned: Rc<RefCell<Vec<Ldap>>>,
    registered: bool,
    closed: bool,
}

struct Idle {
    ldap: Ldap,
    since: Instant,
    timer: TimerId,
}

struct Waiter {
    id: u64,
    done: Lent,
    timer: Option<TimerId>,
}

/// A connection that a [`Pool`] lends, which goes back with [`Lease::release`]. A lease that is dropped
/// without a release has its connection closed at the pool's next call, which gives its place back.
#[must_use = "a lease that is not released closes its connection"]
pub struct Lease {
    ldap: Ldap,
    pool: Rc<RefCell<Shared>>,
    abandoned: Rc<RefCell<Vec<Ldap>>>,
    released: bool,
}

impl Pool {
    /// A pool of at most `size` connections, at least one, each opened by `open`. `open` connects and binds,
    /// and runs its callback with the connection ready for requests, or with why it is not.
    pub fn new(size: usize, open: impl FnMut(&mut Loop, Opened) + 'static) -> Pool {
        Pool(Rc::new(RefCell::new(Shared {
            open: Some(Box::new(open)),
            size: size.max(1),
            idle_close: IDLE_CLOSE,
            wait: Some(WAIT),
            idle: VecDeque::new(),
            held: 0,
            opening: 0,
            waiters: VecDeque::new(),
            next_waiter: 0,
            abandoned: Rc::default(),
            registered: false,
            closed: false,
        })))
    }

    /// Set how long a connection stays idle before it is unbound. It applies to connections given back
    /// after this call.
    pub fn set_idle_close(&self, idle: Duration) {
        self.0.borrow_mut().idle_close = idle;
    }

    /// Set how long a request waits for a connection, with no bound for `None`. It applies to requests made
    /// after this call.
    pub fn set_wait(&self, wait: Option<Duration>) {
        self.0.borrow_mut().wait = wait;
    }

    /// How many connections the pool holds: lent, idle or opening.
    pub fn held(&self) -> usize {
        self.0.borrow().held
    }

    /// How many connections wait for a request.
    pub fn idle(&self) -> usize {
        self.0.borrow().idle.len()
    }

    /// Run `done` with a lease of a connection once one is free, in a later pass of the loop. A request that
    /// waits longer than the pool's wait fails with an [`Error::Io`] of `TimedOut`, and the failure to open
    /// a connection fails the request that has waited longest.
    pub fn get(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<Lease>) + 'static) {
        register(lp, &self.0);
        reap(lp, &self.0);
        let done: Lent = Box::new(done);
        if self.0.borrow().closed {
            return later(lp, done, Err(Error::State("the pool was closed")));
        }
        let (id, wait) = {
            let mut held = self.0.borrow_mut();
            held.next_waiter += 1;
            (held.next_waiter, held.wait)
        };
        let timer = wait.map(|wait| {
            let pool = Rc::downgrade(&self.0);
            lp.timer(wait, move |lp| expire(lp, &pool, id))
        });
        self.0.borrow_mut().waiters.push_back(Waiter { id, done, timer });
        serve(lp, &self.0);
    }

    /// Unbind the idle connections, fail the requests that wait, and unbind each lent connection when it is
    /// given back. A closed pool takes no more requests.
    pub fn close(&self, lp: &mut Loop) {
        reap(lp, &self.0);
        let (idle, waiters) = {
            let mut held = self.0.borrow_mut();
            held.closed = true;
            let idle = std::mem::take(&mut held.idle);
            held.held -= idle.len();
            (idle, std::mem::take(&mut held.waiters))
        };
        for idle in idle {
            lp.cancel_timer(idle.timer);
            idle.ldap.unbind(lp);
        }
        for waiter in waiters {
            if let Some(timer) = waiter.timer {
                lp.cancel_timer(timer);
            }
            later(lp, waiter.done, Err(Error::State("the pool was closed")));
        }
    }
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.0.borrow();
        f.debug_struct("Pool")
            .field("size", &held.size)
            .field("held", &held.held)
            .field("idle", &held.idle.len())
            .field("waiting", &held.waiters.len())
            .finish()
    }
}

impl Lease {
    /// The connection.
    pub fn ldap(&self) -> Ldap {
        self.ldap
    }

    /// Give the connection back. It goes to the request that has waited longest, or waits for the next. A
    /// connection that is no longer open is closed, and its place goes to a new one where a request waits.
    pub fn release(mut self, lp: &mut Loop) {
        self.released = true;
        let (ldap, pool) = (self.ldap, Rc::clone(&self.pool));
        reap(lp, &pool);
        let closed = pool.borrow().closed;
        if closed || !ldap.is_open(lp) {
            if closed {
                ldap.unbind(lp);
            } else {
                ldap.close(lp);
            }
            pool.borrow_mut().held -= 1;
        } else {
            let waiter = pool.borrow_mut().waiters.pop_front();
            match waiter {
                Some(waiter) => lend(lp, &pool, waiter, ldap),
                None => make_idle(lp, &pool, ldap),
            }
        }
        serve(lp, &pool);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.released {
            self.abandoned.borrow_mut().push(self.ldap);
        }
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease").field("ldap", &self.ldap).finish()
    }
}

enum Serve {
    Lend(Idle),
    Open,
}

fn serve(lp: &mut Loop, pool: &Rc<RefCell<Shared>>) {
    loop {
        let next = {
            let mut held = pool.borrow_mut();
            if held.waiters.is_empty() {
                return;
            }
            if let Some(idle) = held.idle.pop_back() {
                Serve::Lend(idle)
            } else if held.waiters.len() > held.opening && held.held < held.size && held.open.is_some() {
                held.held += 1;
                held.opening += 1;
                Serve::Open
            } else {
                return;
            }
        };
        match next {
            Serve::Lend(idle) => {
                lp.cancel_timer(idle.timer);
                if !idle.ldap.is_open(lp) {
                    idle.ldap.close(lp);
                    pool.borrow_mut().held -= 1;
                    continue;
                }
                let waiter = pool.borrow_mut().waiters.pop_front();
                match waiter {
                    Some(waiter) => lend(lp, pool, waiter, idle.ldap),
                    None => make_idle(lp, pool, idle.ldap),
                }
            }
            Serve::Open => open(lp, pool),
        }
    }
}

fn open(lp: &mut Loop, pool: &Rc<RefCell<Shared>>) {
    let Some(mut opener) = pool.borrow_mut().open.take() else {
        return;
    };
    let weak = Rc::downgrade(pool);
    opener(lp, Box::new(move |lp, opened| opened_one(lp, &weak, opened)));
    pool.borrow_mut().open = Some(opener);
}

fn opened_one(lp: &mut Loop, pool: &Weak<RefCell<Shared>>, opened: Result<Ldap>) {
    let Some(pool) = pool.upgrade() else {
        if let Ok(ldap) = opened {
            ldap.unbind(lp);
        }
        return;
    };
    pool.borrow_mut().opening -= 1;
    match opened {
        Ok(ldap) if pool.borrow().closed => {
            ldap.unbind(lp);
            pool.borrow_mut().held -= 1;
        }
        Ok(ldap) => {
            let waiter = pool.borrow_mut().waiters.pop_front();
            match waiter {
                Some(waiter) => lend(lp, &pool, waiter, ldap),
                None => make_idle(lp, &pool, ldap),
            }
        }
        Err(error) => {
            let waiter = {
                let mut held = pool.borrow_mut();
                held.held -= 1;
                held.waiters.pop_front()
            };
            if let Some(waiter) = waiter {
                if let Some(timer) = waiter.timer {
                    lp.cancel_timer(timer);
                }
                later(lp, waiter.done, Err(error));
            }
        }
    }
    serve(lp, &pool);
}

fn lend(lp: &mut Loop, pool: &Rc<RefCell<Shared>>, waiter: Waiter, ldap: Ldap) {
    if let Some(timer) = waiter.timer {
        lp.cancel_timer(timer);
    }
    let lease = Lease {
        ldap,
        pool: Rc::clone(pool),
        abandoned: Rc::clone(&pool.borrow().abandoned),
        released: false,
    };
    later(lp, waiter.done, Ok(lease));
}

fn make_idle(lp: &mut Loop, pool: &Rc<RefCell<Shared>>, ldap: Ldap) {
    let weak = Rc::downgrade(pool);
    let idle_close = pool.borrow().idle_close;
    let timer = lp.timer(idle_close, move |lp| {
        if let Some(pool) = weak.upgrade() {
            let idle = {
                let mut held = pool.borrow_mut();
                let at = held.idle.iter().position(|idle| idle.ldap == ldap);
                at.and_then(|at| held.idle.remove(at))
            };
            if idle.is_some() {
                ldap.unbind(lp);
                pool.borrow_mut().held -= 1;
            }
        }
    });
    pool.borrow_mut().idle.push_back(Idle {
        ldap,
        since: Instant::now(),
        timer,
    });
}

fn expire(lp: &mut Loop, pool: &Weak<RefCell<Shared>>, id: u64) {
    let Some(pool) = pool.upgrade() else {
        return;
    };
    let waiter = {
        let mut held = pool.borrow_mut();
        let at = held.waiters.iter().position(|waiter| waiter.id == id);
        at.and_then(|at| held.waiters.remove(at))
    };
    if let Some(waiter) = waiter {
        (waiter.done)(lp, Err(Error::Io(io::Error::from(io::ErrorKind::TimedOut))));
    }
}

fn reap(lp: &mut Loop, pool: &Rc<RefCell<Shared>>) {
    let abandoned = std::mem::take(&mut *pool.borrow().abandoned.borrow_mut());
    for ldap in abandoned {
        ldap.close(lp);
        pool.borrow_mut().held -= 1;
    }
}

fn later(lp: &mut Loop, done: Lent, outcome: Result<Lease>) {
    lp.timer(Duration::ZERO, move |lp| done(lp, outcome));
}

#[derive(Default)]
struct Pools(Vec<Weak<RefCell<Shared>>>);

fn register(lp: &mut Loop, pool: &Rc<RefCell<Shared>>) {
    if std::mem::replace(&mut pool.borrow_mut().registered, true) {
        return;
    }
    if lp.local::<Pools>().is_none() {
        lp.insert_local(Pools::default());
    }
    if let Some(pools) = lp.local_mut::<Pools>() {
        pools.0.retain(|pool| pool.strong_count() > 0);
        pools.0.push(Rc::downgrade(pool));
    }
}

pub(crate) fn evict(lp: &mut Loop) -> bool {
    let pools: Vec<Rc<RefCell<Shared>>> = lp
        .local::<Pools>()
        .map(|pools| pools.0.iter().filter_map(Weak::upgrade).collect())
        .unwrap_or_default();
    let oldest = pools
        .iter()
        .filter_map(|pool| {
            pool.borrow()
                .idle
                .front()
                .map(|idle| (idle.since, Rc::clone(pool)))
        })
        .min_by_key(|(since, _)| *since);
    let Some((_, pool)) = oldest else {
        return false;
    };
    let idle = pool.borrow_mut().idle.pop_front();
    if let Some(idle) = idle {
        lp.cancel_timer(idle.timer);
        idle.ldap.unbind(lp);
        pool.borrow_mut().held -= 1;
    }
    true
}
