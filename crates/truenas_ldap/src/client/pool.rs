// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [`Pool`]: connections to one directory that requests share.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};
use truenas_rds_common::event_loop::{later, set_evictor};

use truenas_ros::net::client::{LoopHandle, TimerId};

use super::{Framer, Frames, Ldap, Loop};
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

type Handle = LoopHandle<Framer, Frames>;

/// Connections to one directory that requests share, at most a size of them at once.
///
/// A pool opens a connection through the function that it was made with, which connects and binds as the
/// directory requires, so every connection is ready for requests when it is lent. A request is given an idle
/// connection, the one given back last, or a new one while the pool holds fewer than its size, or else the
/// next one given back, after the requests that asked before it. A connection that stays idle is unbound.
///
/// The pools of a loop share its connections. A loop that a pool has taken a request on has [`evict`] as its
/// evictor, so a connect of any client of the loop that finds the loop's connections all in use unbinds the
/// connection that has been idle longest in any of them, and waits for its place.
///
/// Once its last handle is dropped, a pool closes at the loop's next turn, as [`Pool::close`] closes it.
#[derive(Clone)]
pub struct Pool(Rc<Owner>);

struct Owner(Rc<RefCell<Shared>>);

impl Drop for Owner {
    fn drop(&mut self) {
        let Ok(shared) = self.0.try_borrow() else {
            return;
        };
        if let Some(handle) = &shared.handle {
            let id = shared.id;
            let _ = handle.submit(move |lp| dropped(lp, id));
        }
    }
}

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
    id: u64,
    handle: Option<Handle>,
    closed: bool,
}

struct Idle {
    ldap: Ldap,
    binds: u64,
    since: Instant,
    timer: TimerId,
}

struct Waiter {
    id: u64,
    done: Lent,
    timer: Option<TimerId>,
}

/// A connection that a [`Pool`] lends, which goes back with [`Lease::release`]. A lease that is dropped
/// without a release has its connection closed at the loop's next turn, which gives its place back.
#[must_use = "a lease that is not released closes its connection"]
pub struct Lease {
    ldap: Ldap,
    binds: u64,
    pool: Rc<RefCell<Shared>>,
    abandoned: Rc<RefCell<Vec<Ldap>>>,
    id: u64,
    handle: Option<Handle>,
    released: bool,
}

impl Pool {
    /// A pool of at most `size` connections, at least one, each opened by `open`. `open` connects and binds,
    /// and runs its callback with the connection ready for requests, or with why it is not.
    pub fn new(size: usize, open: impl FnMut(&mut Loop, Opened) + 'static) -> Pool {
        Pool(Rc::new(Owner(Rc::new(RefCell::new(Shared {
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
            id: 0,
            handle: None,
            closed: false,
        })))))
    }

    fn shared(&self) -> &Rc<RefCell<Shared>> {
        &self.0.0
    }

    /// Set how long a connection stays idle before it is unbound. It applies to connections given back
    /// after this call.
    pub fn set_idle_close(&self, idle: Duration) {
        self.shared().borrow_mut().idle_close = idle;
    }

    /// Set how long a request waits for a connection, with no bound for `None`. It applies to requests made
    /// after this call.
    pub fn set_wait(&self, wait: Option<Duration>) {
        self.shared().borrow_mut().wait = wait;
    }

    /// How many connections the pool holds: lent, idle or opening.
    pub fn held(&self) -> usize {
        self.shared().borrow().held
    }

    /// How many connections wait for a request.
    pub fn idle(&self) -> usize {
        self.shared().borrow().idle.len()
    }

    /// Run `done` with a lease of a connection once one is free, in a later pass of the loop. A request that
    /// waits longer than the pool's wait fails with an [`Error::Io`] of `TimedOut`, and the failure to open
    /// a connection fails the request that has waited longest.
    pub fn get(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<Lease>) + 'static) {
        let pool = self.shared();
        register(lp, pool);
        reap(lp, pool);
        let done: Lent = Box::new(done);
        if pool.borrow().closed {
            return later(lp, done, Err(Error::State("the pool was closed")));
        }
        let (id, wait) = {
            let mut held = pool.borrow_mut();
            held.next_waiter += 1;
            (held.next_waiter, held.wait)
        };
        let timer = wait.map(|wait| {
            let pool = Rc::downgrade(pool);
            lp.timer(wait, move |lp| expire(lp, &pool, id))
        });
        pool.borrow_mut().waiters.push_back(Waiter { id, done, timer });
        serve(lp, pool);
    }

    /// Unbind the idle connections, fail the requests that wait, and unbind each lent connection when it is
    /// given back. A closed pool takes no more requests.
    pub fn close(&self, lp: &mut Loop) {
        close(lp, self.shared());
    }
}

fn close(lp: &mut Loop, pool: &Rc<RefCell<Shared>>) {
    reap(lp, pool);
    let (idle, waiters) = {
        let mut held = pool.borrow_mut();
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

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let held = self.shared().borrow();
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
    /// connection that is no longer open, or on which a bind began after the pool's function opened it, is
    /// let go, so the next lessee has the identity that the function bound, and its place goes to a new one
    /// where a request waits.
    pub fn release(mut self, lp: &mut Loop) {
        self.released = true;
        let (ldap, binds, pool) = (self.ldap, self.binds, Rc::clone(&self.pool));
        reap(lp, &pool);
        let closed = pool.borrow().closed;
        let rebound = super::ldap::binds(lp, ldap) != Some(binds);
        if closed || rebound || !ldap.is_open(lp) {
            if ldap.is_open(lp) {
                ldap.unbind(lp);
            } else {
                ldap.close(lp);
            }
            pool.borrow_mut().held -= 1;
        } else {
            let waiter = pool.borrow_mut().waiters.pop_front();
            match waiter {
                Some(waiter) => lend(lp, &pool, waiter, ldap, binds),
                None => make_idle(lp, &pool, ldap, binds),
            }
        }
        serve(lp, &pool);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.abandoned.borrow_mut().push(self.ldap);
        if let Some(handle) = &self.handle {
            let (id, ldap) = (self.id, self.ldap);
            let _ = handle.submit(move |lp| abandoned(lp, id, ldap));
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
                    Some(waiter) => lend(lp, pool, waiter, idle.ldap, idle.binds),
                    None => make_idle(lp, pool, idle.ldap, idle.binds),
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
            let binds = super::ldap::binds(lp, ldap).unwrap_or_default();
            let waiter = pool.borrow_mut().waiters.pop_front();
            match waiter {
                Some(waiter) => lend(lp, &pool, waiter, ldap, binds),
                None => make_idle(lp, &pool, ldap, binds),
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

fn lend(lp: &mut Loop, pool: &Rc<RefCell<Shared>>, waiter: Waiter, ldap: Ldap, binds: u64) {
    if let Some(timer) = waiter.timer {
        lp.cancel_timer(timer);
    }
    let (abandoned, id, handle) = {
        let shared = pool.borrow();
        (Rc::clone(&shared.abandoned), shared.id, shared.handle.clone())
    };
    let lease = Lease {
        ldap,
        binds,
        pool: Rc::clone(pool),
        abandoned,
        id,
        handle,
        released: false,
    };
    later(lp, waiter.done, Ok(lease));
}

fn make_idle(lp: &mut Loop, pool: &Rc<RefCell<Shared>>, ldap: Ldap, binds: u64) {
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
        binds,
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

#[derive(Default)]
struct Pools {
    live: HashMap<u64, Rc<RefCell<Shared>>>,
    next: u64,
    evicting: Option<Ldap>,
}

fn register(lp: &mut Loop, pool: &Rc<RefCell<Shared>>) {
    if pool.borrow().handle.is_some() {
        return;
    }
    if lp.local::<Pools>().is_none() {
        lp.insert_local(Pools::default());
        set_evictor(lp, evict);
    }
    let handle = lp.handle();
    let Some(pools) = lp.local_mut::<Pools>() else {
        return;
    };
    let id = pools.next;
    pools.next += 1;
    pools.live.insert(id, Rc::clone(pool));
    let mut shared = pool.borrow_mut();
    shared.id = id;
    shared.handle = Some(handle);
}

fn registered(lp: &Loop, id: u64) -> Option<Rc<RefCell<Shared>>> {
    lp.local::<Pools>()?.live.get(&id).cloned()
}

fn dropped(lp: &mut Loop, id: u64) {
    let Some(pool) = lp.local_mut::<Pools>().and_then(|pools| pools.live.remove(&id)) else {
        return;
    };
    close(lp, &pool);
}

fn abandoned(lp: &mut Loop, id: u64, ldap: Ldap) {
    match registered(lp, id) {
        Some(pool) => {
            reap(lp, &pool);
            serve(lp, &pool);
        }
        None => ldap.close(lp),
    }
}

/// Unbind the connection that has been idle longest in any pool of `lp`, which frees its place on the loop
/// for a connect that found every place in use, and give whether a place is being freed. While a connection
/// that an earlier call let go is still closing, its place is the one being freed and no other is let go. An
/// idle connection that is no longer open leaves its pool on the way, and it is the place being freed only
/// while it is still closing. A pool sets it as the evictor of its loop, which every client of the loop asks
/// through [`make_room`](truenas_rds_common::event_loop::make_room).
pub fn evict(lp: &mut Loop) -> bool {
    if let Some(evicting) = lp.local::<Pools>().and_then(|pools| pools.evicting)
        && super::ldap::is_present(lp, evicting)
    {
        return true;
    }
    let pools: Vec<Rc<RefCell<Shared>>> = lp
        .local::<Pools>()
        .map(|pools| pools.live.values().cloned().collect())
        .unwrap_or_default();
    loop {
        let oldest = pools
            .iter()
            .filter_map(|pool| {
                pool.borrow()
                    .idle
                    .front()
                    .map(|idle| (idle.since, Rc::clone(pool)))
            })
            .min_by_key(|(since, _)| *since);
        let Some(idle) = oldest.and_then(|(_, pool)| {
            let idle = pool.borrow_mut().idle.pop_front()?;
            pool.borrow_mut().held -= 1;
            Some(idle)
        }) else {
            return false;
        };
        lp.cancel_timer(idle.timer);
        let open = idle.ldap.is_open(lp);
        if open {
            idle.ldap.unbind(lp);
        } else {
            idle.ldap.close(lp);
        }
        if open || super::ldap::is_present(lp, idle.ldap) {
            if let Some(pools) = lp.local_mut::<Pools>() {
                pools.evicting = Some(idle.ldap);
            }
            return true;
        }
    }
}
