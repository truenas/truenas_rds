// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The loop of `truenas_ros`'s io_uring client that the clients of the workspace run on.
//!
//! An application runs one [`Loop`] per reactor thread and passes it to each client that it drives. Each
//! connection of a loop brings its own [`Framer`], so one loop carries connections of more than one protocol.
//! [`new_loop`] makes a loop with the settings that every protocol of the workspace needs. Replies are not
//! paired with requests, buffers are burned once used, and a frame may be as long as [`MESSAGE_MAX`]. A
//! client connects through [`dial`], which tries a server's addresses in turn and keeps the dials of every
//! client of the loop that wait for a place in one queue. A loop has one hook for its TLS handshakes, so
//! every client that runs TLS on it registers each connection's handshake through [`on_tls_handshake`]. A
//! loop has one evictor as well, which frees a place for a dial whose connect finds every connection of the
//! loop in use, and which [`dial`] asks through [`make_room`].

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use truenas_ros::Errno;
pub use truenas_ros::net::ClientConfig;
pub use truenas_ros::net::client::LoopOptions;
use truenas_ros::net::client::{ClientLoop, TimerId};
use truenas_ros::net::{ConnId, ConnectOpts, Framing, ServerAddr};

const URANDOM: &str = "/dev/urandom";
const RANDOM_CHUNK: usize = 4096;
const RETRY: Duration = Duration::from_millis(5);

/// The longest frame that a connection of a [`Loop`] takes, with its header.
pub const MESSAGE_MAX: usize = 256 << 20;

/// How one connection of a [`Loop`] delimits the frames that it reads.
pub type Framer = Box<dyn FnMut(&[u8]) -> Framing>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub type Frames = fn(&[u8], &mut Framer) -> Framing;

/// A loop of `truenas_ros`'s io_uring client whose connections each bring their own framer.
pub type Loop = ClientLoop<Framer, Frames>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub fn frames(buf: &[u8], framer: &mut Framer) -> Framing {
    framer(buf)
}

/// How [`new_loop`] makes a loop.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Options {
    /// The most connections open at once.
    pub connections: u32,
    /// The bound on a connect, and on its TLS handshake. `None` leaves both to the kernel and the server.
    pub connect_timeout: Option<Duration>,
    /// Close a connection that receives nothing for this long, even with a response awaited.
    pub idle_timeout: Option<Duration>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            connections: 16,
            connect_timeout: Some(Duration::from_secs(30)),
            idle_timeout: None,
        }
    }
}

/// The configuration of the client under a loop as `options` says, for a host that makes the loop itself.
pub fn config(options: &Options) -> ClientConfig {
    ClientConfig {
        pool_size: options.connections,
        max_reply_bytes: MESSAGE_MAX,
        connect_timeout: options.connect_timeout,
        tls_handshake_timeout: options.connect_timeout,
        idle_timeout: options.idle_timeout,
        match_replies: false,
        scrub_buffers: true,
        ..ClientConfig::default()
    }
}

/// A loop as `options` says, with a ring and a pool of its own. Where io_uring is unavailable this fails with
/// an error whose raw OS error is `ENOSYS`, `EPERM` or `EACCES`, or `ENOMEM` where the ring cannot pin its
/// memory.
pub fn new_loop(options: &Options) -> io::Result<Loop> {
    new_loop_with(options, LoopOptions::default())
}

/// A loop as [`new_loop`] makes one, on the ring and with the pool that `loop_options` gives.
pub fn new_loop_with(options: &Options, loop_options: LoopOptions) -> io::Result<Loop> {
    Loop::with_options(config(options), frames as Frames, loop_options).map_err(io::Error::from)
}

/// What became of the TLS handshake of one connection.
#[derive(Debug)]
pub enum Outcome<T, E> {
    /// The handshake ran on a thread of the loop's pool and gave this. TLS is up where it is `Ok`.
    Ran(Result<T, E>),
    /// The error of kind `WouldBlock` that says that no thread of the loop's pool took the handshake.
    Refused(io::Error),
}

/// The TLS handshake that [`on_tls_handshake`] registered for a connection, through which its outcome comes.
pub struct Handshake<T, E> {
    conn: ConnId,
    outcome: Arc<Mutex<Option<Outcome<T, E>>>>,
}

impl<T, E> std::fmt::Debug for Handshake<T, E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handshake")
            .field("conn", &self.conn)
            .finish_non_exhaustive()
    }
}

impl<T, E> Handshake<T, E> {
    /// The outcome, which is `None` where the handshake did not run or has not ended. Taking it forgets a
    /// handshake that still waits for the connection's socket, so a client takes it once the connection's
    /// connect or its start of TLS has ended.
    pub fn take(self, lp: &mut Loop) -> Option<Outcome<T, E>> {
        forget(lp, self.conn);
        self.outcome.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

trait Settled {
    fn refuse(&self, error: io::Error);
    fn failed(&self) -> bool;
}

impl<T, E> Settled for Mutex<Option<Outcome<T, E>>> {
    fn refuse(&self, error: io::Error) {
        *self.lock().unwrap_or_else(PoisonError::into_inner) = Some(Outcome::Refused(error));
    }

    fn failed(&self) -> bool {
        matches!(
            *self.lock().unwrap_or_else(PoisonError::into_inner),
            Some(Outcome::Ran(Err(_)) | Outcome::Refused(_))
        )
    }
}

struct Registered {
    run: Option<Box<dyn FnOnce(OwnedFd) -> bool + Send>>,
    outcome: Arc<dyn Settled>,
}

type Registry = Rc<RefCell<HashMap<ConnId, Registered>>>;

struct Handshakes(Registry);

fn handshakes(lp: &mut Loop) -> Registry {
    if let Some(found) = lp.local::<Handshakes>() {
        return Rc::clone(&found.0);
    }
    let registry: Registry = Rc::default();
    let hook = Rc::clone(&registry);
    let handle = lp.handle();
    lp.set_tls_handshake(move |socket, context, deferral| {
        let taken = hook
            .borrow_mut()
            .get_mut(&context.conn)
            .and_then(|held| Some((held.run.take()?, Arc::clone(&held.outcome))));
        let Some((run, outcome)) = taken else {
            deferral.reject();
            return;
        };
        let job = move || match run(socket) {
            true => deferral.ready(),
            false => deferral.reject(),
        };
        if handle.run_blocking(job).is_err() {
            outcome.refuse(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no worker thread took the TLS handshake",
            ));
        }
    });
    lp.insert_local(Handshakes(Rc::clone(&registry)));
    registry
}

/// Install the hook through which `lp` runs the handshakes of [`on_tls_handshake`], where it is not yet. A
/// loop has one hook for its handshakes, so every client that runs TLS on a loop goes through it. A connect
/// with TLS needs it before the connect starts, and [`dial`] installs it for one.
pub fn install_tls_handshakes(lp: &mut Loop) {
    handshakes(lp);
}

/// Have the connection `conn` of `lp`, which connects with TLS or starts it, run `run` on its socket on a
/// thread of the loop's pool when the loop hands the socket over. TLS is up where `run` gives `Ok`, and the
/// loop refuses the connection otherwise, as it refuses one for which no handshake waits.
pub fn on_tls_handshake<T: Send + 'static, E: Send + 'static>(
    lp: &mut Loop,
    conn: ConnId,
    run: impl FnOnce(OwnedFd) -> Result<T, E> + Send + 'static,
) -> Handshake<T, E> {
    let outcome: Arc<Mutex<Option<Outcome<T, E>>>> = Arc::default();
    let ran = Arc::clone(&outcome);
    let run = Box::new(move |socket| {
        let result = run(socket);
        let up = result.is_ok();
        *ran.lock().unwrap_or_else(PoisonError::into_inner) = Some(Outcome::Ran(result));
        up
    });
    let held = Registered {
        run: Some(run),
        outcome: Arc::clone(&outcome) as Arc<dyn Settled>,
    };
    handshakes(lp).borrow_mut().insert(conn, held);
    Handshake { conn, outcome }
}

fn forget(lp: &Loop, conn: ConnId) -> bool {
    let Some(found) = lp.local::<Handshakes>() else {
        return false;
    };
    let held = found.0.borrow_mut().remove(&conn);
    held.is_some_and(|held| held.outcome.failed())
}

/// How many handshakes of [`on_tls_handshake`] `lp` keeps. A handshake is kept until its outcome is taken, or
/// until [`dial`] forgets it as the connect that registered it ends.
pub fn tls_handshakes_waiting(lp: &Loop) -> usize {
    lp.local::<Handshakes>().map_or(0, |found| found.0.borrow().len())
}

struct Evictor(fn(&mut Loop) -> bool);

/// Have [`make_room`] ask `evict` to free a place on `lp` and give its answer. A loop has one evictor, so
/// this replaces the one set before.
pub fn set_evictor(lp: &mut Loop, evict: fn(&mut Loop) -> bool) {
    lp.insert_local(Evictor(evict));
}

/// Ask the evictor of `lp` to free a place for a connect that found every connection of the loop in use, and
/// give whether a place is being freed. Where no evictor is set, no place is freed. A client that waits for a
/// place asks each time that its connect finds none, before it tries again, as [`dial`] does.
pub fn make_room(lp: &mut Loop) -> bool {
    let Some(&Evictor(evict)) = lp.local::<Evictor>() else {
        return false;
    };
    evict(lp)
}

/// How long a connect may take where `left` addresses, its own among them, are still to be tried before
/// `deadline`. Each has an equal share of what is left of the time, and no more than the connect timeout of
/// `lp`.
pub fn connect_share(lp: &Loop, deadline: Instant, left: usize) -> Duration {
    share(lp.config().connect_timeout, deadline, left)
}

fn share(own: Option<Duration>, deadline: Instant, left: usize) -> Duration {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let share = remaining / u32::try_from(left).unwrap_or(u32::MAX).max(1);
    own.map_or(share, |own| own.min(share))
}

/// The addresses that [`dial`] connects to, and how.
#[derive(Debug, Default)]
pub struct Dial {
    /// The addresses, which are tried in their order until a connect to one is up.
    pub addresses: VecDeque<ServerAddr>,
    /// The options of each connect.
    pub opts: ConnectOpts,
    /// A deadline for the connects. Each address but the last has an equal share of what is left of it to
    /// connect in, and no more than the connect timeout of `opts`, or of the loop where `opts` sets none. The
    /// last has the whole of that timeout.
    pub deadline: Option<Instant>,
    /// The longest that the dial waits for a place on the loop, counted from the first time that it finds
    /// none. `None` sets no bound.
    pub wait: Option<Duration>,
}

/// A dial of [`dial`], which [`abandon`](Dialing::abandon) ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Dialing(u64);

impl Dialing {
    /// End the dial without running its callback. A connection that its connect in flight makes is closed
    /// once it is up, and the handshake that its hook registered for that connect is forgotten. A dial that
    /// has ended is left as it was.
    pub fn abandon(self, lp: &mut Loop) {
        let call = {
            let dials = dials(lp);
            dials.waiting.remove(&self.0);
            dials.calls.remove(&self.0)
        };
        let Some(call) = call else {
            return;
        };
        if let Some(timer) = call.ending {
            lp.cancel_timer(timer);
        }
        if let Some((conn, _)) = call.connecting {
            forget(lp, conn);
        }
        settle(lp);
    }

    /// Bound the dial's wait for a place by `wait` from here on, as [`Dial::wait`] bounds it.
    pub fn set_wait(self, lp: &mut Loop, wait: Option<Duration>) {
        if let Some(call) = dials(lp).calls.get_mut(&self.0) {
            call.request.wait = wait;
        }
    }
}

type Done = Box<dyn FnOnce(&mut Loop, io::Result<(ConnId, usize)>)>;

type Started = Box<dyn FnMut(&mut Loop, ConnId)>;

struct Call {
    request: Dial,
    count: usize,
    since: Option<Instant>,
    last: Option<io::Error>,
    connecting: Option<(ConnId, usize)>,
    ending: Option<TimerId>,
    framer: Box<dyn FnMut() -> Framer>,
    started: Option<Started>,
    done: Option<Done>,
}

impl Call {
    fn outlasted(&self, now: Instant) -> bool {
        match (self.request.wait, self.since) {
            (Some(wait), Some(since)) => now.saturating_duration_since(since) >= wait,
            _ => false,
        }
    }
}

#[derive(Default)]
struct Dials {
    next: u64,
    calls: HashMap<u64, Call>,
    waiting: BTreeSet<u64>,
    retry: Option<TimerId>,
}

fn dials(lp: &mut Loop) -> &mut Dials {
    if lp.local::<Dials>().is_none() {
        lp.insert_local(Dials::default());
    }
    lp.local_mut::<Dials>()
        .expect("the loop's dials were just inserted")
}

/// Connect to the first of `request`'s addresses that takes a connection, with a framer from `framer` for
/// each connect, and run `done` on a later turn than this call. It runs with the connection and the index of
/// the address that took it among `request`'s addresses, or with the error of the last connect. `started`
/// runs with each connect's id once it starts, so a connect with TLS registers its handshake there through
/// [`on_tls_handshake`]. A connect that fails moves on to the next address, but one whose handshake gave an
/// error or was refused ends the dial.
///
/// A dial waits for a place where its connect finds every connection of the loop in use, and so does one that
/// comes while other dials of the loop wait. The dials of every client of a loop wait in the order that they
/// came. While any waits, the first is tried again every 5 ms, and [`make_room`] is asked when a dial begins
/// to wait and each time that the first finds no place. A wait that outlasts its bound ends the dial with an
/// error of kind `TimedOut`.
pub fn dial(
    lp: &mut Loop,
    request: Dial,
    framer: impl FnMut() -> Framer + 'static,
    started: impl FnMut(&mut Loop, ConnId) + 'static,
    done: impl FnOnce(&mut Loop, io::Result<(ConnId, usize)>) + 'static,
) -> Dialing {
    let tls = request.opts.tls;
    let id = {
        let dials = dials(lp);
        let id = dials.next;
        dials.next += 1;
        let call = Call {
            count: request.addresses.len(),
            request,
            since: None,
            last: None,
            connecting: None,
            ending: None,
            framer: Box::new(framer),
            started: Some(Box::new(started)),
            done: Some(Box::new(done)),
        };
        dials.calls.insert(id, call);
        id
    };
    if tls {
        install_tls_handshakes(lp);
    }
    if behind(lp, id) {
        wait(lp, id);
    } else if let Err(error) = walk(lp, id) {
        let timer = lp.timer(Duration::ZERO, move |lp| end(lp, id, Err(error)));
        if let Some(call) = dials(lp).calls.get_mut(&id) {
            call.ending = Some(timer);
        }
    }
    Dialing(id)
}

/// How many dials of `lp` wait for a place.
pub fn dials_waiting(lp: &Loop) -> usize {
    lp.local::<Dials>().map_or(0, |dials| dials.waiting.len())
}

fn behind(lp: &mut Loop, id: u64) -> bool {
    dials(lp).waiting.first().is_some_and(|first| *first < id)
}

fn walk(lp: &mut Loop, id: u64) -> io::Result<()> {
    let own = lp.config().connect_timeout;
    loop {
        let (address, index, opts, framer) = {
            let Some(call) = dials(lp).calls.get_mut(&id) else {
                return Ok(());
            };
            let Some(address) = call.request.addresses.pop_front() else {
                let last = call.last.take();
                return Err(last
                    .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to")));
            };
            let mut opts = call.request.opts.clone();
            if let Some(deadline) = call.request.deadline
                && !call.request.addresses.is_empty()
            {
                let left = call.request.addresses.len() + 1;
                opts.connect_timeout = Some(share(opts.connect_timeout.or(own), deadline, left));
            }
            let index = call.count - call.request.addresses.len() - 1;
            (address, index, opts, (call.framer)())
        };
        match lp.connect(address.clone(), opts, framer, move |lp, result| {
            connected(lp, id, result)
        }) {
            Ok(conn) => {
                started(lp, id, conn, index);
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if let Some(call) = dials(lp).calls.get_mut(&id) {
                    call.request.addresses.push_front(address);
                }
                wait(lp, id);
                return Ok(());
            }
            Err(error) => {
                if let Some(call) = dials(lp).calls.get_mut(&id) {
                    call.last = Some(error);
                }
            }
        }
    }
}

fn started(lp: &mut Loop, id: u64, conn: ConnId, index: usize) {
    let hook = dials(lp).calls.get_mut(&id).and_then(|call| {
        call.connecting = Some((conn, index));
        call.started.take()
    });
    let Some(mut hook) = hook else {
        return;
    };
    hook(lp, conn);
    if let Some(call) = dials(lp).calls.get_mut(&id) {
        call.started = Some(hook);
    }
}

fn connected(lp: &mut Loop, id: u64, result: Result<ConnId, Errno>) {
    let connecting = dials(lp)
        .calls
        .get_mut(&id)
        .and_then(|call| call.connecting.take());
    let Some((conn, index)) = connecting else {
        if let Ok(conn) = result {
            forget(lp, conn);
            lp.close_now(conn);
        }
        return;
    };
    let refused = forget(lp, conn);
    let error = match result {
        Ok(conn) => return end(lp, id, Ok((conn, index))),
        Err(errno) => io::Error::from(errno),
    };
    if refused {
        return end(lp, id, Err(error));
    }
    if let Some(call) = dials(lp).calls.get_mut(&id) {
        call.last = Some(error);
    }
    if behind(lp, id) {
        return wait(lp, id);
    }
    if let Err(error) = walk(lp, id) {
        end(lp, id, Err(error));
    }
}

fn wait(lp: &mut Loop, id: u64) {
    let now = Instant::now();
    {
        let dials = dials(lp);
        let Some(call) = dials.calls.get_mut(&id) else {
            return;
        };
        call.since.get_or_insert(now);
        dials.waiting.insert(id);
    }
    make_room(lp);
    arm(lp);
}

fn arm(lp: &mut Loop) {
    let idle = {
        let dials = dials(lp);
        dials.retry.is_none() && !dials.waiting.is_empty()
    };
    if idle {
        let timer = lp.timer(RETRY, retry);
        dials(lp).retry = Some(timer);
    }
}

fn retry(lp: &mut Loop) {
    let now = Instant::now();
    let over: Vec<u64> = {
        let dials = dials(lp);
        dials.retry = None;
        dials
            .waiting
            .iter()
            .copied()
            .filter(|id| dials.calls.get(id).is_some_and(|call| call.outlasted(now)))
            .collect()
    };
    for id in over {
        let error = io::Error::new(io::ErrorKind::TimedOut, "the loop's connections stayed in use");
        end(lp, id, Err(error));
    }
    while let Some(first) = dials(lp).waiting.pop_first() {
        if let Err(error) = walk(lp, first) {
            end(lp, first, Err(error));
        }
        if dials(lp).waiting.contains(&first) {
            break;
        }
    }
    arm(lp);
}

fn end(lp: &mut Loop, id: u64, result: io::Result<(ConnId, usize)>) {
    let done = {
        let dials = dials(lp);
        dials.waiting.remove(&id);
        dials.calls.remove(&id).and_then(|mut call| call.done.take())
    };
    settle(lp);
    if let Some(done) = done {
        done(lp, result);
    }
}

fn settle(lp: &mut Loop) {
    let timer = {
        let dials = dials(lp);
        if dials.waiting.is_empty() {
            dials.retry.take()
        } else {
            None
        }
    };
    if let Some(timer) = timer {
        lp.cancel_timer(timer);
    }
}

/// Run `done` with `value` on a later turn of `lp`, so that a callback never runs before the call that
/// started it returns.
pub fn later<T: 'static>(lp: &mut Loop, done: impl FnOnce(&mut Loop, T) + 'static, value: T) {
    lp.timer(Duration::ZERO, move |lp| done(lp, value));
}

/// The address of a TCP connection to `addr`.
pub fn tcp(addr: SocketAddr) -> ServerAddr {
    match addr {
        SocketAddr::V4(v4) => ServerAddr::Tcp(v4),
        SocketAddr::V6(v6) => ServerAddr::Tcp6(v6),
    }
}

struct Entropy(Vec<u8>);

/// `N` bytes of `/dev/urandom`. The loop reads the device a chunk at a time and keeps the bytes that it has
/// not given out yet.
pub fn random<const N: usize>(lp: &mut Loop) -> io::Result<[u8; N]> {
    if lp.local::<Entropy>().is_none() {
        lp.insert_local(Entropy(Vec::new()));
    }
    let held = &mut lp
        .local_mut::<Entropy>()
        .expect("the loop's entropy was just inserted")
        .0;
    let mut bytes = [0; N];
    for byte in &mut bytes {
        if held.is_empty() {
            let mut chunk = vec![0; RANDOM_CHUNK];
            fs::File::open(URANDOM)?.read_exact(&mut chunk)?;
            *held = chunk;
        }
        *byte = held.pop().expect("a byte of the chunk");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_of_a_loop() {
        let options = Options {
            connections: 3,
            connect_timeout: Some(Duration::from_secs(7)),
            idle_timeout: Some(Duration::from_secs(11)),
        };
        let config = config(&options);
        assert_eq!(config.pool_size, 3);
        assert_eq!(config.max_reply_bytes, 268_435_456);
        assert_eq!(config.connect_timeout, Some(Duration::from_secs(7)));
        assert_eq!(config.tls_handshake_timeout, Some(Duration::from_secs(7)));
        assert_eq!(config.idle_timeout, Some(Duration::from_secs(11)));
        assert!(!config.match_replies);
        assert!(config.scrub_buffers);
    }
}
