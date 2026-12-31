// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::collections::HashSet;
use std::fmt::Display;
use std::mem;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use truenas_ds_cache::config::{Config, Secrets};
use truenas_ds_cache::{Cache, Error, Report};
use truenas_dsd_client::wire::{self, Refusal};
use truenas_jsonrpc::{ErrorObject, Request};
use truenas_rds_common::event_loop::Loop;
use truenas_ros::log;
use truenas_ros::log::journal::Journal;
use truenas_ros::log::{Level, Logger};
use truenas_ros::net::client::{JoinError, TimerId};
use truenas_ros::net::server::{PeerCred, PushHandle, Response, ShutdownHandle};
use truenas_ros::signal::{Delivered, Sender, Signal};

use crate::answer::Answer;
use crate::control::{
    self, CacheStatus, Connections, Kept, Last, Reply, SetLevel, Status, Unheard, failed, invalid, nothing,
    params,
};
use crate::misses::{self, Miss, Ran, Runs};
use crate::notify::Manager;
use crate::options::Options;
use crate::peer::Standing;
use crate::places::{Full, Idlest, Places, Sharer};
use crate::reads::{self, Answered, Queue, Refused};
use crate::request;
use crate::socket::at;

pub const CONNECTIONS: u32 = 16384;
pub const LEAST: u32 = 1024;
const KEPT_FOR_CONTROL: u32 = 32;
const GRACE: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(5);
const STOPPING: &str = "the daemon is stopping";

#[derive(Debug)]
pub struct Settings {
    config: Rc<Config>,
    secrets: Rc<Secrets>,
}

impl Settings {
    pub fn read(options: &Options) -> Result<Settings, String> {
        let config = Config::read(&options.config).map_err(|err| at(&options.config, err))?;
        let secrets = match &options.secrets {
            Some(path) => Secrets::read(path).map_err(|err| at(path, err))?,
            None => Secrets::default(),
        };
        Ok(Settings {
            config: Rc::new(config),
            secrets: Rc::new(secrets),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Socket {
    Request,
    Control,
}

#[derive(Clone, Copy, Debug)]
pub struct Peer {
    pub socket: Socket,
    pub cred: PeerCred,
    sharer: Sharer,
    number: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Run {
    Refresh,
    Rebuild,
}

impl Run {
    fn name(self) -> &'static str {
        match self {
            Run::Refresh => "refresh",
            Run::Rebuild => "rebuild",
        }
    }
}

#[derive(Debug)]
struct Under {
    run: Run,
    began: Instant,
    path: PathBuf,
    reloaded: bool,
}

#[derive(Debug)]
struct Asker {
    id: u32,
    peer: Peer,
    answer: Answer,
}

#[derive(Debug)]
struct Read {
    asker: Asker,
    message: Vec<u8>,
    waited: bool,
}

#[derive(Clone, Debug)]
pub struct Daemon(Rc<RefCell<State>>);

#[derive(Debug)]
struct State {
    options: Options,
    settings: Settings,
    own_uid: u32,
    manager: Manager,
    journal: Arc<Journal>,
    log: Logger,
    cache: Option<Arc<Cache>>,
    places: Places<PushHandle>,
    control: usize,
    reads: Queue<Sharer, Read>,
    too_large: HashSet<String>,
    under_way: Option<Under>,
    ran: Option<Ran>,
    missed: Vec<Read>,
    late: Option<TimerId>,
    waiting: Vec<Reply>,
    next: Option<Run>,
    waiting_next: Vec<Reply>,
    timer: Option<(TimerId, Instant)>,
    failures: u32,
    last: Option<Last>,
    kept: Option<Kept>,
    stop: Option<ShutdownHandle>,
    stopping: bool,
    failure: Option<String>,
}

impl Daemon {
    pub fn new(
        options: Options,
        settings: Settings,
        own_uid: u32,
        manager: Manager,
        journal: Arc<Journal>,
        log: Logger,
        connections: u32,
    ) -> Daemon {
        let mut state = State {
            options,
            settings,
            own_uid,
            manager,
            journal,
            log,
            cache: None,
            places: Places::new(connections.saturating_sub(KEPT_FOR_CONTROL) as usize),
            control: 0,
            reads: Queue::new(),
            too_large: HashSet::new(),
            under_way: None,
            ran: None,
            missed: Vec::new(),
            late: None,
            waiting: Vec::new(),
            next: None,
            waiting_next: Vec::new(),
            timer: None,
            failures: 0,
            last: None,
            kept: None,
            stop: None,
            stopping: false,
            failure: None,
        };
        state.open();
        Daemon(Rc::new(RefCell::new(state)))
    }

    pub fn start(&self, lp: &mut Loop, stop: ShutdownHandle) {
        self.0.borrow_mut().stop = Some(stop);
        self.ask(lp, Run::Refresh, None);
        let alive_every = self.0.borrow().manager.alive_every();
        if let Some(every) = alive_every {
            self.alive_in(lp, every);
        }
    }

    pub fn ready(&self) {
        self.0.borrow().manager.ready();
    }

    fn alive_in(&self, lp: &mut Loop, every: Duration) {
        let daemon = self.clone();
        lp.timer(every, move |lp| {
            daemon.0.borrow().manager.alive();
            daemon.alive_in(lp, every);
        });
    }

    pub fn admit(&self, socket: Socket, cred: PeerCred, standing: Standing) -> Option<Peer> {
        let mut state = self.0.borrow_mut();
        let (pid, uid) = (cred.pid, cred.uid);
        let stranger = standing != Standing::Beside;
        let trusted = !stranger && (uid == 0 || uid == state.own_uid);
        let sharer = match stranger {
            true => Sharer::Strangers,
            false => Sharer::User(uid),
        };
        let taken = match socket {
            Socket::Control if !trusted => Err("the control socket is not open to it"),
            Socket::Control => {
                state.control += 1;
                Ok(0)
            }
            Socket::Request => {
                let (taken, idlest) = state.places.take(uid, (!trusted).then_some(sharer));
                for Idlest { uid: of, handle } in idlest {
                    handle.close();
                    log!(
                        state.log,
                        Level::Debug,
                        [PEER_PID = pid, PEER_UID = uid],
                        "the idlest connection, of uid {of}, is closed for a new one"
                    );
                }
                taken.map_err(Full::reason)
            }
        };
        match taken {
            Ok(number) => Some(Peer {
                socket,
                cred,
                sharer,
                number,
            }),
            Err(why) => {
                let level = match socket {
                    Socket::Request => Level::Info,
                    Socket::Control => Level::Notice,
                };
                log!(
                    state.log,
                    level,
                    [PEER_PID = pid, PEER_UID = uid],
                    "a connection{} is refused: {why}",
                    standing.said()
                );
                None
            }
        }
    }

    pub fn closed(&self, peer: &Peer) {
        let mut state = self.0.borrow_mut();
        match peer.socket {
            Socket::Request => state.places.closed(peer.number),
            Socket::Control => state.control -= 1,
        }
    }

    pub fn request(
        &self,
        lp: &mut Loop,
        peer: &Peer,
        handle: impl FnOnce() -> PushHandle,
        message: &[u8],
        answer: Answer,
    ) -> Result<(), Response> {
        let mut state = self.0.borrow_mut();
        if !state.places.asks(peer.number, handle) {
            return Err(Response::ReplyClose(Vec::new()));
        }
        let asked = request::hear(message).inspect_err(|_| state.places.answered(peer.number, 0))?;
        let asker = Asker {
            id: asked.head.id,
            peer: *peer,
            answer,
        };
        if reads::long(&asked.call) {
            state.wait(asker, message)?;
            drop(state);
            self.begin_reads(lp);
        } else {
            let found = state.answer(&asked);
            drop(state);
            self.found(lp, asker, found, || message.to_vec());
        }
        Ok(())
    }

    fn begin_reads(&self, lp: &mut Loop) {
        let mut state = self.0.borrow_mut();
        while let Some((of, read)) = state.reads.begin() {
            let Read {
                asker,
                message,
                waited,
            } = read;
            let Some(cache) = state.cache.clone() else {
                state.reads.ended(of);
                state.tell(asker, Err(reads::unavailable()));
                continue;
            };
            let daemon = self.clone();
            lp.offload(
                move || {
                    let decoded = wire::decode(&message).map_err(|err| Refused::from(Error::from(err)));
                    let found = decoded.and_then(|asked| reads::answer(&cache, &asked));
                    (message, found)
                },
                move |lp, ended| daemon.read_ended(lp, asker, waited, ended),
            );
        }
    }

    fn read_ended(
        &self,
        lp: &mut Loop,
        asker: Asker,
        waited: bool,
        ended: Result<(Vec<u8>, Result<Answered, Refused>), JoinError>,
    ) {
        self.0.borrow_mut().reads.ended(asker.peer.sharer);
        match ended {
            Ok((_, found)) if waited => self.0.borrow_mut().tell(asker, found),
            Ok((message, found)) => self.found(lp, asker, found, || message),
            Err(err) => {
                let mut state = self.0.borrow_mut();
                let told = state.broken(asker.id, err);
                state.give(asker, told);
            }
        }
        self.begin_reads(lp);
    }

    fn found(
        &self,
        lp: &mut Loop,
        asker: Asker,
        found: Result<Answered, Refused>,
        message: impl FnOnce() -> Vec<u8>,
    ) {
        let mut state = self.0.borrow_mut();
        let miss = match &found {
            Ok(Answered { nothing: true, .. }) => state.miss(Instant::now()),
            _ => Miss::Stands,
        };
        let left = match miss {
            Miss::Stands => return state.tell(asker, found),
            Miss::Late => return state.refuse(asker, Refusal::Unasked, misses::LATE),
            Miss::Failed => return state.refuse(asker, Refusal::Unasked, misses::FAILED),
            Miss::Stopping => return state.refuse(asker, Refusal::Stopping, STOPPING),
            Miss::Waits(left) => left,
            Miss::Starts => {
                let (pid, uid) = (asker.peer.cred.pid, asker.peer.cred.uid);
                log!(
                    state.log,
                    Level::Info,
                    [PEER_PID = pid, PEER_UID = uid],
                    "a refresh is asked for by a lookup of pid {pid} of uid {uid} that found nothing"
                );
                state.options.misses.wait
            }
        };
        state.missed.push(Read {
            asker,
            message: message(),
            waited: true,
        });
        drop(state);
        if miss == Miss::Starts {
            self.ask(lp, Run::Refresh, None);
        }
        let (mut state, daemon) = (self.0.borrow_mut(), self.clone());
        let late = &mut state.late;
        late.get_or_insert_with(|| lp.timer(left, move |_| daemon.late()));
    }

    fn late(&self) {
        let mut state = self.0.borrow_mut();
        state.late = None;
        let wait = state.options.misses.wait.as_secs();
        let why = format!("the run under way has not ended in {wait} seconds");
        state.unasked(misses::LATE, &why);
    }

    fn unheard(&self, peer: &Peer, unheard: Unheard) -> Response {
        if let Some(why) = &unheard.why {
            let (pid, uid) = (peer.cred.pid, peer.cred.uid);
            log!(
                self.0.borrow().log,
                Level::Notice,
                [PEER_PID = pid, PEER_UID = uid],
                "a control message of pid {pid} of uid {uid} is refused: {why}"
            );
        }
        unheard.response
    }

    pub fn control(
        &self,
        lp: &mut Loop,
        peer: &Peer,
        message: &[u8],
        answer: Answer,
    ) -> Result<(), Response> {
        let call = &control::hear(message).map_err(|unheard| self.unheard(peer, unheard))?;
        let method = call.method();
        let reply = Reply::to(call, answer);
        {
            let state = self.0.borrow();
            let level = match method {
                "daemon.status" => Level::Info,
                _ => Level::Notice,
            };
            let (pid, uid) = (peer.cred.pid, peer.cred.uid);
            log!(
                state.log,
                level,
                [METHOD = method, PEER_PID = pid, PEER_UID = uid],
                "{method:?} is asked for by pid {pid} of uid {uid}"
            );
        }
        match method {
            "daemon.status" => reply.give(nothing(call).map(|()| self.0.borrow().status())),
            "daemon.stop" => reply.give(nothing(call).map(|()| self.stop())),
            "cache.refresh" => self.asked(lp, Run::Refresh, call, reply),
            "cache.rebuild" => self.asked(lp, Run::Rebuild, call, reply),
            "config.reload" => reply.give(nothing(call).and_then(|()| self.reload(lp).map_err(failed))),
            "log.set_level" => reply.give(params(call).and_then(|asked| self.set_level(&asked))),
            _ => reply.give::<()>(Err(ErrorObject::method_not_found())),
        }
        Ok(())
    }

    pub fn signal(&self, lp: &mut Loop, delivered: &Delivered) {
        let name = format!("SIG{:?}", delivered.signal).to_uppercase();
        let stopping = {
            let state = self.0.borrow();
            match delivered.sender {
                Some(Sender { pid, uid }) => log!(
                    state.log,
                    Level::Notice,
                    "{name} is sent by pid {pid} of uid {uid}"
                ),
                None => log!(state.log, Level::Notice, "{name} is sent by the kernel"),
            }
            state.stopping
        };
        match delivered.signal {
            Signal::Hup => {
                let _ = self.reload(lp);
            }
            _ if stopping => self.halt(),
            _ => self.stop(),
        }
    }

    pub fn fail(&self, why: String) {
        self.0.borrow_mut().failure = Some(why);
        self.halt();
    }

    pub fn failure(&self) -> Option<String> {
        self.0.borrow_mut().failure.take()
    }

    fn halt(&self) {
        if let Some(stop) = &self.0.borrow().stop {
            stop.shutdown();
        }
    }

    fn stop(&self) {
        let mut state = self.0.borrow_mut();
        if mem::replace(&mut state.stopping, true) {
            return;
        }
        log!(state.log, Level::Notice, "stopping");
        state.manager.stopping();
        let runs = mem::take(&mut state.waiting).into_iter();
        for reply in runs.chain(mem::take(&mut state.waiting_next)) {
            reply.give::<()>(Err(control::stopping()));
        }
        let missed = mem::take(&mut state.missed).into_iter();
        for read in missed.chain(state.reads.clear()) {
            state.refuse(read.asker, Refusal::Stopping, STOPPING);
        }
        if let Some(stop) = &state.stop {
            stop.shutdown_graceful(GRACE);
        }
    }

    fn reload(&self, lp: &mut Loop) -> Result<(), String> {
        {
            let mut state = self.0.borrow_mut();
            let settings = Settings::read(&state.options).inspect_err(|why| {
                log!(
                    state.log,
                    Level::Error,
                    "the configuration is not reloaded: {why}"
                )
            })?;
            let moved = settings.config.cache.path != state.settings.config.cache.path;
            state.settings = settings;
            state.failures = 0;
            state.ran = None;
            if let Some(under) = &mut state.under_way {
                under.reloaded = true;
            }
            if moved {
                state.cache = None;
                state.kept = None;
                state.open();
            }
            log!(state.log, Level::Notice, "the configuration is reloaded");
        }
        self.ask(lp, Run::Refresh, None);
        Ok(())
    }

    fn set_level(&self, asked: &SetLevel) -> Result<(), ErrorObject> {
        let level = asked.level.parse().map_err(invalid)?;
        self.0.borrow().journal.set_level(level);
        Ok(())
    }

    fn asked(&self, lp: &mut Loop, run: Run, call: &Request<'_>, reply: Reply) {
        match nothing(call) {
            Ok(()) => self.ask(lp, run, Some(reply)),
            Err(error) => reply.give::<()>(Err(error)),
        }
    }

    fn ask(&self, lp: &mut Loop, run: Run, reply: Option<Reply>) {
        {
            let mut state = self.0.borrow_mut();
            if state.stopping {
                if let Some(reply) = reply {
                    reply.give::<()>(Err(control::stopping()));
                }
                return;
            }
            if state.under_way.is_some() {
                state.next = state.next.max(Some(run));
                state.waiting_next.extend(reply);
                return;
            }
            state.waiting.extend(reply);
        }
        self.run(lp, run);
    }

    fn run(&self, lp: &mut Loop, run: Run) {
        let (config, secrets) = {
            let mut state = self.0.borrow_mut();
            if let Some((timer, _)) = state.timer.take() {
                lp.cancel_timer(timer);
            }
            state.under_way = Some(Under {
                run,
                began: Instant::now(),
                path: state.settings.config.cache.path.clone(),
                reloaded: false,
            });
            log!(state.log, Level::Info, "a {} of the cache begins", run.name());
            (
                Rc::clone(&state.settings.config),
                Rc::clone(&state.settings.secrets),
            )
        };
        let daemon = self.clone();
        let done = move |lp: &mut Loop, ended| daemon.ended(lp, ended);
        match run {
            Run::Refresh => truenas_ds_cache::refresh(lp, &config, secrets, done),
            Run::Rebuild => truenas_ds_cache::build(lp, &config, secrets, done),
        }
    }

    fn ended(&self, lp: &mut Loop, ended: truenas_ds_cache::Result<Report>) {
        let next = {
            let mut state = self.0.borrow_mut();
            let Some(under) = state.under_way.take() else {
                return;
            };
            if let Some(late) = state.late.take() {
                lp.cancel_timer(late);
            }
            let (began, took) = (under.began, under.began.elapsed());
            let outcome = state.keep(under.run, &under.path, took, ended);
            for reply in mem::take(&mut state.waiting) {
                reply.give(outcome.as_ref().map_err(failed));
            }
            if state.stopping {
                return;
            }
            match outcome {
                Ok(_) if under.reloaded => {
                    state.unasked(misses::LATE, "the configuration was read again during their run");
                }
                Ok(_) => {
                    state.ran = Some(Ran { began, took });
                    state.read_again();
                }
                Err(_) => state.unasked(misses::FAILED, "their run failed"),
            }
            state.waiting = mem::take(&mut state.waiting_next);
            state.next.take()
        };
        self.begin_reads(lp);
        match next {
            Some(run) => self.run(lp, run),
            None => self.schedule(lp),
        }
    }

    fn schedule(&self, lp: &mut Loop) {
        let mut state = self.0.borrow_mut();
        let after = pause(state.settings.config.cache.refresh, state.failures);
        let daemon = self.clone();
        let timer = lp.timer(after, move |lp| {
            daemon.0.borrow_mut().timer = None;
            daemon.ask(lp, Run::Refresh, None);
        });
        state.timer = Some((timer, Instant::now() + after));
    }
}

impl State {
    fn open(&mut self) {
        let path = &self.settings.config.cache.path;
        match Cache::open(path) {
            Ok(cache) => self.cache = Some(Arc::new(cache)),
            Err(Error::Record(why)) => {
                log!(self.log, Level::Notice, "the cache at {}: {why}", path.display())
            }
            Err(err) => log!(self.log, Level::Error, "the cache at {}: {err}", path.display()),
        }
    }

    fn keep(
        &mut self,
        run: Run,
        path: &Path,
        took: Duration,
        ended: truenas_ds_cache::Result<Report>,
    ) -> Result<Kept, String> {
        let name = run.name();
        let took = took.as_millis();
        let outcome = ended.map_err(|err| err.to_string());
        self.last = Some(Last {
            run: name,
            ended: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            error: outcome.as_ref().err().cloned(),
        });
        self.failures = match outcome {
            Ok(_) => 0,
            Err(_) => self.failures.saturating_add(1),
        };
        let report = outcome.inspect_err(|why| {
            log!(
                self.log,
                Level::Error,
                [TOOK_MS = took],
                "a {name} of the cache failed: {why}"
            );
        })?;
        let kept = Kept::from(&report);
        let level = match report.derived {
            true => Level::Notice,
            false => Level::Info,
        };
        for domain in &kept.domains {
            log!(
                self.log,
                level,
                [DOMAIN = domain.name, TOOK_MS = took],
                "a {name} of the cache keeps {} users and {} groups of {}, with {} entries passed over",
                domain.users,
                domain.groups,
                domain.name,
                domain.passed_over
            );
        }
        let passed_over = report.domains.iter().flat_map(|domain| &domain.passed_over);
        for passed in passed_over.filter(|_| report.derived) {
            log!(
                self.log,
                Level::Info,
                "{} is passed over: {}",
                passed.entry,
                passed.reason
            );
        }
        let known = self.kept.as_ref().map(|last| &last.trusts_passed_over);
        if known != Some(&kept.trusts_passed_over) {
            for name in &kept.trusts_passed_over {
                log!(
                    self.log,
                    Level::Warning,
                    "the trusted domain {name} is configured and is not read"
                );
            }
        }
        if *path == self.settings.config.cache.path {
            if self.cache.is_none() {
                self.open();
            }
            self.kept = Some(kept.clone());
            self.too_large.clear();
        }
        Ok(kept)
    }

    fn answer(&self, asked: &wire::Request<'_>) -> Result<Answered, Refused> {
        match &self.cache {
            Some(cache) => reads::answer(cache, asked),
            None => Err(reads::unavailable()),
        }
    }

    fn wait(&mut self, asker: Asker, message: &[u8]) -> Result<(), Response> {
        if self.stopping {
            self.refuse(asker, Refusal::Stopping, STOPPING);
            return Ok(());
        }
        let (pid, uid) = (asker.peer.cred.pid, asker.peer.cred.uid);
        let (idle, owed) = match asker.peer.sharer {
            Sharer::User(_) => (
                "its user's idlest connection with a long answer",
                "its user is owed as many long answers as one may be",
            ),
            Sharer::Strangers => (
                "the idlest connection with a long answer of the peers that are not beside the daemon",
                "the peers that are not beside the daemon are owed as many long answers as one user may be",
            ),
        };
        let (waits, idlest) = self.places.waits(asker.peer.number);
        if let Some(Idlest { handle, .. }) = idlest {
            handle.close();
            log!(
                self.log,
                Level::Debug,
                [PEER_PID = pid, PEER_UID = uid],
                "{idle} is closed for a request"
            );
        }
        if !waits {
            log!(
                self.log,
                Level::Info,
                [PEER_PID = pid, PEER_UID = uid],
                "a connection is closed: {owed}"
            );
            return Err(Response::ReplyClose(Vec::new()));
        }
        let read = Read {
            asker,
            message: message.to_vec(),
            waited: false,
        };
        self.reads.push(read.asker.peer.sharer, read);
        Ok(())
    }

    fn miss(&self, now: Instant) -> Miss {
        let under_way = self.under_way.as_ref().map(|under| match under.reloaded {
            true => Duration::MAX,
            false => now.saturating_duration_since(under.began),
        });
        let runs = Runs {
            ran: self.ran,
            under_way,
            failed: self.failures > 0,
            stopping: self.stopping,
        };
        misses::miss(&self.options.misses, &runs, now)
    }

    fn read_again(&mut self) {
        for read in mem::take(&mut self.missed) {
            match wire::decode::<wire::Request<'_>>(&read.message) {
                Ok(asked) if !reads::long(&asked.call) => {
                    let found = self.answer(&asked);
                    self.tell(read.asker, found);
                }
                _ => self.reads.push(read.asker.peer.sharer, read),
            }
        }
    }

    fn unasked(&mut self, reason: &str, why: &str) {
        let missed = mem::take(&mut self.missed);
        if missed.is_empty() {
            return;
        }
        log!(
            self.log,
            Level::Info,
            "{} lookups that found nothing are refused: {why}",
            missed.len()
        );
        for read in missed {
            self.refuse(read.asker, Refusal::Unasked, reason);
        }
    }

    fn tell(&mut self, asker: Asker, read: Result<Answered, Refused>) {
        let told = self.told(asker.id, read.map(|answered| answered.reply));
        self.give(asker, told);
    }

    fn refuse(&mut self, asker: Asker, refusal: Refusal, reason: &str) {
        let refused = request::refused(asker.id, refusal, reason);
        self.give(asker, refused);
    }

    fn give(&mut self, asker: Asker, reply: Vec<u8>) {
        let length = reply.len();
        asker.answer.put(reply);
        self.places.answered(asker.peer.number, length);
    }

    fn status(&self) -> Status {
        Status {
            version: env!("CARGO_PKG_VERSION"),
            config: self.options.config.display().to_string(),
            log_level: self.journal.level().as_str(),
            connections: Connections {
                request: self.places.held(),
                control: self.control,
            },
            cache: CacheStatus {
                path: self.settings.config.cache.path.display().to_string(),
                serving: self.cache.is_some(),
                under_way: self.under_way.as_ref().map(|under| under.run.name()),
                waiting: self.missed.len(),
                next_in: self
                    .timer
                    .map(|(_, due)| due.saturating_duration_since(Instant::now()).as_secs()),
                last: self.last.clone(),
                kept: self.kept.clone(),
            },
        }
    }

    fn told(&mut self, id: u32, read: Result<Vec<u8>, Refused>) -> Vec<u8> {
        match read {
            Ok(reply) => reply,
            Err(Refused::Request(refusal, reason)) => {
                let reply = request::refused(id, refusal, &reason);
                if refusal == Refusal::TooLarge && !self.too_large.contains(&reason) {
                    log!(self.log, Level::Warning, "a request is refused: {reason}");
                    self.too_large.insert(reason);
                }
                reply
            }
            Err(Refused::Cache(Error::Stale(_))) => {
                self.cache = None;
                self.open();
                self.told(id, Err(reads::unavailable()))
            }
            Err(Refused::Cache(err)) => self.broken(id, err),
        }
    }

    fn broken(&self, id: u32, why: impl Display) -> Vec<u8> {
        log!(self.log, Level::Error, "a read of the cache failed: {why}");
        let reason = "the daemon could not read the cache, and its log gives the reason";
        request::refused(id, Refusal::Failed, reason)
    }
}

fn pause(refresh: u32, failures: u32) -> Duration {
    let refresh = Duration::from_secs(u64::from(refresh));
    match failures {
        0 => refresh,
        failures => refresh.min(RETRY.saturating_mul(2_u32.saturating_pow(failures - 1))),
    }
}

pub fn connections(limit: u64) -> Option<u32> {
    let connections = u32::try_from(limit).unwrap_or(u32::MAX).min(CONNECTIONS);
    (connections >= LEAST).then_some(connections)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use truenas_ds_cache::{Built, Pass, PassedOver};
    use truenas_ros::Errno;
    use truenas_ros::log::capture::Capture;

    use super::*;
    use crate::answer::{Pending, awaited};

    const KEPT: Standing = Standing::Unread(Errno::EACCES);
    const UNASKED: Standing = Standing::Unread(Errno::ENODATA);

    type OfAPeer = (Level, String, Vec<(&'static str, String)>);

    fn daemon() -> Daemon {
        logging(Logger::silent())
    }

    fn logging(log: Logger) -> Daemon {
        told(Options::default(), log)
    }

    fn told(options: Options, log: Logger) -> Daemon {
        let settings = Settings {
            config: Rc::new(Config::parse("[cache]\npath = /nonexistent/cache\n").unwrap()),
            secrets: Rc::default(),
        };
        let journal = Arc::new(Journal::stderr("truenas_dsd", Level::Error));
        Daemon::new(options, settings, 950, Manager::default(), journal, log, 1024)
    }

    fn cred(uid: u32) -> PeerCred {
        PeerCred {
            pid: 1,
            uid,
            gid: uid,
        }
    }

    fn peer(socket: Socket, uid: u32) -> Peer {
        Peer {
            socket,
            cred: cred(uid),
            sharer: Sharer::User(uid),
            number: 0,
        }
    }

    fn read(id: u32, uid: u32) -> (Read, Pending) {
        let (answer, pending) = awaited();
        let peer = peer(Socket::Request, uid);
        let read = Read {
            asker: Asker { id, peer, answer },
            message: Vec::new(),
            waited: false,
        };
        (read, pending)
    }

    fn said(capture: &Capture) -> Vec<(Level, String)> {
        let records = capture.take().into_iter();
        records.map(|record| (record.level, record.message)).collect()
    }

    fn said_of_peers(capture: &Capture) -> Vec<OfAPeer> {
        let records = capture.take().into_iter();
        records
            .map(|record| (record.level, record.message, record.fields))
            .collect()
    }

    #[test]
    fn who_may_use_the_control_socket() {
        let daemon = daemon();
        let admitted = |socket, uid| daemon.admit(socket, cred(uid), Standing::Beside).is_some();
        assert!(admitted(Socket::Control, 0));
        assert!(admitted(Socket::Control, 950));
        assert!(!admitted(Socket::Control, 1000));
        assert!(admitted(Socket::Request, 1000));
        assert_eq!(
            daemon.0.borrow().status().connections,
            Connections {
                request: 1,
                control: 2
            }
        );
    }

    #[test]
    fn the_control_socket_is_open_to_no_stranger() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        capture.take();
        let admitted = |uid, standing| daemon.admit(Socket::Control, cred(uid), standing).is_some();
        for standing in [Standing::Outside, Standing::Gone, KEPT, UNASKED] {
            for uid in [0, 950, 1000] {
                assert!(!admitted(uid, standing), "{standing:?} {uid}");
            }
        }
        assert_eq!(daemon.0.borrow().status().connections, Connections::default());
        let refused = |of: &str, uid: u32| {
            let message = format!("a connection{of} is refused: the control socket is not open to it");
            let fields = vec![("PEER_PID", "1".to_owned()), ("PEER_UID", uid.to_string())];
            (Level::Notice, message, fields)
        };
        let strangers = [
            " from another user or PID namespace",
            " of a process that has exited",
            " of a process whose namespaces are not read (EACCES)",
            " of a process whose namespaces are not read (ENODATA)",
        ];
        let expected = strangers
            .iter()
            .flat_map(|of| [0, 950, 1000].map(|uid| refused(of, uid)));
        assert_eq!(said_of_peers(&capture), expected.collect::<Vec<_>>());

        assert!(!admitted(1000, Standing::Beside));
        assert_eq!(said_of_peers(&capture), [refused("", 1000)]);
    }

    #[test]
    fn strangers_hold_one_users_places_between_them() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        capture.take();
        let strangers = [Standing::Outside, Standing::Gone, KEPT, UNASKED];
        let stranger = |n: usize| {
            let uid = [0, 950, 1000, 100_000 + n as u32][n % 4];
            daemon.admit(Socket::Request, cred(uid), strangers[n % 4])
        };
        let mut held: Vec<Peer> = (0..64).filter_map(stranger).collect();
        assert_eq!(held.len(), 58);
        assert!(held.iter().all(|peer| peer.sharer == Sharer::Strangers));
        assert_eq!(daemon.0.borrow().places.trusted(), 0);
        let full = "the peers that are not beside the daemon hold as many as one user may";
        let refused = [
            " of a process whose namespaces are not read (EACCES)",
            " of a process whose namespaces are not read (ENODATA)",
            " from another user or PID namespace",
            " of a process that has exited",
            " of a process whose namespaces are not read (EACCES)",
            " of a process whose namespaces are not read (ENODATA)",
        ]
        .map(|of| (Level::Info, format!("a connection{of} is refused: {full}")));
        assert_eq!(said(&capture), refused);

        for uid in [0, 950, 1000, 100_003] {
            let peer = daemon
                .admit(Socket::Request, cred(uid), Standing::Beside)
                .unwrap();
            assert_eq!(peer.sharer, Sharer::User(uid));
        }
        assert_eq!(daemon.0.borrow().places.trusted(), 2);
        assert!(stranger(0).is_none());
        daemon.closed(&held.pop().unwrap());
        assert!(stranger(0).is_some());
        assert!(stranger(1).is_none());
    }

    #[test]
    fn how_many_connections_the_limit_of_open_files_allows() {
        let allowed = [0, 1023, 1024, 4096, 16384, 524_288, u64::MAX].map(connections);
        let expected = [
            None,
            None,
            Some(1024),
            Some(4096),
            Some(16384),
            Some(16384),
            Some(16384),
        ];
        assert_eq!(allowed, expected);
    }

    #[test]
    fn requests_leave_places_for_root_and_for_control() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        let admit = |uid: u32| daemon.admit(Socket::Request, cred(uid), Standing::Beside);
        let refused = || {
            let mut said = said(&capture);
            said.retain(|(level, _)| *level == Level::Info);
            said
        };
        let mut others: Vec<Peer> = (0..1024).filter_map(|n| admit(1000 + n / 58)).collect();
        assert_eq!(others.len(), 928);
        let mut trusted: Vec<Peer> = (0..64).filter_map(|n| admit([0, 950][n % 2])).collect();
        assert_eq!(trusted.len(), 64);
        refused();
        assert!(admit(0).is_none() && admit(950).is_none());
        assert!(daemon.admit(Socket::Control, cred(0), Standing::Beside).is_some());
        daemon.closed(&trusted.pop().unwrap());
        assert!(admit(2000).is_none());
        assert!(admit(1000).is_none());
        assert!(admit(0).is_some());
        daemon.closed(&others.pop().unwrap());
        assert!(admit(2000).is_some());
        let every = "a connection is refused: every place for requests is taken";
        let kept = "a connection is refused: the places for requests that are left are kept for root and \
                    the daemon's user";
        let user = "a connection is refused: its user holds as many as one may";
        let expected = [every, every, kept, user].map(|why| (Level::Info, why.to_owned()));
        assert_eq!(refused(), expected);
    }

    #[test]
    fn what_is_no_call_is_logged_with_its_sender() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        capture.take();
        let peer = peer(Socket::Control, 950);
        let batch = control::hear(b"[1]").unwrap_err();
        assert!(matches!(daemon.unheard(&peer, batch), Response::Reply(reply) if !reply.is_empty()));
        let between = control::hear(b"\n").unwrap_err();
        assert!(matches!(daemon.unheard(&peer, between), Response::Reply(reply) if reply.is_empty()));
        let message = "a control message of pid 1 of uid 950 is refused: a batch is not taken";
        let fields = vec![("PEER_PID", "1".to_owned()), ("PEER_UID", "950".to_owned())];
        assert_eq!(
            said_of_peers(&capture),
            [(Level::Notice, message.to_owned(), fields)]
        );
    }

    #[test]
    fn what_waits_is_told_of_the_stop() {
        let daemon = daemon();
        let call = control::hear(b"{\"jsonrpc\":\"2.0\",\"method\":\"cache.refresh\",\"id\":1}").unwrap();
        let (mut runs, mut reads) = (Vec::new(), Vec::new());
        for list in 0..2 {
            let (answer, pending) = awaited();
            let mut state = daemon.0.borrow_mut();
            match list {
                0 => state.waiting.push(Reply::to(&call, answer)),
                _ => state.waiting_next.push(Reply::to(&call, answer)),
            }
            runs.push(pending);
        }
        for (id, uid) in [(1, 1000), (2, 1000), (3, 1001)] {
            let (read, pending) = read(id, uid);
            daemon.0.borrow_mut().reads.push(Sharer::User(uid), read);
            reads.push((id, pending));
        }
        for id in [5, 6] {
            let (read, pending) = read(id, 1000);
            daemon.0.borrow_mut().missed.push(read);
            reads.push((id, pending));
        }
        daemon.stop();
        let (late, pending) = read(4, 1002);
        assert!(daemon.0.borrow_mut().wait(late.asker, &[]).is_ok());
        reads.push((4, pending));
        assert_eq!(daemon.0.borrow().status().cache.waiting, 0);
        for pending in runs {
            let reply: Value = serde_json::from_slice(&pending.given().unwrap()).unwrap();
            assert_eq!(reply["error"]["code"], -32001);
        }
        for (id, pending) in reads {
            let refused = request::refused(id, Refusal::Stopping, "the daemon is stopping");
            assert_eq!(pending.given().unwrap(), refused);
        }
    }

    /// `DSD_UNASKED` of `truenas_dsd.x`.
    #[test]
    fn lookups_whose_run_has_not_ended_in_time_are_refused() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        capture.take();
        let mut waiting = Vec::new();
        for id in [7, 8] {
            let (read, pending) = read(id, 1000);
            daemon.0.borrow_mut().missed.push(read);
            waiting.push((id, pending));
        }
        assert_eq!(daemon.0.borrow().status().cache.waiting, 2);
        daemon.late();
        let reason = "the cache lacks the entry, and the run that asks the directory has not ended in time";
        for (id, pending) in waiting {
            let refused = request::refused(id, Refusal::Unasked, reason);
            assert_eq!(pending.given().unwrap(), refused);
        }
        let late = "2 lookups that found nothing are refused: the run under way has not ended in 5 seconds";
        assert_eq!(said(&capture), [(Level::Info, late.to_owned())]);
        assert_eq!(daemon.0.borrow().status().cache.waiting, 0);
        daemon.late();
        assert!(capture.take().is_empty());
    }

    #[test]
    fn which_run_a_lookup_that_finds_nothing_takes() {
        let daemon = daemon();
        let mut state = daemon.0.borrow_mut();
        let now = Instant::now();
        let seconds = Duration::from_secs;
        assert_eq!(state.miss(now), Miss::Starts);
        let under = |reloaded| {
            Some(Under {
                run: Run::Refresh,
                began: now,
                path: PathBuf::new(),
                reloaded,
            })
        };
        state.under_way = under(false);
        assert_eq!(state.miss(now + seconds(1)), Miss::Waits(seconds(4)));
        assert_eq!(state.miss(now + seconds(5)), Miss::Late);
        state.under_way = under(true);
        assert_eq!(state.miss(now + seconds(1)), Miss::Late);
        state.under_way = under(false);
        state.failures = 1;
        assert_eq!(state.miss(now + seconds(1)), Miss::Failed);
        state.failures = 0;
        state.stopping = true;
        assert_eq!(state.miss(now + seconds(1)), Miss::Stopping);
        state.stopping = false;
        state.under_way = None;
        let took = Duration::from_millis(2);
        state.ran = Some(Ran { began: now, took });
        assert_eq!(state.miss(now + seconds(14)), Miss::Stands);
        assert_eq!(state.miss(now + seconds(15)), Miss::Starts);
        drop(state);

        let mut options = Options::default();
        options.misses.wait = Duration::ZERO;
        let off = told(options, Logger::silent());
        assert_eq!(off.0.borrow().miss(now), Miss::Stands);
    }

    /// `DSD_TOO_LARGE` of `truenas_dsd.x`.
    #[test]
    fn an_entry_that_no_reply_holds_is_logged_once_for_each_build() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        let mut state = daemon.0.borrow_mut();
        let staff = "the group staff takes more than the 64 MiB that a reply holds";
        let wheel = "the group wheel takes more than the 64 MiB that a reply holds";
        let refused = |reason: &str| Err(Refused::Request(Refusal::TooLarge, reason.to_owned()));
        let warned = || {
            let mut said = said(&capture);
            said.retain(|(level, _)| *level == Level::Warning);
            said
        };
        let warning = |reason: &str| (Level::Warning, format!("a request is refused: {reason}"));
        for (id, reason) in [(7, staff), (8, staff), (9, wheel)] {
            let reply = request::refused(id, Refusal::TooLarge, reason);
            assert_eq!(state.told(id, refused(reason)), reply);
        }
        assert_eq!(warned(), [staff, wheel].map(warning));
        let other = Err(Refused::Request(
            Refusal::BadArgument,
            "\"ann\" is not a UUID".to_owned(),
        ));
        state.told(10, other);
        assert!(warned().is_empty());

        let report = Report {
            domains: Vec::new(),
            passed_over: Vec::new(),
            derived: false,
        };
        let path = Path::new("/nonexistent/cache");
        state
            .keep(Run::Refresh, path, Duration::ZERO, Ok(report))
            .unwrap();
        state.told(11, refused(staff));
        assert_eq!(warned(), [warning(staff)]);
    }

    /// `DSD_UNAVAILABLE` of `truenas_dsd.x`.
    #[test]
    fn a_cache_that_another_version_took_is_no_failed_read() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        let mut state = daemon.0.borrow_mut();
        capture.take();
        let stale = Err(Refused::Cache(Error::Stale("/nonexistent/cache".into())));
        let reason = "no build of the cache has been kept yet";
        assert_eq!(
            state.told(7, stale),
            request::refused(7, Refusal::Unavailable, reason)
        );
        let opened = "the cache at /nonexistent/cache: no build has been kept here";
        assert_eq!(said(&capture), [(Level::Notice, opened.to_owned())]);
    }

    #[test]
    fn a_run_that_failed_is_tried_again_sooner() {
        let seconds = |refresh, failures| pause(refresh, failures).as_secs();
        assert_eq!(
            [0, 1, 2, 3, 7, u32::MAX].map(|n| seconds(300, n)),
            [300, 5, 10, 20, 300, 300]
        );
        assert_eq!([0, 1].map(|n| seconds(2, n)), [2, 2]);
    }

    /// The docs of `Report`: a refresh that derives nothing reports what the last derivation passed over.
    #[test]
    fn what_was_passed_over_is_logged_once() {
        let capture = Capture::new();
        let daemon = logging(capture.logger());
        let said = |derived| {
            let report = Report {
                domains: vec![Built {
                    domain: "ad.example".into(),
                    users: 3,
                    groups: 2,
                    pass: Pass::Changes,
                    changed: 0,
                    passed_over: vec![PassedOver {
                        entry: "AD\\bob".into(),
                        reason: "its uid is another's".into(),
                    }],
                }],
                passed_over: vec!["BROOK".into()],
                derived,
            };
            capture.take();
            let path = Path::new("/nonexistent/cache");
            let mut state = daemon.0.borrow_mut();
            state
                .keep(Run::Refresh, path, Duration::ZERO, Ok(report))
                .unwrap();
            let mut said = said(&capture);
            said.retain(|(_, message)| !message.starts_with("the cache at"));
            said
        };
        let counts =
            "a refresh of the cache keeps 3 users and 2 groups of ad.example, with 1 entries passed over";
        let entry = "AD\\bob is passed over: its uid is another's";
        let trust = "the trusted domain BROOK is configured and is not read";
        let expected = [
            (Level::Notice, counts),
            (Level::Info, entry),
            (Level::Warning, trust),
        ];
        assert_eq!(said(true), expected.map(|(level, text)| (level, text.to_owned())));
        assert_eq!(said(false), [(Level::Info, counts.to_owned())]);
    }
}
