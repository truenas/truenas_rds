// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::os::fd::AsFd;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use truenas_dsd_client::wire::{LENGTH, REQUEST_MAX};
use truenas_rds_common::event_loop::{self, Loop, new_loop};
use truenas_ros::Errno;
use truenas_ros::fd::raise_nofile_limit;
use truenas_ros::log;
use truenas_ros::log::journal::Journal;
use truenas_ros::log::{Level, Logger, Sink};
use truenas_ros::net::server::{
    ClientAddr, Framing, Incoming, Protocol, Request, Response, Server, ServerAddr, ServerConfig,
};
use truenas_ros::signal::{Blocked, SigSet, Signal, block};

use crate::answer::awaited;
use crate::daemon::{self, CONNECTIONS, Daemon, LEAST, Peer, Settings, Socket};
use crate::notify::Manager;
use crate::options::Options;
use crate::peer::{self, Standing};
use crate::socket::{Claim, own_uid};
use crate::{control, request};

const IDLE: Duration = Duration::from_secs(60);
const STALLED: Duration = Duration::from_secs(5);
const RECEIPT: Duration = Duration::from_secs(15);
const UNREAD: Duration = Duration::from_secs(30);

const SUBMITS: u32 = 50;
const SUBMIT_AGAIN: Duration = Duration::from_millis(10);

#[derive(Debug)]
pub enum Failure {
    Configuration,
    Other,
}

pub fn run(options: Options) -> Result<(), Failure> {
    let blocked = block(SigSet::of([Signal::Term, Signal::Int, Signal::Hup]));
    let journal = Arc::new(Journal::open("truenas_dsd", options.level));
    let log = Logger::new(Arc::clone(&journal) as Arc<dyn Sink>);
    let settings = Settings::read(&options).map_err(|why| {
        log!(log, Level::Error, "{why}");
        Failure::Configuration
    })?;
    blocked
        .map_err(|err| format!("blocking the signals: {err}"))
        .and_then(|blocked| serve(options, settings, &blocked, journal, &log))
        .map_err(|why| {
            log!(log, Level::Error, "{why}");
            Failure::Other
        })
}

fn serve(
    options: Options,
    settings: Settings,
    blocked: &Blocked,
    journal: Arc<Journal>,
    log: &Logger,
) -> Result<(), String> {
    let manager = Manager::from_env(log)?;
    let limit = raise_nofile_limit().map_err(|err| format!("the limit of open files: {err}"))?;
    let connections = daemon::connections(limit).ok_or_else(|| {
        format!("the limit of {limit} open files is under the {LEAST} that the daemon needs")
    })?;
    if connections < CONNECTIONS {
        log!(
            log,
            Level::Warning,
            "the limit of {limit} open files leaves {connections} connections and not {CONNECTIONS}"
        );
    }
    let claim = Claim::new(&options.run_dir)?;
    let signals = blocked
        .signal_fd()
        .map(Rc::new)
        .map_err(|err| format!("the signals' descriptor: {err}"))?;
    let lp = new_loop(&event_loop::Options::default()).map_err(|err| format!("the cache's loop: {err}"))?;
    let lp = Rc::new(RefCell::new(lp));
    let reads_others = peer::reads_others()?;
    if !reads_others {
        log!(
            log,
            Level::Warning,
            "without CAP_SYS_PTRACE the kernel keeps the namespaces of every other user's process from the \
             daemon, and it takes any peer that it cannot read by the peer's uid alone"
        );
    }
    let uid = own_uid()?;
    let daemon = Daemon::new(options, settings, uid, manager, journal, log.clone(), connections);

    let sockets = [claim.request(), claim.control()].map(|path| ServerAddr::Unix(path.to_owned()));
    let protocol = Protocol {
        accept: accept(&daemon, claim.control(), reads_others),
        header: |buffered: &[u8], peer: &mut Peer| -> Framing {
            match peer.socket {
                Socket::Request => request::framing(buffered),
                Socket::Control => control::framing(buffered),
            }
        },
        body: body(&daemon, &lp),
    };
    let mut server = Server::with_config(sockets, config(connections), protocol)
        .map_err(|err| format!("the server: {err}"))?;
    claim.admit()?;
    let closing = daemon.clone();
    server.set_close_hook(move |_, _, peer: &mut Peer| closing.closed(peer));

    let turned = {
        let (daemon, lp) = (daemon.clone(), Rc::clone(&lp));
        move || {
            let mut lp = lp.borrow_mut();
            let ran = lp.turn_ready();
            keep_on(&daemon, settled(&mut lp, ran))
        }
    };
    server
        .add_reader(lp.borrow().as_fd(), turned)
        .map_err(|err| format!("watching the cache's loop: {err}"))?;
    let signaled = {
        let (daemon, lp) = (daemon.clone(), Rc::clone(&lp));
        let signals = Rc::clone(&signals);
        move || {
            let mut lp = lp.borrow_mut();
            let read = loop {
                match signals.read() {
                    Ok(Some(delivered)) => daemon.signal(&mut lp, &delivered),
                    Ok(None) => break Ok(()),
                    Err(err) => break Err(format!("the signals' descriptor: {err}")),
                }
            };
            let ran = lp.flush();
            keep_on(&daemon, read.and(settled(&mut lp, ran)))
        }
    };
    server
        .add_reader(signals.as_fd(), signaled)
        .map_err(|err| format!("watching the signals: {err}"))?;

    {
        let mut lp = lp.borrow_mut();
        daemon.start(&mut lp, server.shutdown_handle());
        let ran = lp.flush();
        settled(&mut lp, ran)?;
    }
    log!(
        log,
        Level::Notice,
        "requests are answered on {} and control messages on {}",
        claim.request().display(),
        claim.control().display()
    );
    daemon.ready();
    let served = server.serve_forever();
    log!(log, Level::Notice, "stopped");
    match daemon.failure() {
        Some(why) => Err(why),
        None => served.map_err(|err| format!("the server: {err}")),
    }
}

fn config(connections: u32) -> ServerConfig {
    ServerConfig {
        pool_size: connections,
        max_request_bytes: LENGTH + REQUEST_MAX,
        recv_pool: false,
        body_placement_threshold: None,
        unlink_unix: false,
        unix_peercred: true,
        unix_peerpidfd: peer::asked(),
        idle_timeout: Some(IDLE),
        request_timeout: Some(STALLED),
        max_receipt_time: Some(RECEIPT),
        send_timeout: Some(UNREAD),
        ..ServerConfig::default()
    }
}

fn accept(
    daemon: &Daemon,
    control: &Path,
    reads_others: bool,
) -> impl FnMut(Incoming<'_>) -> Option<Peer> + use<> {
    let (daemon, control) = (daemon.clone(), control.to_owned());
    move |incoming| {
        let ClientAddr::Unix {
            cred: Some(cred),
            process: Some(process),
        } = incoming.peer
        else {
            return None;
        };
        let socket = match incoming.listener_addr {
            ServerAddr::Unix(path) if *path == control => Socket::Control,
            _ => Socket::Request,
        };
        daemon.admit(socket, *cred, Standing::of(process, reads_others))
    }
}

fn body(daemon: &Daemon, lp: &Rc<RefCell<Loop>>) -> impl FnMut(Request<'_, Peer>) -> Response + use<> {
    let (daemon, lp) = (daemon.clone(), Rc::clone(lp));
    move |message| {
        let (peer, bytes) = (&*message.state, &message.body[..]);
        let (answer, pending) = awaited();
        let ran = {
            let mut lp = lp.borrow_mut();
            let heard = match peer.socket {
                Socket::Request => {
                    daemon.request(&mut lp, peer, || message.responder.push_handle(), bytes, answer)
                }
                Socket::Control => daemon.control(&mut lp, peer, bytes, answer),
            };
            if let Err(response) = heard {
                return response;
            }
            let ran = lp.flush();
            settled(&mut lp, ran)
        };
        if !keep_on(&daemon, ran) {
            return Response::Close;
        }
        match pending.given() {
            Some(reply) => Response::Reply(reply),
            None => {
                let (deferred, permit) = message.responder.defer();
                pending.defer(deferred);
                Response::Defer(permit)
            }
        }
    }
}

fn keep_on(daemon: &Daemon, ran: Result<(), String>) -> bool {
    ran.map_err(|why| daemon.fail(why)).is_ok()
}

fn settled(lp: &mut Loop, mut ran: truenas_ros::Result<()>) -> Result<(), String> {
    for _ in 0..SUBMITS {
        if !matches!(ran, Err(truenas_ros::Error::Errno(Errno::EAGAIN))) {
            break;
        }
        thread::sleep(SUBMIT_AGAIN);
        ran = lp.flush();
    }
    ran.map_err(|err| format!("the cache's loop: {err}"))
}
