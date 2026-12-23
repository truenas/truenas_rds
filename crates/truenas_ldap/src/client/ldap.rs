// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use super::{Framer, Loop, Url, frame, pool};
use crate::extended::WHO_AM_I;
use crate::owned::{Attribute, Entry, Extended, Found, Modification, Query};
use crate::sasl::{self, ContextFlags, GssContext, GssInitiator, GssMechanism, Protection, Step};
use crate::{
    AddRequest, Change, Connection, Control, DerefAliases, Error, Event, ExtendedRequest, Filter, Framing,
    MessageId, ModifyOperation, ModifyRequest, Operation, PartialAttribute, Response, Result, SearchRequest,
    SearchResultEntry,
};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use truenas_dns::client::Resolver;
use truenas_ktls::{Connected, Connector};
use truenas_ros::Errno;
use truenas_ros::net::client::{JoinError, Message, TimerId};
use truenas_ros::net::{CloseReason, ConnId, ConnectOpts, ServerAddr};
use truenas_ros::secrets::scrub_vec;

const TIMEOUT: Duration = Duration::from_secs(30);

const RETRY: Duration = Duration::from_millis(5);

const END_POINT_PREFIX: &[u8] = b"tls-server-end-point:";

/// A connection on a [`Loop`]. It is a handle, and the loop keeps the connection's state.
///
/// An operation that does not end within the connection's timeout ends the connection, since a server that
/// does not answer in time is taken as lost. A failure of the transport, a response that does not decode, a
/// notice of disconnection and an unbind end it too. Every operation still waiting then fails, and so does
/// any later one. An error in a result leaves the connection as it was.
///
/// A callback that panics goes on to the loop's host. The other operations of the connection go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ldap(u64);

/// How an operation that ends with one response ended.
#[derive(Debug)]
#[non_exhaustive]
pub struct Done {
    /// The server's response.
    pub response: Response,
    /// The controls of the response.
    pub controls: Vec<Control<'static>>,
}

pub(crate) type Callback<T> = Box<dyn FnOnce(&mut Loop, Result<T>)>;

enum Waiting {
    Search {
        entries: Vec<Entry>,
        references: Vec<Vec<String>>,
        done: Callback<Found>,
    },
    StartTls {
        connector: Connector,
        done: Callback<()>,
    },
    Done(Callback<Done>),
}

impl Waiting {
    fn fail(self, lp: &mut Loop, error: Error) {
        match self {
            Waiting::Search { done, .. } => done(lp, Err(error)),
            Waiting::StartTls { done, .. } => done(lp, Err(error)),
            Waiting::Done(done) => done(lp, Err(error)),
        }
    }
}

struct Pending {
    timer: Option<TimerId>,
    waiting: Waiting,
}

struct Handshake {
    connector: Connector,
    host: String,
    timeout: Option<Duration>,
}

impl Handshake {
    fn run(self, fd: OwnedFd) -> Result<Connected> {
        let socket = TcpStream::from(fd);
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(self.timeout)?;
        socket.set_write_timeout(self.timeout)?;
        let connected = self
            .connector
            .connect(socket.as_fd(), &self.host)
            .map_err(Error::Tls)?;
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        Ok(connected)
    }
}

struct Peer {
    conn: Option<ConnId>,
    session: Connection,
    host: Option<String>,
    ldaps: Option<Connector>,
    fallbacks: VecDeque<ServerAddr>,
    waiting_since: Option<Instant>,
    up: bool,
    closing: bool,
    error: Option<Error>,
    binding: Option<Vec<u8>>,
    sasl_max: Rc<Cell<Option<u32>>>,
    timeout: Option<Duration>,
    connected: Option<Callback<Ldap>>,
    tls: Option<Callback<()>>,
    pending: HashMap<MessageId, Pending>,
}

type Handshakes = Rc<RefCell<HashMap<ConnId, Handshake>>>;

type Outcomes = Arc<Mutex<HashMap<ConnId, Result<Connected>>>>;

struct Registry {
    next: u64,
    peers: HashMap<Ldap, Peer>,
    handshakes: Handshakes,
    outcomes: Outcomes,
    waiting: VecDeque<Ldap>,
    retry: Option<TimerId>,
}

impl Registry {
    fn outcome(&self, conn: ConnId) -> Option<Result<Connected>> {
        self.outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn)
    }
}

fn registry(lp: &mut Loop) -> &mut Registry {
    if lp.local::<Registry>().is_none() {
        let handshakes: Handshakes = Rc::default();
        let outcomes: Outcomes = Arc::default();
        let handle = lp.handle();
        let hook_handshakes = Rc::clone(&handshakes);
        let hook_outcomes = Arc::clone(&outcomes);
        lp.set_tls_handshake(move |fd, context, deferral| {
            let conn = context.conn;
            let Some(handshake) = hook_handshakes.borrow_mut().remove(&conn) else {
                deferral.reject();
                return;
            };
            let outcomes = Arc::clone(&hook_outcomes);
            let job = move || {
                let result = handshake.run(fd);
                let ready = result.is_ok();
                outcomes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(conn, result);
                if ready {
                    deferral.ready();
                } else {
                    deferral.reject();
                }
            };
            if handle.run_blocking(job).is_err() {
                hook_outcomes.lock().unwrap_or_else(|e| e.into_inner()).insert(
                    conn,
                    Err(Error::Io(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "no worker thread took the TLS handshake",
                    ))),
                );
            }
        });
        lp.insert_local(Registry {
            next: 0,
            peers: HashMap::new(),
            handshakes,
            outcomes,
            waiting: VecDeque::new(),
            retry: None,
        });
    }
    lp.local_mut::<Registry>()
        .unwrap_or_else(|| unreachable!("the registry is set up above"))
}

fn peer(lp: &Loop, ldap: Ldap) -> Option<&Peer> {
    lp.local::<Registry>()?.peers.get(&ldap)
}

fn add_peer(
    lp: &mut Loop,
    ldaps: bool,
    connector: Option<&Connector>,
    host: Option<&str>,
    done: Callback<Ldap>,
) -> Ldap {
    let registry = registry(lp);
    let ldap = Ldap(registry.next);
    registry.next += 1;
    registry.peers.insert(
        ldap,
        Peer {
            conn: None,
            session: Connection::new(ldaps),
            host: host.map(str::to_owned),
            ldaps: connector.filter(|_| ldaps).cloned(),
            fallbacks: VecDeque::new(),
            waiting_since: None,
            up: false,
            closing: false,
            error: None,
            binding: None,
            sasl_max: Rc::default(),
            timeout: Some(TIMEOUT),
            connected: Some(done),
            tls: None,
            pending: HashMap::new(),
        },
    );
    ldap
}

impl Ldap {
    /// Connect to `url`, and run `done` with the connection once it is up, under TLS where the URL asks for
    /// it, or with why it is not. An `ldaps://` URL needs `connector`, which checks the server's certificate.
    ///
    /// An address stands for itself. Otherwise the host's addresses come from `resolver` on the loop, and are
    /// tried in the order that it gives them, each where the last could not be reached. A server that was
    /// reached and failed the TLS handshake ends the connect with that error. The first connection on a loop
    /// installs the loop's TLS handshake hook.
    ///
    /// A connect that finds the loop's connections all in use waits for a place, in the order that the
    /// connects came, until the connection's timeout runs out. The connection that has been idle longest in
    /// any [`Pool`](super::Pool) of the loop is unbound to make one.
    ///
    /// The connection is returned at once, so it can be closed before `done` runs, which ends the connect.
    pub fn connect(
        lp: &mut Loop,
        resolver: &Resolver,
        url: &Url,
        connector: Option<&Connector>,
        done: impl FnOnce(&mut Loop, Result<Ldap>) + 'static,
    ) -> Ldap {
        let ldaps = matches!(url, Url::Ldaps { .. });
        let ldap = add_peer(lp, ldaps, connector, url.host(), Box::new(done));
        if ldaps && connector.is_none() {
            end_connect(lp, ldap, Error::Refused("an ldaps URL without a TLS connector"));
            return ldap;
        }
        match url {
            Url::Ldapi { path } => dial(lp, ldap, VecDeque::from([ServerAddr::Unix(path.clone())])),
            Url::Ldap { host, port } | Url::Ldaps { host, port } => match host.parse::<IpAddr>() {
                Ok(ip) => dial(
                    lp,
                    ldap,
                    VecDeque::from([truenas_rds_common::event_loop::tcp(SocketAddr::new(ip, *port))]),
                ),
                Err(_) => {
                    let port = *port;
                    resolver.resolve_name(lp, host, move |lp, found| match found {
                        Ok(found) => {
                            let addresses = found
                                .addresses
                                .iter()
                                .map(|ip| truenas_rds_common::event_loop::tcp(SocketAddr::new(*ip, port)))
                                .collect();
                            dial(lp, ldap, addresses);
                        }
                        Err(error) => end_connect(lp, ldap, Error::Resolve(error)),
                    });
                }
            },
        }
        ldap
    }

    /// The wait for each operation started after this call, which is thirty seconds unless set and has no
    /// bound for `None`.
    pub fn set_timeout(self, lp: &mut Loop, wait: Option<Duration>) -> Result<()> {
        if wait.is_some_and(|wait| wait.is_zero()) {
            return Err(Error::Refused("a wait of no time"));
        }
        let peer = registry(lp)
            .peers
            .get_mut(&self)
            .ok_or(Error::State("no such connection"))?;
        peer.timeout = wait;
        Ok(())
    }

    /// Whether the connection is up and has not begun to close.
    pub fn is_open(self, lp: &Loop) -> bool {
        peer(lp, self).is_some_and(|peer| peer.up && !peer.closing && peer.error.is_none())
    }

    /// Whether the transport carries TLS, from an `ldaps://` connect or from StartTLS.
    pub fn is_tls(self, lp: &Loop) -> bool {
        peer(lp, self).is_some_and(|peer| peer.session.is_tls())
    }

    /// The protection of the security layer that a SASL bind set up, which is [`Protection::None`] where
    /// there is none.
    pub fn protection(self, lp: &Loop) -> Protection {
        match peer(lp, self).and_then(|peer| peer.session.layer()) {
            Some(layer) if layer.confidential() => Protection::Confidentiality,
            Some(_) => Protection::Integrity,
            None => Protection::None,
        }
    }

    /// The application data of the `tls-server-end-point` channel binding (RFC 5929 §4), once TLS is up and
    /// where the server's certificate names a hash.
    pub fn channel_binding(self, lp: &Loop) -> Option<Vec<u8>> {
        peer(lp, self)?.binding.clone()
    }

    /// Start TLS with StartTLS (RFC 4511 §4.14) through `connector`, and run `done` once TLS is up. A server
    /// that refuses StartTLS leaves the connection as it was, and its result is the error.
    pub fn start_tls(
        self,
        lp: &mut Loop,
        connector: &Connector,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let waiting = Waiting::StartTls {
            connector: connector.clone(),
            done: Box::new(done),
        };
        if peer(lp, self).is_some_and(|peer| peer.host.is_none()) {
            return waiting.fail_later(lp, Error::Refused("StartTLS over a Unix socket"));
        }
        start(lp, self, Connection::start_tls, waiting);
    }

    /// Bind as no one (RFC 4513 §5.1.1).
    pub fn bind_anonymous(self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<()>) + 'static) {
        start(lp, self, Connection::bind_anonymous, success(done));
    }

    /// Bind as the entry `dn` with its password, neither of which may be empty. The password is sent as it
    /// is, so the bind belongs over TLS or a Unix socket.
    pub fn bind_simple(
        self,
        lp: &mut Loop,
        dn: &str,
        password: &[u8],
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        start(lp, self, |c| c.bind_simple(dn, password), success(done));
    }

    /// Bind as what the transport proved, which is the peer of a Unix socket or a TLS client certificate
    /// (SASL EXTERNAL).
    pub fn bind_external(self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<()>) + 'static) {
        start(lp, self, |c| c.bind_external(""), success(done));
    }

    /// Bind with Kerberos (SASL GSSAPI) as the principal of the credential cache `ccache`, or of the default
    /// one, to the `ldap` service of the connection's host. Without TLS the bind sets up a security layer
    /// that seals what follows.
    pub fn bind_gssapi(
        self,
        lp: &mut Loop,
        ccache: Option<&str>,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let protection = if self.is_tls(lp) {
            Protection::None
        } else {
            Protection::Confidentiality
        };
        self.bind_gss(lp, GssMechanism::Gssapi, protection, ccache, "", done);
    }

    /// A GSSAPI or GSS-SPNEGO bind to the `ldap` service of the connection's host, with credentials from the
    /// cache `ccache` or the default one, under `protection`, as `authzid` or the authenticated identity.
    /// Over TLS a GSS-SPNEGO bind carries the TLS channel binding.
    ///
    /// The first step of the context, which may ask the KDC for a ticket, runs on the loop's pool. The later
    /// steps are local and run on the loop's thread.
    pub fn bind_gss(
        self,
        lp: &mut Loop,
        mechanism: GssMechanism,
        protection: Protection,
        ccache: Option<&str>,
        authzid: &str,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let waiting = success(done);
        let host = match peer(lp, self) {
            None => return waiting.fail_later(lp, Error::State("no such connection")),
            Some(peer) if !peer.up => {
                return waiting.fail_later(lp, Error::State("the connection is not up"));
            }
            Some(peer) => peer.host.clone(),
        };
        let Some(host) = host else {
            return waiting.fail_later(lp, Error::Refused("GSS-API over a Unix socket"));
        };
        let binding = match mechanism {
            GssMechanism::Spnego => self.channel_binding(lp),
            GssMechanism::Gssapi => None,
        };
        let ccache = ccache.map(str::to_owned);
        let authzid = authzid.to_owned();
        lp.offload(
            move || -> Result<(Box<dyn GssInitiator>, Step)> {
                let mut initiator = sasl::initiator(
                    &host,
                    mechanism,
                    protection,
                    ccache.as_deref(),
                    binding.as_deref(),
                )?;
                let first = initiator.step(&[])?;
                Ok((initiator, first))
            },
            move |lp, primed| match primed {
                Ok(Ok((initiator, first))) => {
                    let initiator = Box::new(Primed {
                        initiator,
                        first: Some(first),
                    });
                    start(
                        lp,
                        self,
                        |c| c.bind_gss(mechanism, initiator, protection, &authzid),
                        waiting,
                    );
                }
                Ok(Err(error)) => waiting.fail(lp, error),
                Err(join) => waiting.fail(lp, joined(join)),
            },
        );
    }

    /// Run `done` with every entry that `query` finds, and with the continuation references that the server
    /// sent in its place, which the client does not follow. A result other than success is the error, so a
    /// search past the size limit is one, and [`pages`](Self::pages) reads what may be large.
    pub fn search(
        self,
        lp: &mut Loop,
        query: &Query<'_>,
        done: impl FnOnce(&mut Loop, Result<Found>) + 'static,
    ) {
        self.search_with(lp, query, query.controls, Box::new(done));
    }

    pub(crate) fn search_with(
        self,
        lp: &mut Loop,
        query: &Query<'_>,
        controls: &[Control<'_>],
        done: Callback<Found>,
    ) {
        let waiting = Waiting::Search {
            entries: Vec::new(),
            references: Vec::new(),
            done,
        };
        match search_request(query) {
            Ok(request) => start(lp, self, |c| c.search(&request, controls), waiting),
            Err(error) => waiting.fail_later(lp, error),
        }
    }

    /// Add the entry `dn` with `attributes` (RFC 4511 §4.7).
    pub fn add(
        self,
        lp: &mut Loop,
        dn: &str,
        attributes: &[Attribute],
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let request = AddRequest {
            dn: Cow::Borrowed(dn),
            attributes: attributes.iter().map(partial).collect(),
        };
        start(lp, self, |c| c.add(&request, &[]), success(done));
    }

    /// Change the entry `dn` by `changes`, which the server applies in order and as a whole (RFC 4511 §4.6).
    pub fn modify(
        self,
        lp: &mut Loop,
        dn: &str,
        changes: &[Modification],
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let changes = changes
            .iter()
            .map(|change| {
                let (operation, attribute) = match change {
                    Modification::Add(attribute) => (ModifyOperation::Add, attribute),
                    Modification::Delete(attribute) => (ModifyOperation::Delete, attribute),
                    Modification::Replace(attribute) => (ModifyOperation::Replace, attribute),
                };
                Change {
                    operation,
                    modification: partial(attribute),
                }
            })
            .collect();
        let request = ModifyRequest {
            dn: Cow::Borrowed(dn),
            changes,
        };
        start(lp, self, |c| c.modify(&request, &[]), success(done));
    }

    /// Delete the leaf entry `dn` (RFC 4511 §4.8).
    pub fn delete(self, lp: &mut Loop, dn: &str, done: impl FnOnce(&mut Loop, Result<()>) + 'static) {
        start(lp, self, |c| c.delete(dn, &[]), success(done));
    }

    /// Send the extended operation `oid` with `value` (RFC 4511 §4.12). A result other than success is the
    /// error.
    pub fn extended(
        self,
        lp: &mut Loop,
        oid: &str,
        value: Option<&[u8]>,
        done: impl FnOnce(&mut Loop, Result<Extended>) + 'static,
    ) {
        let request = ExtendedRequest {
            name: Cow::Borrowed(oid),
            value: value.map(Cow::Borrowed),
        };
        let waiting = Waiting::Done(Box::new(move |lp, outcome: Result<Done>| {
            done(lp, outcome.and_then(extended_response));
        }));
        start(lp, self, |c| c.extended(&request, &[]), waiting);
    }

    /// The identity that the server holds the connection to be (RFC 4532), which is `dn:` and a DN, `u:` and
    /// a user name, or empty for no one.
    pub fn whoami(self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<String>) + 'static) {
        self.extended(lp, WHO_AM_I, None, move |lp, answer| {
            let name = answer.and_then(|answer| {
                String::from_utf8(answer.value.unwrap_or_default())
                    .map_err(|_| Error::Malformed("an authorization identity that is not UTF-8"))
            });
            done(lp, name);
        });
    }

    /// Run the operation that `operation` asks of the connection's session, and run `done` with its response,
    /// whatever its result. It is for an operation that ends with one response, since the entries of a search
    /// started this way are dropped.
    pub fn run(
        self,
        lp: &mut Loop,
        operation: impl FnOnce(&mut Connection) -> Result<MessageId>,
        done: impl FnOnce(&mut Loop, Result<Done>) + 'static,
    ) {
        start(lp, self, operation, Waiting::Done(Box::new(done)));
    }

    /// Unbind, which ends the session and closes the connection once the request is sent (RFC 4511 §4.3).
    /// Operations still waiting fail.
    pub fn unbind(self, lp: &mut Loop) {
        if let Some(peer) = registry(lp).peers.get_mut(&self)
            && peer.up
            && !peer.closing
            && peer.error.is_none()
        {
            let _ = peer.session.unbind();
        }
        flush(lp, self);
    }

    /// Close the connection at once, dropping what it has not sent. Operations still waiting fail, and so
    /// does a connect that has not ended.
    pub fn close(self, lp: &mut Loop) {
        let Some(peer) = registry(lp).peers.get_mut(&self) else {
            return;
        };
        peer.error
            .get_or_insert(Error::State("the connection was closed"));
        if let Some(conn) = peer.conn.filter(|_| peer.up) {
            lp.close_now(conn);
        }
    }
}

struct Primed {
    initiator: Box<dyn GssInitiator>,
    first: Option<Step>,
}

impl GssInitiator for Primed {
    fn step(&mut self, token: &[u8]) -> Result<Step> {
        match self.first.take() {
            Some(first) if token.is_empty() => Ok(first),
            Some(_) => Err(Error::State("a GSS-API token before the first step")),
            None => self.initiator.step(token),
        }
    }

    fn flags(&self) -> ContextFlags {
        self.initiator.flags()
    }

    fn into_context(self: Box<Self>) -> Result<Box<dyn GssContext>> {
        self.initiator.into_context()
    }
}

fn success(done: impl FnOnce(&mut Loop, Result<()>) + 'static) -> Waiting {
    Waiting::Done(Box::new(move |lp, outcome: Result<Done>| {
        done(lp, outcome.and_then(|ended| ended.response.result().success()));
    }))
}

fn extended_response(ended: Done) -> Result<Extended> {
    ended.response.result().success()?;
    let (oid, value) = match ended.response {
        Response::Extended(response) => (
            response.name.map(Cow::into_owned),
            response.value.map(Cow::into_owned),
        ),
        Response::Result(_) => (None, None),
    };
    Ok(Extended {
        oid,
        value,
        controls: ended.controls,
    })
}

impl Waiting {
    fn fail_later(self, lp: &mut Loop, error: Error) {
        lp.timer(Duration::ZERO, move |lp| self.fail(lp, error));
    }
}

pub(crate) use truenas_rds_common::event_loop::later;

fn start(
    lp: &mut Loop,
    ldap: Ldap,
    operation: impl FnOnce(&mut Connection) -> Result<MessageId>,
    waiting: Waiting,
) {
    let started = match registry(lp).peers.get_mut(&ldap) {
        None => Err(Error::State("no such connection")),
        Some(peer) if !peer.up || peer.closing || peer.error.is_some() => {
            Err(Error::State("the connection is not up"))
        }
        Some(peer) => operation(&mut peer.session).map(|id| (id, peer.timeout)),
    };
    match started {
        Ok((id, timeout)) => {
            let timer = timeout.map(|after| lp.timer(after, move |lp| expired(lp, ldap, id)));
            if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
                peer.pending.insert(id, Pending { timer, waiting });
            }
            flush(lp, ldap);
        }
        Err(error) => waiting.fail_later(lp, error),
    }
}

fn search_request<'a>(query: &Query<'a>) -> Result<SearchRequest<'a>> {
    Ok(SearchRequest {
        base: Cow::Borrowed(query.base),
        scope: query.scope,
        deref: DerefAliases::Never,
        size_limit: i32::try_from(query.size_limit).unwrap_or(i32::MAX),
        time_limit: 0,
        types_only: false,
        filter: Filter::parse(query.filter)?,
        attributes: query.attributes.iter().map(|name| Cow::Borrowed(*name)).collect(),
    })
}

fn expired(lp: &mut Loop, ldap: Ldap, id: MessageId) {
    let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
        return;
    };
    let Some(pending) = peer.pending.get_mut(&id) else {
        return;
    };
    pending.timer = None;
    peer.error
        .get_or_insert_with(|| Error::Io(io::Error::from(io::ErrorKind::TimedOut)));
    if let Some(conn) = peer.conn {
        lp.close_now(conn);
    }
}

fn dial(lp: &mut Loop, ldap: Ldap, mut addresses: VecDeque<ServerAddr>) {
    let timeout = lp.config().tls_handshake_timeout;
    let mut last = None;
    while let Some(addr) = addresses.pop_front() {
        let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
            return;
        };
        if let Some(error) = peer.error.take() {
            return end_connect(lp, ldap, error);
        }
        let tls = peer.ldaps.clone();
        let host = peer.host.clone().unwrap_or_default();
        let sasl_max = Rc::clone(&peer.sasl_max);
        let framer: Framer = Box::new(move |buf| frame::delimit(buf, sasl_max.get()));
        let opts = match tls {
            Some(_) => ConnectOpts::default().tls(),
            None => ConnectOpts::default(),
        };
        match lp.connect(addr.clone(), opts, framer, move |lp, result| {
            connected(lp, ldap, result)
        }) {
            Ok(conn) => {
                let registry = registry(lp);
                if let Some(connector) = tls {
                    registry.handshakes.borrow_mut().insert(
                        conn,
                        Handshake {
                            connector,
                            host,
                            timeout,
                        },
                    );
                }
                if let Some(peer) = registry.peers.get_mut(&ldap) {
                    peer.conn = Some(conn);
                    peer.fallbacks = addresses;
                }
                return;
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                addresses.push_front(addr);
                return wait_for_place(lp, ldap, addresses);
            }
            Err(err) => last = Some(err),
        }
    }
    let error = last.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to"));
    end_connect(lp, ldap, Error::Io(error));
}

fn wait_for_place(lp: &mut Loop, ldap: Ldap, addresses: VecDeque<ServerAddr>) {
    let now = Instant::now();
    let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
        return;
    };
    let first = peer.waiting_since.is_none();
    let since = *peer.waiting_since.get_or_insert(now);
    if peer
        .timeout
        .is_some_and(|timeout| now.duration_since(since) >= timeout)
    {
        let error = io::Error::new(io::ErrorKind::TimedOut, "the loop's connections stayed in use");
        return end_connect(lp, ldap, Error::Io(error));
    }
    peer.fallbacks = addresses;
    if first {
        pool::evict(lp);
    }
    registry(lp).waiting.push_back(ldap);
    if registry(lp).retry.is_none() {
        let timer = lp.timer(RETRY, retry_places);
        registry(lp).retry = Some(timer);
    }
}

fn retry_places(lp: &mut Loop) {
    let waiting = {
        let registry = registry(lp);
        registry.retry = None;
        std::mem::take(&mut registry.waiting)
    };
    for ldap in waiting {
        let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
            continue;
        };
        let addresses = std::mem::take(&mut peer.fallbacks);
        dial(lp, ldap, addresses);
    }
}

fn connected(lp: &mut Loop, ldap: Ldap, result: std::result::Result<ConnId, Errno>) {
    match result {
        Ok(conn) => {
            let registry = registry(lp);
            let outcome = registry.outcome(conn);
            let Some(peer) = registry.peers.get_mut(&ldap) else {
                lp.close_now(conn);
                return;
            };
            peer.binding = outcome.and_then(|outcome| outcome.ok()).and_then(binding);
            peer.up = true;
            let closed_meanwhile = peer.error.is_some();
            let done = if closed_meanwhile {
                None
            } else {
                peer.connected.take()
            };
            lp.on_message(conn, move |lp, message| received(lp, ldap, message));
            lp.on_close(conn, move |lp, reason| closed(lp, ldap, reason));
            match done {
                Some(done) => done(lp, Ok(ldap)),
                None => lp.close_now(conn),
            }
        }
        Err(errno) => {
            let reg = registry(lp);
            let Some(peer) = reg.peers.get(&ldap) else {
                return;
            };
            let outcome = peer.conn.and_then(|conn| reg.outcome(conn));
            let fallbacks = reg
                .peers
                .get_mut(&ldap)
                .map(|peer| std::mem::take(&mut peer.fallbacks))
                .unwrap_or_default();
            match outcome {
                Some(Err(error)) => end_connect(lp, ldap, error),
                _ if !fallbacks.is_empty() => dial(lp, ldap, fallbacks),
                _ => {
                    let error = registry(lp)
                        .peers
                        .get_mut(&ldap)
                        .and_then(|peer| peer.error.take())
                        .unwrap_or_else(|| Error::Io(io::Error::from(errno)));
                    end_connect(lp, ldap, error);
                }
            }
        }
    }
}

fn end_connect(lp: &mut Loop, ldap: Ldap, error: Error) {
    let Some(mut peer) = registry(lp).peers.remove(&ldap) else {
        return;
    };
    if let Some(done) = peer.connected.take() {
        later(lp, done, Err(error));
    }
}

fn received(lp: &mut Loop, ldap: Ldap, mut message: Message) {
    let mut frame = message.body.take();
    if let Some(peer) = registry(lp).peers.get_mut(&ldap)
        && peer.error.is_none()
        && let Err(error) = peer.session.receive(&frame)
    {
        peer.error = Some(error);
    }
    scrub_vec(&mut frame);
    scrub_vec(&mut message.header);
    pump(lp, ldap);
}

fn pump(lp: &mut Loop, ldap: Ldap) {
    flush(lp, ldap);
    let mut panic = None;
    while let Some(call) = next_call(lp, ldap) {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| call(lp))) {
            panic.get_or_insert(payload);
        }
    }
    flush(lp, ldap);
    if let Some(payload) = panic {
        resume_unwind(payload);
    }
}

type Call = Box<dyn FnOnce(&mut Loop)>;

fn next_call(lp: &mut Loop, ldap: Ldap) -> Option<Call> {
    let peer = registry(lp).peers.get_mut(&ldap)?;
    loop {
        match peer.session.poll_event()? {
            Event::Entry { id, entry, .. } => {
                if let Some(Pending {
                    waiting: Waiting::Search { entries, .. },
                    ..
                }) = peer.pending.get_mut(&id)
                {
                    entries.push(owned_entry(entry));
                }
            }
            Event::Reference { id, uris, .. } => {
                if let Some(Pending {
                    waiting: Waiting::Search { references, .. },
                    ..
                }) = peer.pending.get_mut(&id)
                {
                    references.push(uris);
                }
            }
            Event::Intermediate { .. } | Event::Unsolicited(_) => {}
            Event::Done {
                id,
                operation,
                response,
                controls,
            } => {
                let Some(pending) = peer.pending.remove(&id) else {
                    continue;
                };
                let timer = pending.timer;
                let call: Call = match (operation, pending.waiting) {
                    (Operation::StartTls, Waiting::StartTls { connector, done }) => {
                        match response.result().success() {
                            Ok(()) => Box::new(move |lp| begin_tls(lp, ldap, connector, done)),
                            Err(error) => Box::new(move |lp| done(lp, Err(error))),
                        }
                    }
                    (
                        _,
                        Waiting::Search {
                            entries,
                            references,
                            done,
                        },
                    ) => Box::new(move |lp| {
                        let found = response.result().success().map(|()| Found {
                            entries,
                            references,
                            controls,
                        });
                        done(lp, found);
                    }),
                    (_, Waiting::Done(done)) => Box::new(move |lp| done(lp, Ok(Done { response, controls }))),
                    (_, waiting) => Box::new(move |lp| {
                        waiting.fail(lp, Error::Malformed("a response that does not match its request"));
                    }),
                };
                return Some(Box::new(move |lp| {
                    if let Some(timer) = timer {
                        lp.cancel_timer(timer);
                    }
                    call(lp);
                }));
            }
            Event::BindFailed { id, error } => {
                let Some(pending) = peer.pending.remove(&id) else {
                    continue;
                };
                return Some(Box::new(move |lp| {
                    if let Some(timer) = pending.timer {
                        lp.cancel_timer(timer);
                    }
                    pending.waiting.fail(lp, error);
                }));
            }
            Event::Disconnected(result) => {
                peer.error.get_or_insert(Error::Server {
                    code: result.code,
                    message: result.diagnostic.to_string(),
                });
            }
        }
    }
}

fn begin_tls(lp: &mut Loop, ldap: Ldap, connector: Connector, done: Callback<()>) {
    let timeout = lp.config().tls_handshake_timeout;
    let reg = registry(lp);
    let Some(peer) = reg.peers.get_mut(&ldap) else {
        return done(lp, Err(Error::State("no such connection")));
    };
    let (Some(conn), Some(host)) = (peer.conn, peer.host.clone()) else {
        return done(lp, Err(Error::State("no transport for StartTLS")));
    };
    peer.tls = Some(done);
    reg.handshakes.borrow_mut().insert(
        conn,
        Handshake {
            connector,
            host,
            timeout,
        },
    );
    if let Err(err) = lp.start_tls(conn, move |lp, result| tls_started(lp, ldap, result)) {
        let registry = registry(lp);
        registry.handshakes.borrow_mut().remove(&conn);
        if let Some(peer) = registry.peers.get_mut(&ldap) {
            peer.error.get_or_insert(Error::Io(err));
        }
        lp.close_now(conn);
    }
}

fn tls_started(lp: &mut Loop, ldap: Ldap, result: std::result::Result<(), CloseReason>) {
    let registry = registry(lp);
    let Some(conn) = registry.peers.get(&ldap).and_then(|peer| peer.conn) else {
        return;
    };
    let outcome = registry.outcome(conn);
    let Some(peer) = registry.peers.get_mut(&ldap) else {
        return;
    };
    let Some(done) = peer.tls.take() else {
        return;
    };
    let connected = match (result, outcome) {
        (Ok(()), Some(Ok(connected))) => connected,
        (Ok(()), _) => {
            peer.error
                .get_or_insert(Error::State("TLS is up without a handshake's report"));
            peer.tls = Some(done);
            lp.close_now(conn);
            return;
        }
        (Err(_), Some(Err(error))) => return done(lp, Err(error)),
        (Err(reason), _) => return done(lp, Err(Error::Closed(reason))),
    };
    peer.binding = binding(connected);
    if let Err(error) = peer.session.tls_established() {
        peer.error.get_or_insert(error);
        peer.tls = Some(done);
        lp.close_now(conn);
        return;
    }
    done(lp, Ok(()));
    flush(lp, ldap);
}

fn binding(connected: Connected) -> Option<Vec<u8>> {
    connected
        .server_end_point
        .map(|hash| [END_POINT_PREFIX, &hash].concat())
}

fn flush(lp: &mut Loop, ldap: Ldap) {
    let (conn, pdus, close) = {
        let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
            return;
        };
        let Some(conn) = peer.conn.filter(|_| peer.up) else {
            return;
        };
        let mut pdus = Vec::new();
        while let Some(pdu) = peer.session.transmit() {
            pdus.push(pdu);
        }
        peer.sasl_max.set(match peer.session.framing() {
            Framing::Sasl { max } => Some(max),
            Framing::Ber => None,
        });
        let close = (peer.session.is_closed() || peer.error.is_some()) && !peer.closing;
        if close {
            peer.closing = true;
        }
        (conn, pdus, close)
    };
    let mut pdus = pdus.into_iter();
    for pdu in pdus.by_ref() {
        if let Err(err) = lp.send(conn, pdu) {
            if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
                peer.error.get_or_insert(Error::Io(err));
                peer.closing = true;
            }
            pdus.for_each(|mut pdu| scrub_vec(&mut pdu));
            lp.close_now(conn);
            return;
        }
    }
    if close {
        lp.close(conn);
    }
}

fn closed(lp: &mut Loop, ldap: Ldap, reason: CloseReason) {
    let registry = registry(lp);
    let Some(mut peer) = registry.peers.remove(&ldap) else {
        return;
    };
    if let Some(conn) = peer.conn {
        registry.handshakes.borrow_mut().remove(&conn);
        let _ = registry.outcome(conn);
    }
    let first = peer.error.take().unwrap_or(Error::Closed(reason));
    let template = again(&first, reason);
    let mut first = Some(first);
    let mut error = || first.take().unwrap_or_else(|| again(&template, reason));
    let mut calls: Vec<Call> = Vec::new();
    if let Some(done) = peer.connected.take() {
        let error = error();
        calls.push(Box::new(move |lp| done(lp, Err(error))));
    }
    if let Some(done) = peer.tls.take() {
        let error = error();
        calls.push(Box::new(move |lp| done(lp, Err(error))));
    }
    let mut waiting: Vec<(MessageId, Pending)> = peer.pending.drain().collect();
    waiting.sort_by_key(|(id, _)| *id);
    for (_, pending) in waiting {
        let error = error();
        calls.push(Box::new(move |lp| {
            if let Some(timer) = pending.timer {
                lp.cancel_timer(timer);
            }
            pending.waiting.fail(lp, error);
        }));
    }
    drop(peer);
    let mut panic = None;
    for call in calls {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| call(lp))) {
            panic.get_or_insert(payload);
        }
    }
    if let Some(payload) = panic {
        resume_unwind(payload);
    }
}

fn again(error: &Error, reason: CloseReason) -> Error {
    match *error {
        Error::Malformed(what) => Error::Malformed(what),
        Error::Refused(why) => Error::Refused(why),
        Error::Syntax { what, at } => Error::Syntax { what, at },
        Error::State(why) => Error::State(why),
        Error::Server { code, ref message } => Error::Server {
            code,
            message: message.clone(),
        },
        Error::Io(ref err) => Error::Io(match err.raw_os_error() {
            Some(errno) => io::Error::from_raw_os_error(errno),
            None => io::Error::new(err.kind(), err.to_string()),
        }),
        Error::Closed(reason) => Error::Closed(reason),
        Error::Gss(_) | Error::Tls(_) | Error::Resolve(_) => Error::Closed(reason),
    }
}

fn joined(join: JoinError) -> Error {
    match join {
        JoinError::Panic(payload) => resume_unwind(payload),
        _ => Error::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            "no worker thread took the job",
        )),
    }
}

fn owned_entry(entry: SearchResultEntry<'static>) -> Entry {
    Entry {
        dn: entry.dn.into_owned(),
        attributes: entry
            .attributes
            .into_iter()
            .map(|attribute| Attribute {
                name: attribute.name.into_owned(),
                values: attribute.values.into_iter().map(Cow::into_owned).collect(),
            })
            .collect(),
    }
}

fn partial(attribute: &Attribute) -> PartialAttribute<'_> {
    PartialAttribute {
        name: Cow::Borrowed(&attribute.name),
        values: attribute
            .values
            .iter()
            .map(|value| Cow::Borrowed(value.as_slice()))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn dial_all(
        lp: &mut Loop,
        addresses: &[SocketAddr],
        connector: Option<&Connector>,
    ) -> (Ldap, Rc<RefCell<Option<Result<Ldap>>>>) {
        let slot: Rc<RefCell<Option<Result<Ldap>>>> = Rc::default();
        let put = Rc::clone(&slot);
        let done: Callback<Ldap> = Box::new(move |_, outcome| *put.borrow_mut() = Some(outcome));
        let ldap = add_peer(lp, connector.is_some(), connector, Some("localhost"), done);
        dial(
            lp,
            ldap,
            addresses
                .iter()
                .copied()
                .map(truenas_rds_common::event_loop::tcp)
                .collect(),
        );
        (ldap, slot)
    }

    fn wait<T>(lp: &mut Loop, slot: &Rc<RefCell<Option<T>>>) -> T {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(value) = slot.borrow_mut().take() {
                return value;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no answer within the timeout"
            );
            lp.turn(Some(Duration::from_millis(100))).unwrap();
        }
    }

    fn untrusted_server() -> (SocketAddr, std::thread::JoinHandle<()>) {
        use openssl::asn1::Asn1Time;
        use openssl::ec::{EcGroup, EcKey};
        use openssl::hash::MessageDigest;
        use openssl::nid::Nid;
        use openssl::pkey::PKey;
        use openssl::ssl::{SslAcceptor, SslMethod};
        use openssl::x509::{X509, X509NameBuilder};
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "localhost").unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&cert.build()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = acceptor.accept(stream);
        });
        (addr, server)
    }

    #[test]
    fn a_refused_address_gives_way_to_the_next() {
        let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
            return;
        };
        let refused = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let serving = listener.local_addr().unwrap();

        let (ldap, slot) = dial_all(&mut lp, &[refused, serving], None);
        assert_eq!(wait(&mut lp, &slot).unwrap(), ldap);
        let _accepted = listener.accept().unwrap();

        let (_, slot) = dial_all(&mut lp, &[refused, refused], None);
        match wait(&mut lp, &slot) {
            Err(Error::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused),
            other => panic!("expected the connect refused, got {other:?}"),
        }
    }

    #[test]
    fn a_failed_handshake_ends_the_connect() {
        let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
            return;
        };
        let next = TcpListener::bind("127.0.0.1:0").unwrap();
        next.set_nonblocking(true).unwrap();
        let (untrusted, server) = untrusted_server();
        let connector = Connector::builder().unwrap().build();
        let (_, slot) = dial_all(
            &mut lp,
            &[untrusted, next.local_addr().unwrap()],
            Some(&connector),
        );
        match wait(&mut lp, &slot) {
            Err(Error::Tls(truenas_ktls::Error::Certificate(_))) => {}
            other => panic!("expected the certificate refused, got {other:?}"),
        }
        server.join().unwrap();
        let tried = next.accept().map(|_| ());
        assert_eq!(
            tried.unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "the next address was tried"
        );
    }
}
