// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use super::{Framer, Loop, Url, frame};
use crate::extended::WHO_AM_I;
use crate::owned::{Attribute, Entry, Extended, Found, Modification, Query};
use crate::sasl::{self, ContextFlags, GssContext, GssInitiator, GssMechanism, Protection, Step};
use crate::schema::{RootDse, SUBSCHEMA_FILTER, Subschema};
use crate::{
    AddRequest, Change, Connection, Control, DerefAliases, Error, Event, ExtendedRequest, Filter, Framing,
    MessageId, ModifyDnRequest, ModifyOperation, ModifyRequest, Operation, PartialAttribute, Response,
    Result, SearchRequest, SearchResultEntry,
};
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::rc::Rc;
use std::time::Duration;
use truenas_dns::client::Resolver;
use truenas_ktls::{Connected, Connector};
use truenas_rds_common::event_loop::{Dial, Dialing, Outcome};
use truenas_ros::net::client::{JoinError, Message, TimerId};
use truenas_ros::net::{CloseReason, ConnId, ConnectOpts, ServerAddr};
use truenas_ros::secrets::scrub_vec;

const TIMEOUT: Duration = Duration::from_secs(30);

const RETRY: Duration = Duration::from_millis(5);

const PIECE: usize = 64 << 10;

const END_POINT_PREFIX: &[u8] = b"tls-server-end-point:";

/// A connection on a [`Loop`]. It is a handle, and the loop keeps the connection's state.
///
/// A request goes to the loop in parts of 64 KiB at most, and a part that the loop's send backlog has no room
/// for waits until it has, so a request larger than the backlog goes out whole and no operation fails for
/// want of room. An operation that does not end within the connection's timeout ends the connection, since a
/// server that does not answer in time is taken as lost. A failure of the transport, a response that does not
/// decode, a notice of disconnection and an unbind end it too. Every operation still waiting then fails, and
/// so does any later one. An error in a result leaves the connection as it was.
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

/// One response of a search that [`Ldap::search_each`] streams, as it arrives.
#[derive(Debug)]
#[non_exhaustive]
pub enum Streamed {
    /// An entry and the controls that came with it.
    Entry {
        /// The entry as the server sent it. A stream asks for no further part of an attribute, so an
        /// attribute that the server gave in parts holds only the part that [`Entry::range`] reports.
        entry: Entry,
        /// Its controls, such as the Sync State Control of RFC 4533 §2.3.
        controls: Vec<Control<'static>>,
    },
    /// The URIs of a continuation reference, RFC 4511 §4.5.3, which the client does not follow, and the
    /// controls that came with it.
    Reference {
        /// The URIs, which are none where a Sync State Control reports a reference unchanged or gone, RFC
        /// 4533 §3.3.2 and §3.4.2.
        uris: Vec<String>,
        /// Its controls.
        controls: Vec<Control<'static>>,
    },
    /// An intermediate response of RFC 4511 §4.13, such as the Sync Info Message of RFC 4533 §2.5, and the
    /// controls that came with it.
    Intermediate {
        /// The `responseName`.
        name: Option<String>,
        /// The `responseValue`.
        value: Option<Vec<u8>>,
        /// Its controls.
        controls: Vec<Control<'static>>,
    },
}

/// A search that [`Ldap::search_each`] streams, which [`Stream::abandon`] stops.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Stream {
    ldap: Ldap,
    id: MessageId,
}

impl Stream {
    /// Abandon the search, RFC 4511 §4.11. Its `done` runs with [`Error::State`], and neither its callback
    /// nor its `done` runs again. A search that has ended already is left as it was.
    pub fn abandon(self, lp: &mut Loop) {
        let Some(peer) = registry(lp).peers.get_mut(&self.ldap) else {
            return;
        };
        let Some(pending) = peer.pending.remove(&self.id) else {
            return;
        };
        let _ = peer.session.abandon(self.id);
        if let Some(timer) = pending.timer {
            lp.cancel_timer(timer);
        }
        flush(lp, self.ldap);
        pending
            .waiting
            .fail_later(lp, Error::State("the search was abandoned"));
    }
}

type EachOne = Box<dyn FnMut(&mut Loop, Streamed)>;
type Each = Rc<RefCell<EachOne>>;

enum Waiting {
    Search {
        entries: Vec<Entry>,
        references: Vec<Vec<String>>,
        done: Callback<Found>,
    },
    Stream {
        each: Each,
        done: Callback<Vec<Control<'static>>>,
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
            Waiting::Stream { done, .. } => done(lp, Err(error)),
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

type Registered = truenas_rds_common::event_loop::Handshake<Connected, Error>;

impl Handshake {
    fn on(self, lp: &mut Loop, conn: ConnId) -> Registered {
        truenas_rds_common::event_loop::on_tls_handshake(lp, conn, move |fd| self.run(fd))
    }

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
    dialing: Option<Dialing>,
    handshake: Option<Registered>,
    up: bool,
    closing: bool,
    error: Option<Error>,
    binding: Option<Vec<u8>>,
    sasl_max: Rc<Cell<Option<u32>>>,
    timeout: Option<Duration>,
    connected: Option<Callback<Ldap>>,
    tls: Option<Callback<()>>,
    pending: HashMap<MessageId, Pending>,
    unsent: Unsent,
    resend: Option<TimerId>,
}

#[derive(Default)]
struct Unsent {
    pdus: VecDeque<Vec<u8>>,
    sent: usize,
}

impl Drop for Unsent {
    fn drop(&mut self) {
        self.pdus.iter_mut().for_each(scrub_vec);
    }
}

enum After {
    Rest,
    Wait,
    Close,
    CloseNow,
}

struct Registry {
    next: u64,
    peers: HashMap<Ldap, Peer>,
}

fn registry(lp: &mut Loop) -> &mut Registry {
    if lp.local::<Registry>().is_none() {
        lp.insert_local(Registry {
            next: 0,
            peers: HashMap::new(),
        });
    }
    lp.local_mut::<Registry>()
        .unwrap_or_else(|| unreachable!("the registry is set up above"))
}

fn peer(lp: &Loop, ldap: Ldap) -> Option<&Peer> {
    lp.local::<Registry>()?.peers.get(&ldap)
}

pub(crate) fn is_present(lp: &Loop, ldap: Ldap) -> bool {
    peer(lp, ldap).is_some()
}

pub(crate) fn binds(lp: &Loop, ldap: Ldap) -> Option<u64> {
    peer(lp, ldap).map(|peer| peer.session.binds())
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
            dialing: None,
            handshake: None,
            up: false,
            closing: false,
            error: None,
            binding: None,
            sasl_max: Rc::default(),
            timeout: Some(TIMEOUT),
            connected: Some(done),
            tls: None,
            pending: HashMap::new(),
            unsent: Unsent::default(),
            resend: None,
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
    /// The connect dials through [`dial`](truenas_rds_common::event_loop::dial), so one that finds the loop's
    /// connections all in use waits for a place behind the dials of the loop that came before it, until the
    /// connection's timeout runs out, and so does one that finds other dials waiting. While it waits, the
    /// loop's evictor is asked for a place through
    /// [`make_room`](truenas_rds_common::event_loop::make_room). On a loop that a [`Pool`](super::Pool) has
    /// taken a request on, that unbinds the connection that has been idle longest in any pool of the loop,
    /// whenever no connection that an eviction let go is still closing.
    ///
    /// The connection is returned at once, so it can be closed or unbound before `done` runs, which ends the
    /// connect at once.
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
        if let Some(dialing) = peer.dialing {
            dialing.set_wait(lp, wait);
        }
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

    /// Bind as the entry `dn` with its password and the request controls `controls`, and run `done` with the
    /// bind's response and its controls whatever its result. A refused bind's controls reach the caller, as
    /// those of the password policy of draft-behera-ldap-password-policy-11 §9.1 do.
    pub fn bind_simple_with(
        self,
        lp: &mut Loop,
        dn: &str,
        password: &[u8],
        controls: &[Control<'_>],
        done: impl FnOnce(&mut Loop, Result<Done>) + 'static,
    ) {
        start(
            lp,
            self,
            |c| c.bind_simple_with(dn, password, controls),
            Waiting::Done(Box::new(done)),
        );
    }

    /// Bind as what the transport proved, which is the peer of a Unix socket or a TLS client certificate
    /// (SASL EXTERNAL).
    pub fn bind_external(self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<()>) + 'static) {
        start(lp, self, |c| c.bind_external(""), success(done));
    }

    /// Bind with Kerberos (SASL GSSAPI) as the principal of the credential cache `ccache`, or of the default
    /// one, to the `ldap` service of the connection's host. Without TLS the bind sets up a security layer
    /// that seals what follows, and over TLS it carries the TLS channel binding.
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
    /// Over TLS the bind carries the TLS channel binding.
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
        let binding = self.channel_binding(lp);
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

    /// Run `each` with every entry, continuation reference and intermediate response of `query` as it
    /// arrives, with the controls that came with each, and then `done` with the controls of the search's
    /// done. A result other than success is the error. Nothing is held back, so a search as large as a
    /// directory takes no more memory than one response. No time limit of the connection applies, since a
    /// search such as a persistent one runs until the server ends it or [`Stream::abandon`] stops it. It
    /// gives `None` where the search could not start, and `done` then runs with the error.
    pub fn search_each(
        self,
        lp: &mut Loop,
        query: &Query<'_>,
        each: impl FnMut(&mut Loop, Streamed) + 'static,
        done: impl FnOnce(&mut Loop, Result<Vec<Control<'static>>>) + 'static,
    ) -> Option<Stream> {
        let each: EachOne = Box::new(each);
        let waiting = Waiting::Stream {
            each: Rc::new(RefCell::new(each)),
            done: Box::new(done),
        };
        let request = match search_request(query) {
            Ok(request) => request,
            Err(error) => {
                waiting.fail_later(lp, error);
                return None;
            }
        };
        let id = start_with(lp, self, |c| c.search(&request, query.controls), waiting, false)?;
        Some(Stream { ldap: self, id })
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

    /// Rename or move the entry `dn` (RFC 4511 §4.9). Its RDN becomes `new_rdn`, the old RDN's values stay
    /// in the entry only where `delete_old_rdn` is false, and the entry goes under `new_superior` where one
    /// is given.
    pub fn modify_dn(
        self,
        lp: &mut Loop,
        dn: &str,
        new_rdn: &str,
        delete_old_rdn: bool,
        new_superior: Option<&str>,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let request = ModifyDnRequest {
            dn: Cow::Borrowed(dn),
            new_rdn: Cow::Borrowed(new_rdn),
            delete_old_rdn,
            new_superior: new_superior.map(Cow::Borrowed),
        };
        start(lp, self, |c| c.modify_dn(&request, &[]), success(done));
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

    /// Read the root DSE (RFC 4512 §5.1) with every attribute that [`RootDse`] holds. A server that gives no
    /// entry for it gives an empty one.
    pub fn root_dse(self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<RootDse>) + 'static) {
        let query = Query {
            attributes: RootDse::ATTRIBUTES,
            ..Query::new("", crate::Scope::Base, "(objectClass=*)")
        };
        self.read_entry(lp, &query, RootDse::from_entry, done);
    }

    /// Read the descriptions that the subschema entry `dn` holds, with the search that RFC 4512 §4.4 has a
    /// client make. The root DSE's `subschemaSubentry` names the entry that controls it. A server that gives
    /// no entry gives an empty subschema. An attribute that the server gives only a part of, as [MS-ADTS]
    /// 3.1.1.3.1.3.3 has it, is read whole as [`rest_of_values`](Self::rest_of_values) reads it.
    pub fn subschema(
        self,
        lp: &mut Loop,
        dn: &str,
        done: impl FnOnce(&mut Loop, Result<Subschema>) + 'static,
    ) {
        let query = Query {
            attributes: Subschema::ATTRIBUTES,
            ..Query::new(dn, crate::Scope::Base, SUBSCHEMA_FILTER)
        };
        self.search(lp, &query, move |lp, found| {
            let entry = match found {
                Ok(found) => found.entries.into_iter().next(),
                Err(error) => return done(lp, Err(error)),
            };
            let Some(entry) = entry else {
                return done(lp, Ok(Subschema::default()));
            };
            let parse: Callback<Entry> =
                Box::new(move |lp, entry| done(lp, entry.and_then(|entry| Subschema::from_entry(&entry))));
            self.whole_attributes(lp, entry, Subschema::ATTRIBUTES, parse);
        });
    }

    fn read_entry<T: Default + 'static>(
        self,
        lp: &mut Loop,
        query: &Query<'_>,
        parse: fn(&Entry) -> Result<T>,
        done: impl FnOnce(&mut Loop, Result<T>) + 'static,
    ) {
        self.search(lp, query, move |lp, found| {
            let read = found.and_then(|found| found.entries.first().map_or(Ok(T::default()), parse));
            done(lp, read);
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
    /// During a bind or StartTLS, when RFC 4511 §4.2.1 and §4.14.1 let no request go out, the connection
    /// closes without one. A connect that has not ended fails as [`close`](Self::close) fails it. Operations
    /// still waiting fail.
    pub fn unbind(self, lp: &mut Loop) {
        let Some(peer) = registry(lp).peers.get_mut(&self) else {
            return;
        };
        if !peer.up {
            return self.close(lp);
        }
        if !peer.closing && peer.error.is_none() && peer.session.unbind().is_err() {
            peer.closing = true;
            if let Some(conn) = peer.conn {
                lp.close(conn);
            }
            return;
        }
        flush(lp, self);
    }

    /// Close the connection at once, dropping what it has not sent. Operations still waiting fail, and so
    /// does a connect that has not ended, at once, though a dial that the loop has begun keeps its place on
    /// the loop until it ends.
    pub fn close(self, lp: &mut Loop) {
        let registry = registry(lp);
        let Some(peer) = registry.peers.get_mut(&self) else {
            return;
        };
        peer.error
            .get_or_insert(Error::State("the connection was closed"));
        let (up, conn, dialing) = (peer.up, peer.conn, peer.dialing.take());
        let connecting = if up { None } else { peer.connected.take() };
        if !up {
            registry.peers.remove(&self);
        }
        if let Some(dialing) = dialing {
            dialing.abandon(lp);
        }
        if let Some(conn) = conn.filter(|_| up) {
            lp.close_now(conn);
        }
        if let Some(done) = connecting {
            later(lp, done, Err(Error::State("the connection was closed")));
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
    start_with(lp, ldap, operation, waiting, true);
}

fn start_with(
    lp: &mut Loop,
    ldap: Ldap,
    operation: impl FnOnce(&mut Connection) -> Result<MessageId>,
    waiting: Waiting,
    timed: bool,
) -> Option<MessageId> {
    let started = match registry(lp).peers.get_mut(&ldap) {
        None => Err(Error::State("no such connection")),
        Some(peer) if !peer.up || peer.closing || peer.error.is_some() => {
            Err(Error::State("the connection is not up"))
        }
        Some(peer) => operation(&mut peer.session).map(|id| (id, peer.timeout)),
    };
    match started {
        Ok((id, timeout)) => {
            let timer = timeout
                .filter(|_| timed)
                .map(|after| lp.timer(after, move |lp| expired(lp, ldap, id)));
            if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
                peer.pending.insert(id, Pending { timer, waiting });
            }
            flush(lp, ldap);
            Some(id)
        }
        Err(error) => {
            waiting.fail_later(lp, error);
            None
        }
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

fn dial(lp: &mut Loop, ldap: Ldap, addresses: VecDeque<ServerAddr>) {
    let timeout = lp.config().tls_handshake_timeout;
    let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
        return;
    };
    let tls = peer.ldaps.clone();
    let host = peer.host.clone().unwrap_or_default();
    let sasl_max = Rc::clone(&peer.sasl_max);
    let request = Dial {
        addresses,
        opts: match tls {
            Some(_) => ConnectOpts::default().tls(),
            None => ConnectOpts::default(),
        },
        wait: peer.timeout,
        ..Dial::default()
    };
    let framer = move || -> Framer {
        let sasl_max = Rc::clone(&sasl_max);
        Box::new(move |buf| frame::delimit(buf, sasl_max.get()))
    };
    let started = move |lp: &mut Loop, conn| {
        let Some(connector) = tls.clone() else {
            return;
        };
        let handshake = Handshake {
            connector,
            host: host.clone(),
            timeout,
        };
        let registered = handshake.on(lp, conn);
        if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
            peer.handshake = Some(registered);
        }
    };
    let dialing = truenas_rds_common::event_loop::dial(lp, request, framer, started, move |lp, result| {
        connected(lp, ldap, result)
    });
    if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
        peer.dialing = Some(dialing);
    }
}

fn connected(lp: &mut Loop, ldap: Ldap, result: io::Result<(ConnId, usize)>) {
    let handshake = registry(lp).peers.get_mut(&ldap).and_then(|peer| {
        peer.dialing = None;
        peer.handshake.take()
    });
    let outcome = handshake.and_then(|handshake| handshake.take(lp));
    match result {
        Ok((conn, _)) => {
            let registry = registry(lp);
            let Some(peer) = registry.peers.get_mut(&ldap) else {
                lp.close_now(conn);
                return;
            };
            peer.conn = Some(conn);
            peer.binding = match outcome {
                Some(Outcome::Ran(Ok(connected))) => binding(connected),
                _ => None,
            };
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
        Err(error) => {
            let error = match outcome {
                Some(Outcome::Ran(Err(error))) => error,
                Some(Outcome::Refused(error)) => Error::Io(error),
                _ => registry(lp)
                    .peers
                    .get_mut(&ldap)
                    .and_then(|peer| peer.error.take())
                    .unwrap_or(Error::Io(error)),
            };
            end_connect(lp, ldap, error);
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
            Event::Entry { id, entry, controls } => match peer.pending.get_mut(&id) {
                Some(Pending {
                    waiting: Waiting::Search { entries, .. },
                    ..
                }) => entries.push(owned_entry(entry)),
                Some(Pending {
                    waiting: Waiting::Stream { each, .. },
                    ..
                }) => {
                    let streamed = Streamed::Entry {
                        entry: owned_entry(entry),
                        controls,
                    };
                    return Some(streaming(each, streamed));
                }
                _ => {}
            },
            Event::Reference { id, uris, controls } => match peer.pending.get_mut(&id) {
                Some(Pending {
                    waiting: Waiting::Search { references, .. },
                    ..
                }) => references.push(uris),
                Some(Pending {
                    waiting: Waiting::Stream { each, .. },
                    ..
                }) => return Some(streaming(each, Streamed::Reference { uris, controls })),
                _ => {}
            },
            Event::Intermediate {
                id,
                response,
                controls,
            } => {
                if let Some(Pending {
                    waiting: Waiting::Stream { each, .. },
                    ..
                }) = peer.pending.get_mut(&id)
                {
                    let streamed = Streamed::Intermediate {
                        name: response.name.map(Cow::into_owned),
                        value: response.value.map(Cow::into_owned),
                        controls,
                    };
                    return Some(streaming(each, streamed));
                }
            }
            Event::Unsolicited(_) => {}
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
                    (_, Waiting::Stream { done, .. }) => Box::new(move |lp| {
                        done(lp, response.result().success().map(|()| controls));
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
    let handshake = Handshake {
        connector,
        host,
        timeout,
    };
    let registered = handshake.on(lp, conn);
    if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
        peer.handshake = Some(registered);
    }
    if let Err(err) = lp.start_tls(conn, move |lp, result| tls_started(lp, ldap, result)) {
        let handshake = registry(lp).peers.get_mut(&ldap).and_then(|peer| {
            peer.error.get_or_insert(Error::Io(err));
            peer.handshake.take()
        });
        if let Some(handshake) = handshake {
            handshake.take(lp);
        }
        lp.close_now(conn);
    }
}

fn tls_started(lp: &mut Loop, ldap: Ldap, result: std::result::Result<(), CloseReason>) {
    let Some((conn, handshake)) = registry(lp)
        .peers
        .get_mut(&ldap)
        .and_then(|peer| Some((peer.conn?, peer.handshake.take())))
    else {
        return;
    };
    let outcome = handshake.and_then(|handshake| handshake.take(lp));
    let registry = registry(lp);
    let Some(peer) = registry.peers.get_mut(&ldap) else {
        return;
    };
    let Some(done) = peer.tls.take() else {
        return;
    };
    let connected = match (result, outcome) {
        (Ok(()), Some(Outcome::Ran(Ok(connected)))) => connected,
        (Ok(()), _) => {
            peer.error
                .get_or_insert(Error::State("TLS is up without a handshake's report"));
            peer.tls = Some(done);
            lp.close_now(conn);
            return;
        }
        (Err(_), Some(Outcome::Ran(Err(error)))) => return done(lp, Err(error)),
        (Err(_), Some(Outcome::Refused(error))) => return done(lp, Err(Error::Io(error))),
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
    let piece = PIECE.min(lp.config().max_send_backlog).max(1);
    let (conn, mut unsent) = {
        let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
            return;
        };
        let Some(conn) = peer.conn.filter(|_| peer.up) else {
            return;
        };
        while let Some(pdu) = peer.session.transmit() {
            peer.unsent.pdus.push_back(pdu);
        }
        peer.sasl_max.set(match peer.session.framing() {
            Framing::Sasl { max } => Some(max),
            Framing::Ber => None,
        });
        (conn, std::mem::take(&mut peer.unsent))
    };
    let handed = hand_over(lp, conn, &mut unsent, piece);
    let Some(peer) = registry(lp).peers.get_mut(&ldap) else {
        return;
    };
    let ending = (peer.session.is_closed() || peer.error.is_some()) && !peer.closing;
    let after = match handed {
        Ok(()) if ending => After::Close,
        Ok(()) => After::Rest,
        Err(err) if err.kind() == io::ErrorKind::WouldBlock && peer.error.is_none() => After::Wait,
        Err(_) => After::CloseNow,
    };
    if matches!(after, After::Close | After::CloseNow) {
        peer.closing = true;
    }
    if !matches!(after, After::CloseNow) {
        peer.unsent = unsent;
    }
    let resend = peer.resend.is_none();
    match after {
        After::Rest => {}
        After::Wait if resend => {
            let timer = lp.timer(RETRY, move |lp| resend_unsent(lp, ldap));
            if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
                peer.resend = Some(timer);
            }
        }
        After::Wait => {}
        After::Close => lp.close(conn),
        After::CloseNow => lp.close_now(conn),
    }
}

fn hand_over(lp: &mut Loop, conn: ConnId, unsent: &mut Unsent, piece: usize) -> io::Result<()> {
    while let Some(pdu) = unsent.pdus.front() {
        let len = pdu.len();
        let end = len.min(unsent.sent + piece);
        lp.send(conn, pdu[unsent.sent..end].to_vec())?;
        unsent.sent = end;
        if end == len {
            if let Some(mut sent) = unsent.pdus.pop_front() {
                scrub_vec(&mut sent);
            }
            unsent.sent = 0;
        }
    }
    Ok(())
}

fn resend_unsent(lp: &mut Loop, ldap: Ldap) {
    if let Some(peer) = registry(lp).peers.get_mut(&ldap) {
        peer.resend = None;
    }
    flush(lp, ldap);
}

fn closed(lp: &mut Loop, ldap: Ldap, reason: CloseReason) {
    let Some(mut peer) = registry(lp).peers.remove(&ldap) else {
        return;
    };
    if let Some(handshake) = peer.handshake.take() {
        handshake.take(lp);
    }
    if let Some(timer) = peer.resend.take() {
        lp.cancel_timer(timer);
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

fn streaming(each: &Each, streamed: Streamed) -> Call {
    let each = Rc::clone(each);
    Box::new(move |lp| (each.borrow_mut())(lp, streamed))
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

    /// [`Ldap::connect`]: a connect that fails forgets its handshake.
    #[test]
    fn a_refused_ldaps_connect_leaves_no_handshake_waiting() {
        let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
            return;
        };
        let refused = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let connector = Connector::builder().unwrap().build();
        let (_, slot) = dial_all(&mut lp, &[refused, refused], Some(&connector));
        match wait(&mut lp, &slot) {
            Err(Error::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused),
            other => panic!("expected the connect refused, got {other:?}"),
        }
        assert_eq!(truenas_rds_common::event_loop::tls_handshakes_waiting(&lp), 0);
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
