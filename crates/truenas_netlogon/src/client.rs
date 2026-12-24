// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The secure channel to a DC on a loop of `truenas_rds_common`, and the PAC check over it.
//!
//! [`Channel::open`] asks the DC's endpoint mapper for Netlogon's port. It tries the addresses of the DC's
//! name in their order until one takes the connection, and every later connection of the channel goes to that
//! address. On one connection it then runs NetrServerReqChallenge and NetrServerAuthenticate3 with AES
//! (MS-NRPC 3.1.4), which yield the session key, and it checks the server's credential and that the server
//! took AES and secure RPC. On a second connection it binds Netlogon's own security provider at the privacy
//! level (MS-NRPC 3.3), which every later call is sealed under. An opening that ends closes the connection
//! that it was using and sends nothing more. One call runs at a time on a channel, and each ends within the
//! DC's timeout. A call too long for the fragment that the DC takes is refused before it is sealed. A channel
//! whose connection closed, whose call could not be sealed, or whose call ended without an answer that checks
//! takes no more calls.
//!
//! [`Channel::verify_pac`] has the DC check the KDC signature of a PAC (MS-APDS 3.2.5.5) through generic
//! pass-through to its Kerberos package (MS-NRPC 3.2.4.1), with the request's data encrypted under the
//! session key as MS-NRPC 3.4.5.3.2 requires.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::rc::{Rc, Weak};
use std::time::{Duration, Instant};

use truenas_dns::client::Resolver;
use truenas_pac::Signed;
use truenas_rds_common::event_loop::{self, Dial, Dialing, Framer, Loop, later, tcp};
use truenas_ros::net::client::{Message, TimerId};
use truenas_ros::net::{CloseReason, ConnId, Framing};

use crate::epm;
use crate::ndr::Malformed;
use crate::nrpc;
use crate::pdu::{self, Call, EPM, NETLOGON};
use crate::schannel::{self, Role, Sealer};

/// Why the channel or a call over it failed.
#[derive(Debug)]
pub enum Error {
    /// The DC's name has no address.
    Resolve(truenas_dns::Error),
    /// A connection failed or a send did.
    Io(std::io::Error),
    /// A connection closed before its answer came.
    Closed(CloseReason),
    /// A PDU was refused, or the server answered with a fault.
    Pdu(pdu::Error),
    /// A stub did not decode.
    Ndr(Malformed),
    /// A key could not be made.
    Seal(schannel::Error),
    /// A call answered with this NTSTATUS.
    Status(u32),
    /// A call answered with this NTSTATUS and an Authoritative of FALSE, so the answer is not final (MS-NRPC
    /// 3.4.5.3.2). The call may be made again later or to another DC.
    NotAuthoritative(u32),
    /// A call is running on the channel already.
    Busy,
    /// The channel's connection has closed, so it takes no more calls.
    Ended,
    /// The server did not prove the session key, or did not take what the channel needs.
    Refused(&'static str),
    /// The channel or a call did not end in time.
    Timeout,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Resolve(err) => write!(f, "the DC's name: {err}"),
            Error::Io(err) => write!(f, "the connection to the DC: {err}"),
            Error::Closed(reason) => write!(f, "the DC closed the connection: {reason:?}"),
            Error::Pdu(err) => write!(f, "{err}"),
            Error::Ndr(err) => write!(f, "{err}"),
            Error::Seal(err) => write!(f, "{err}"),
            Error::Status(status) => write!(f, "the DC answered NTSTATUS 0x{status:08x}"),
            Error::NotAuthoritative(status) => write!(
                f,
                "the DC answered NTSTATUS 0x{status:08x} and not authoritatively"
            ),
            Error::Busy => write!(f, "a call is running on the secure channel already"),
            Error::Ended => write!(f, "the secure channel has closed"),
            Error::Refused(why) => write!(f, "the secure channel was refused: {why}"),
            Error::Timeout => write!(f, "the DC did not answer in time"),
        }
    }
}

impl std::error::Error for Error {}

/// What the secure channel hands each callback.
pub type Result<T> = std::result::Result<T, Error>;

type Callback<T> = Box<dyn FnOnce(&mut Loop, Result<T>)>;

/// The DC that a channel is opened to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dc {
    /// The DC's DNS name or its address, which the channel connects to.
    pub host: String,
    /// The DC's NetBIOS name, which each call names the DC by (MS-NRPC 3.5.4.5.1).
    pub name: String,
    /// The TCP port of the DC's endpoint mapper.
    pub port: u16,
    /// How long the channel's opening may take with the lookup of the DC's name, and how long each of its
    /// calls may take.
    pub timeout: Duration,
}

impl Dc {
    /// The DC at `host` whose NetBIOS name is `name`, with its endpoint mapper on port 135 (MS-RPCE 2.1.1.1)
    /// and a timeout of thirty seconds.
    pub fn new(host: &str, name: &str) -> Dc {
        Dc {
            host: host.to_owned(),
            name: name.to_owned(),
            port: epm::PORT,
            timeout: Duration::from_secs(30),
        }
    }
}

/// The member that opens the channel: its domain's and its own NetBIOS names and its account's NT hash.
#[derive(Clone)]
pub struct Machine {
    /// The domain's NetBIOS name.
    pub domain: String,
    /// The member's NetBIOS name, without the `$` of its account.
    pub computer: String,
    /// The NT hash of the machine account's password.
    pub nt_hash: [u8; 16],
}

impl std::fmt::Debug for Machine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Machine")
            .field("domain", &self.domain)
            .field("computer", &self.computer)
            .finish_non_exhaustive()
    }
}

const CONTEXT_ID: u32 = 1;
const STATUS_LOGON_FAILURE: u32 = 0xc000_006d;

struct Conn {
    conn: Option<ConnId>,
    waiting: Option<Callback<Vec<u8>>>,
}

type Shared = Rc<RefCell<Conn>>;

fn framer() -> Framer {
    Box::new(|received| match pdu::frame(received) {
        Some(length) if length >= pdu::HEADER_LEN => Framing::Complete {
            header_len: 0,
            body_len: length,
        },
        Some(_) => Framing::Invalid,
        None if received.is_empty() => Framing::Need(10),
        None => Framing::NeedInMessage(10 - received.len()),
    })
}

fn attach(lp: &mut Loop, conn: ConnId) -> Shared {
    let shared: Shared = Rc::new(RefCell::new(Conn {
        conn: Some(conn),
        waiting: None,
    }));
    let received = Rc::clone(&shared);
    lp.on_message(conn, move |lp, mut message: Message| {
        let bytes = message.body.take();
        let waiting = received.borrow_mut().waiting.take();
        if let Some(waiting) = waiting {
            waiting(lp, Ok(bytes));
        }
    });
    let closed = Rc::clone(&shared);
    lp.on_close(conn, move |lp, reason| {
        let waiting = {
            let mut conn = closed.borrow_mut();
            conn.conn = None;
            conn.waiting.take()
        };
        if let Some(waiting) = waiting {
            waiting(lp, Err(Error::Closed(reason)));
        }
    });
    shared
}

fn exchange(lp: &mut Loop, conn: &Shared, pdu: Vec<u8>, done: Callback<Vec<u8>>) {
    let Some(id) = conn.borrow().conn else {
        return later(lp, done, Err(Error::Ended));
    };
    conn.borrow_mut().waiting = Some(done);
    if let Err(error) = lp.send(id, pdu) {
        let waiting = conn.borrow_mut().waiting.take();
        if let Some(waiting) = waiting {
            later(lp, waiting, Err(Error::Io(error)));
        }
    }
}

fn close(lp: &mut Loop, conn: &Shared) {
    let id = conn.borrow_mut().conn.take();
    if let Some(id) = id {
        lp.close(id);
    }
}

fn abort(lp: &mut Loop, conn: &Shared) {
    let (id, waiting) = {
        let mut conn = conn.borrow_mut();
        (conn.conn.take(), conn.waiting.take())
    };
    drop(waiting);
    if let Some(id) = id {
        lp.close_now(id);
    }
}

/// An open secure channel to one DC.
pub struct Channel {
    conn: Shared,
    sealer: Rc<RefCell<Sealer>>,
    header_signing: bool,
    max_frag: u16,
    timeout: Duration,
    call_id: Cell<u32>,
    server: String,
    machine: Rc<Machine>,
}

impl std::fmt::Debug for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Channel")
            .field("server", &self.server)
            .field("header_signing", &self.header_signing)
            .finish_non_exhaustive()
    }
}

struct Opening {
    dc: Dc,
    deadline: Instant,
    machine: Rc<Machine>,
    timer: Option<TimerId>,
    dialing: Option<Dialing>,
    conn: Option<Weak<RefCell<Conn>>>,
    done: Option<Callback<Channel>>,
}

type Open = Rc<RefCell<Opening>>;

type Then = Box<dyn FnOnce(&mut Loop, Open, Shared, SocketAddr)>;

fn ended(open: &Open) -> bool {
    open.borrow().done.is_none()
}

fn fail(lp: &mut Loop, open: &Open, error: Error) {
    let (done, timer, dialing, conn) = {
        let mut open = open.borrow_mut();
        (
            open.done.take(),
            open.timer.take(),
            open.dialing.take(),
            open.conn.take(),
        )
    };
    if let Some(timer) = timer {
        lp.cancel_timer(timer);
    }
    if let Some(dialing) = dialing {
        dialing.abandon(lp);
    }
    if let Some(conn) = conn.and_then(|conn| conn.upgrade()) {
        abort(lp, &conn);
    }
    if let Some(done) = done {
        done(lp, Err(error));
    }
}

fn step(open: &Open, then: impl FnOnce(&mut Loop, Open, Result<Vec<u8>>) + 'static) -> Callback<Vec<u8>> {
    let open = Rc::clone(open);
    Box::new(move |lp, answer| {
        if !ended(&open) {
            then(lp, open, answer);
        }
    })
}

fn call(
    lp: &mut Loop,
    open: &Open,
    conn: &Shared,
    pdu: pdu::Result<Vec<u8>>,
    then: impl FnOnce(&mut Loop, Open, Result<Vec<u8>>) + 'static,
) {
    match pdu {
        Ok(pdu) => exchange(lp, conn, pdu, step(open, then)),
        Err(error) => fail(lp, open, Error::Pdu(error)),
    }
}

fn connect(lp: &mut Loop, open: Open, addresses: VecDeque<SocketAddr>, then: Then) {
    if ended(&open) {
        return;
    }
    let request = Dial {
        addresses: addresses.iter().copied().map(tcp).collect(),
        deadline: Some(open.borrow().deadline),
        ..Dial::default()
    };
    let dialed = Rc::clone(&open);
    let dialing = event_loop::dial(
        lp,
        request,
        framer,
        |_, _| {},
        move |lp, result| {
            dialed.borrow_mut().dialing = None;
            match result {
                Err(error) => fail(lp, &dialed, Error::Io(error)),
                Ok((conn, taken)) => {
                    let shared = attach(lp, conn);
                    dialed.borrow_mut().conn = Some(Rc::downgrade(&shared));
                    then(lp, dialed, shared, addresses[taken]);
                }
            }
        },
    );
    open.borrow_mut().dialing = Some(dialing);
}

fn status(status: u32) -> Result<()> {
    match status {
        0 => Ok(()),
        status => Err(Error::Status(status)),
    }
}

impl Channel {
    /// Open the channel to `dc` as `machine`, with the DC's name looked up through `resolver`. The first
    /// connection goes to the name's addresses in their order until one takes it, and the channel's other
    /// connections go to that address. Each address but the last has an equal share of what is left of the
    /// timeout to connect in, so an address that drops what is sent to it leaves time for the next. Each
    /// connection dials through `truenas_rds_common`'s `dial`, so where none of the loop's connections is
    /// free it waits for one, behind the dials of the loop that came before it. The opening ends within the
    /// DC's timeout, which counts from this call.
    pub fn open(
        lp: &mut Loop,
        resolver: &Resolver,
        dc: Dc,
        machine: Machine,
        done: impl FnOnce(&mut Loop, Result<Channel>) + 'static,
    ) {
        let host = dc.host.clone();
        let (port, timeout) = (dc.port, dc.timeout);
        let open: Open = Rc::new(RefCell::new(Opening {
            dc,
            deadline: Instant::now() + timeout,
            machine: Rc::new(machine),
            timer: None,
            dialing: None,
            conn: None,
            done: Some(Box::new(done)),
        }));
        let expired = Rc::clone(&open);
        let timer = lp.timer(timeout, move |lp| {
            expired.borrow_mut().timer = None;
            fail(lp, &expired, Error::Timeout);
        });
        open.borrow_mut().timer = Some(timer);
        resolver.resolve_name(lp, &host, move |lp, found| match found {
            Ok(found) => {
                let addresses = found
                    .addresses
                    .iter()
                    .map(|&address| SocketAddr::new(address, port))
                    .collect();
                map_port(lp, open, addresses);
            }
            Err(error) => fail(lp, &open, Error::Resolve(error)),
        });
    }

    /// Have the DC check the KDC signature of `pac`, a PAC whose server signature the caller has verified. It
    /// gives whether the DC holds the KDC signature to be its own, which is false where the DC answers
    /// STATUS_LOGON_FAILURE as MS-APDS 3.2.5.6 has it. Any other status is an error. An answer that is not
    /// authoritative is [`Error::NotAuthoritative`] whatever its status, since it is not the DC's final word
    /// on the PAC. The channel takes more calls after it. A check whose request is longer than the fragment
    /// that the DC takes is refused with [`pdu::Error::TooLong`], and the channel takes more calls. A check
    /// whose request cannot be sealed closes the channel.
    pub fn verify_pac(
        &self,
        lp: &mut Loop,
        pac: &Signed,
        done: impl FnOnce(&mut Loop, Result<bool>) + 'static,
    ) {
        let done: Callback<bool> = Box::new(done);
        if self.conn.borrow().conn.is_none() {
            return later(lp, done, Err(Error::Ended));
        }
        if self.conn.borrow().waiting.is_some() {
            return later(lp, done, Err(Error::Busy));
        }
        let call_id = self.call_id.get() + 1;
        let pdu = match self.sealed(pac, call_id) {
            Ok(pdu) => pdu,
            Err(error @ Error::Pdu(pdu::Error::TooLong(_))) => return later(lp, done, Err(error)),
            Err(error) => {
                close(lp, &self.conn);
                return later(lp, done, Err(error));
            }
        };
        self.call_id.set(call_id);
        let slot = Rc::new(RefCell::new(Some(done)));
        let expired = Rc::clone(&slot);
        let conn = Rc::clone(&self.conn);
        let timer = lp.timer(self.timeout, move |lp| {
            let Some(done) = expired.borrow_mut().take() else {
                return;
            };
            conn.borrow_mut().waiting = None;
            close(lp, &conn);
            done(lp, Err(Error::Timeout));
        });
        let sealer = Rc::clone(&self.sealer);
        let header_signing = self.header_signing;
        let conn = Rc::clone(&self.conn);
        exchange(
            lp,
            &self.conn,
            pdu,
            Box::new(move |lp, answer| {
                lp.cancel_timer(timer);
                let Some(done) = slot.borrow_mut().take() else {
                    return;
                };
                let validated = answer.and_then(|answer| {
                    let stub =
                        pdu::sealed_response(&answer, call_id, &mut sealer.borrow_mut(), header_signing)
                            .map_err(Error::Pdu)?;
                    nrpc::sam_logon_generic_answer(&stub).map_err(Error::Ndr)
                });
                let held = match validated {
                    Ok(validated) if !validated.authoritative => {
                        Err(Error::NotAuthoritative(validated.status))
                    }
                    Ok(validated) => match validated.status {
                        0 => Ok(true),
                        STATUS_LOGON_FAILURE => Ok(false),
                        status => Err(Error::Status(status)),
                    },
                    Err(error) => {
                        close(lp, &conn);
                        Err(error)
                    }
                };
                done(lp, held);
            }),
        );
    }

    fn sealed(&self, pac: &Signed, call_id: u32) -> Result<Vec<u8>> {
        let mut request = nrpc::verify_pac(pac.signature(), pac.kdc_signature_type(), pac.kdc_signature());
        self.sealer.borrow().encrypt(&mut request).map_err(Error::Seal)?;
        let stub = nrpc::sam_logon_generic(
            &self.server,
            &self.machine.computer,
            &self.machine.domain,
            "Kerberos",
            &request,
        );
        let mut confounder = [0; 8];
        openssl::rand::rand_bytes(&mut confounder).map_err(|err| Error::Io(io::Error::other(err)))?;
        let call = Call {
            call_id,
            context: 0,
            opnum: nrpc::SAM_LOGON_EX,
            stub: &stub,
        };
        let sealer = &mut self.sealer.borrow_mut();
        pdu::sealed_request(
            call,
            sealer,
            confounder,
            CONTEXT_ID,
            self.header_signing,
            self.max_frag,
        )
        .map_err(Error::Pdu)
    }

    /// Close the channel's connection.
    pub fn close(self, lp: &mut Loop) {
        close(lp, &self.conn);
    }
}

fn accepted(answer: Result<Vec<u8>>) -> Result<()> {
    answer.and_then(|answer| pdu::accepted(&answer, 1).map(drop).map_err(Error::Pdu))
}

fn map_port(lp: &mut Loop, open: Open, addresses: VecDeque<SocketAddr>) {
    let then: Then = Box::new(|lp, open, conn, address| {
        let mapper = Rc::clone(&conn);
        let bind = pdu::bind(pdu::BIND, 1, 0, EPM, None);
        call(lp, &open, &conn, bind, move |lp, open, answer| {
            if let Err(error) = accepted(answer) {
                return fail(lp, &open, error);
            }
            let request = pdu::request(Call {
                call_id: 2,
                context: 0,
                opnum: epm::EPT_MAP,
                stub: &epm::map(&NETLOGON),
            });
            let mapped = Rc::clone(&mapper);
            call(lp, &open, &mapper, request, move |lp, open, answer| {
                close(lp, &mapped);
                let port = answer.and_then(|answer| {
                    let stub = pdu::response(&answer, 2).map_err(Error::Pdu)?;
                    epm::port(&stub).map_err(Error::Ndr)
                });
                match port {
                    Ok(port) => authenticate(lp, open, SocketAddr::new(address.ip(), port)),
                    Err(error) => fail(lp, &open, error),
                }
            });
        });
    });
    connect(lp, open, addresses, then);
}

fn server_name(open: &Open) -> String {
    format!("\\\\{}", open.borrow().dc.name)
}

fn challenge() -> io::Result<[u8; 8]> {
    loop {
        let mut challenge = [0; 8];
        openssl::rand::rand_bytes(&mut challenge)?;
        if nrpc::usable_challenge(&challenge) {
            return Ok(challenge);
        }
    }
}

fn authenticate(lp: &mut Loop, open: Open, address: SocketAddr) {
    let then: Then = Box::new(|lp, open, conn, address| {
        let client = match challenge() {
            Ok(client) => client,
            Err(error) => return fail(lp, &open, Error::Io(error)),
        };
        let bound = Rc::clone(&conn);
        let bind = pdu::bind(pdu::BIND, 1, 0, NETLOGON, None);
        call(lp, &open, &conn, bind, move |lp, open, answer| {
            if let Err(error) = accepted(answer) {
                return fail(lp, &open, error);
            }
            let (server, computer) = (server_name(&open), open.borrow().machine.computer.clone());
            let request = pdu::request(Call {
                call_id: 2,
                context: 0,
                opnum: nrpc::REQ_CHALLENGE,
                stub: &nrpc::req_challenge(&server, &computer, &client),
            });
            let challenged = Rc::clone(&bound);
            call(lp, &open, &bound, request, move |lp, open, answer| {
                let challenge = answer.and_then(|answer| {
                    let stub = pdu::response(&answer, 2).map_err(Error::Pdu)?;
                    let (challenge, code) = nrpc::req_challenge_answer(&stub).map_err(Error::Ndr)?;
                    status(code).map(|()| challenge)
                });
                match challenge {
                    Ok(server_challenge) => {
                        authenticate3(lp, open, challenged, address, client, server_challenge)
                    }
                    Err(error) => fail(lp, &open, error),
                }
            });
        });
    });
    connect(lp, open, VecDeque::from([address]), then);
}

fn authenticate3(
    lp: &mut Loop,
    open: Open,
    conn: Shared,
    address: SocketAddr,
    client: [u8; 8],
    server_challenge: [u8; 8],
) {
    let machine = Rc::clone(&open.borrow().machine);
    let keys = schannel::session_key(&machine.nt_hash, &client, &server_challenge).and_then(|key| {
        let ours = schannel::credential(&key, &client)?;
        let theirs = schannel::credential(&key, &server_challenge)?;
        Ok((key, ours, theirs))
    });
    let (session_key, ours, theirs) = match keys {
        Ok(keys) => keys,
        Err(error) => return fail(lp, &open, Error::Seal(error)),
    };
    let stub = nrpc::authenticate3(
        &server_name(&open),
        &format!("{}$", machine.computer),
        &machine.computer,
        &ours,
        nrpc::MEMBER_FLAGS,
    );
    let request = pdu::request(Call {
        call_id: 3,
        context: 0,
        opnum: nrpc::AUTHENTICATE3,
        stub: &stub,
    });
    let answered = Rc::clone(&conn);
    call(lp, &open, &conn, request, move |lp, open, answer| {
        close(lp, &answered);
        let checked = answer.and_then(|answer| {
            let stub = pdu::response(&answer, 3).map_err(Error::Pdu)?;
            let authenticated = nrpc::authenticate3_answer(&stub).map_err(Error::Ndr)?;
            status(authenticated.status)?;
            if !openssl::memcmp::eq(&authenticated.credential, &theirs) {
                return Err(Error::Refused(
                    "the server's credential does not prove the session key",
                ));
            }
            if authenticated.flags & nrpc::MEMBER_FLAGS != nrpc::MEMBER_FLAGS {
                return Err(Error::Refused(
                    "a server that did not take AES, secure RPC and generic pass-through",
                ));
            }
            Ok(())
        });
        match checked {
            Ok(()) => seal(lp, open, address, session_key),
            Err(error) => fail(lp, &open, error),
        }
    });
}

fn negotiated(accepted: &pdu::Accepted<'_>) -> Result<()> {
    let Some(auth) = &accepted.auth else {
        return Err(Error::Refused("a bind_ack without Netlogon's negotiate response"));
    };
    if auth.auth_type != pdu::AUTH_NETLOGON
        || auth.auth_level != pdu::PRIVACY
        || auth.context_id != CONTEXT_ID
    {
        return Err(Error::Refused(
            "a bind_ack of another security provider, level or context",
        ));
    }
    if !nrpc::negotiated(auth.token) {
        return Err(Error::Refused("a bind_ack without Netlogon's negotiate response"));
    }
    Ok(())
}

fn seal(lp: &mut Loop, open: Open, address: SocketAddr, session_key: [u8; 16]) {
    let then: Then = Box::new(move |lp, open, conn, _| {
        let machine = Rc::clone(&open.borrow().machine);
        let token = nrpc::negotiate(&machine.domain, &machine.computer);
        let bound = Rc::clone(&conn);
        let bind = pdu::bind(pdu::BIND, 1, 0, NETLOGON, Some((CONTEXT_ID, &token)));
        call(lp, &open, &conn, bind, move |lp, open, answer| {
            let accepted = answer.and_then(|answer| {
                let accepted = pdu::accepted(&answer, 1).map_err(Error::Pdu)?;
                negotiated(&accepted)?;
                Ok((accepted.header_signing, accepted.max_recv_frag.min(pdu::MAX_FRAG)))
            });
            let (header_signing, max_frag) = match accepted {
                Ok(accepted) => accepted,
                Err(error) => return fail(lp, &open, error),
            };
            let server = server_name(&open);
            let (done, timer, timeout) = {
                let mut opening = open.borrow_mut();
                opening.conn = None;
                (opening.done.take(), opening.timer.take(), opening.dc.timeout)
            };
            if let Some(timer) = timer {
                lp.cancel_timer(timer);
            }
            let channel = Channel {
                conn: bound,
                sealer: Rc::new(RefCell::new(Sealer::new(session_key, Role::Client))),
                header_signing,
                max_frag,
                timeout,
                call_id: Cell::new(1),
                server,
                machine,
            };
            match done {
                Some(done) => done(lp, Ok(channel)),
                None => channel.close(lp),
            }
        });
    });
    connect(lp, open, VecDeque::from([address]), then);
}
