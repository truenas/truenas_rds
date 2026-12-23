// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [`update()`]: a dynamic update of RFC 2136 on a loop of `truenas_ros`'s io_uring client, signed with
//! GSS-TSIG of RFC 3645.
//!
//! The update holds one TCP connection to the server for its whole exchange. It sets up a GSS-API context
//! under Kerberos with `DNS@<server>`, carrying each token in a TKEY query of RFC 2930 under a key name of
//! its own, then sends the update signed with the context's MIC as the TSIG of RFC 8945, and verifies the
//! answer's TSIG over the request's MAC. A context step runs on the loop's pool, since it may ask the KDC.
//! The context asks for mutual authentication, integrity and replay detection.
//!
//! A server's last TKEY answer must be signed where the client finished its side first, RFC 3645 §3.1.3.1,
//! and it is verified wherever it is signed. An answer is held to RFC 8945 §5.4. It must carry a TSIG under
//! the same key and algorithm, whose MIC verifies and whose time lies within its fudge of the clock. An
//! unsigned answer that reports an error gives the server's response code. The update's callback never runs
//! before the call that started it returns.

use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use truenas_gssapi::{Context, ContextFlags, Initiator, InitiatorCred, Name, Oid, Step};
use truenas_ros::net::client::{JoinError, Message, TimerId};
use truenas_ros::net::{CloseReason, ConnId, ConnectOpts};

use crate::client::{Framer, Loop, tcp_frame};
use crate::error::{Error, Result};
use crate::message::{self, RCODE_NOERROR};
use crate::update::{
    self, Change, FUDGE, GSS_TSIG, OPCODE_UPDATE, Prerequisite, Signed, TKEY_MODE_GSSAPI, TYPE_TKEY, Tkey,
    Tsig,
};
use truenas_rds_common::event_loop::{later, random, tcp};

const KEY_LIFETIME: u32 = 86_400;

/// A signed update of a zone at one server.
pub struct Update {
    /// The server's address, port included.
    pub server: SocketAddr,
    /// The server's host name, which names its GSS-API service as `DNS@<name>`.
    pub server_name: String,
    /// The zone to update.
    pub zone: String,
    /// What must hold for the update to apply.
    pub prerequisites: Vec<Prerequisite>,
    /// The changes to make.
    pub changes: Vec<Change>,
    /// The credential to start the context with, or the default credential cache where `None`.
    pub credential: Option<InitiatorCred>,
    /// The time the whole exchange may take.
    pub timeout: Duration,
}

impl std::fmt::Debug for Update {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Update")
            .field("server", &self.server)
            .field("server_name", &self.server_name)
            .field("zone", &self.zone)
            .field("prerequisites", &self.prerequisites)
            .field("changes", &self.changes)
            .field("credential", &self.credential.is_some())
            .field("timeout", &self.timeout)
            .finish()
    }
}

type Done = Box<dyn FnOnce(&mut Loop, Result<()>)>;
type Then = Box<dyn FnOnce(&mut Loop, Vec<u8>)>;

struct Exchange {
    conn: Option<ConnId>,
    key_name: String,
    zone: String,
    prerequisites: Vec<Prerequisite>,
    changes: Vec<Change>,
    initiator: Option<Initiator>,
    owed: Option<Context>,
    context: Option<Context>,
    last_signed: Option<Signed>,
    waiting: Option<(u16, Then)>,
    timer: Option<TimerId>,
    done: Option<Done>,
}

type Shared = Rc<RefCell<Exchange>>;

/// Send `request` and run `done` with the outcome: `Ok` where the server applied the update and signed its
/// answer with the context, and the server's response code, TSIG or TKEY error otherwise.
pub fn update(lp: &mut Loop, request: Update, done: impl FnOnce(&mut Loop, Result<()>) + 'static) {
    let Update {
        server,
        server_name,
        zone,
        prerequisites,
        changes,
        credential,
        timeout,
    } = request;
    let exchange: Shared = Rc::new(RefCell::new(Exchange {
        conn: None,
        key_name: String::new(),
        zone,
        prerequisites,
        changes,
        initiator: None,
        owed: None,
        context: None,
        last_signed: None,
        waiting: None,
        timer: None,
        done: Some(Box::new(done)),
    }));
    let started = start(lp, &exchange, server, &server_name, credential);
    let at = Rc::clone(&exchange);
    match started {
        Ok(()) => {
            let timer = lp.timer(timeout, move |lp| {
                at.borrow_mut().timer = None;
                finish(lp, &at, Err(Error::Timeout { errors: Vec::new() }));
            });
            exchange.borrow_mut().timer = Some(timer);
        }
        Err(err) => {
            later(lp, move |lp, err| finish(lp, &at, Err(err)), err);
        }
    }
}

fn start(
    lp: &mut Loop,
    exchange: &Shared,
    server: SocketAddr,
    server_name: &str,
    credential: Option<InitiatorCred>,
) -> Result<()> {
    let target =
        Name::import(format!("DNS@{server_name}"), &Oid::nt_hostbased_service()).map_err(Error::Gss)?;
    let flags = ContextFlags::MUTUAL | ContextFlags::INTEG | ContextFlags::REPLAY;
    let mut initiator = Initiator::new(target, &Oid::krb5()).with_flags(flags);
    if let Some(credential) = credential {
        initiator = initiator.with_credential(credential);
    }
    let mut key = String::new();
    for byte in random::<16>(lp)? {
        key.push_str(&format!("{byte:02x}"));
    }
    {
        let mut held = exchange.borrow_mut();
        held.key_name = key;
        held.initiator = Some(initiator);
    }
    let addr = tcp(server);
    let framer: Framer = Box::new(tcp_frame);
    let up = Rc::clone(exchange);
    let conn = lp.connect(
        addr,
        ConnectOpts::default(),
        framer,
        move |lp, result| match result {
            Ok(conn) => connected(lp, &up, conn),
            Err(errno) => finish(lp, &up, Err(Error::Io(errno.into()))),
        },
    )?;
    exchange.borrow_mut().conn = Some(conn);
    Ok(())
}

fn connected(lp: &mut Loop, exchange: &Shared, conn: ConnId) {
    if exchange.borrow().done.is_none() {
        return lp.close_now(conn);
    }
    if !lp.config().match_replies {
        let at = Rc::clone(exchange);
        lp.on_message(conn, move |lp, message| received(lp, &at, message));
    }
    let at = Rc::clone(exchange);
    lp.on_close(conn, move |lp, reason| closed(lp, &at, reason));
    step(lp, exchange, Vec::new());
}

fn step(lp: &mut Loop, exchange: &Shared, token: Vec<u8>) {
    let Some(mut initiator) = exchange.borrow_mut().initiator.take() else {
        return;
    };
    let at = Rc::clone(exchange);
    lp.offload(
        move || {
            let step = initiator.step(&token);
            (initiator, step)
        },
        move |lp, outcome| stepped(lp, &at, outcome),
    );
}

fn stepped(
    lp: &mut Loop,
    exchange: &Shared,
    outcome: std::result::Result<(Initiator, truenas_gssapi::Result<Step>), JoinError>,
) {
    let (initiator, step) = match outcome {
        Ok(stepped) => stepped,
        Err(JoinError::Panic(payload)) => std::panic::resume_unwind(payload),
        Err(err) => {
            let err = std::io::Error::other(format!("the GSS-API step: {err:?}"));
            return finish(lp, exchange, Err(Error::Io(err)));
        }
    };
    match step {
        Err(err) => finish(lp, exchange, Err(Error::Gss(err))),
        Ok(Step::Continue { token }) => {
            exchange.borrow_mut().initiator = Some(initiator);
            negotiate(lp, exchange, token);
        }
        Ok(Step::Complete { token }) if !token.is_empty() => match initiator.into_context() {
            Ok(context) => {
                exchange.borrow_mut().owed = Some(context);
                negotiate(lp, exchange, token);
            }
            Err(err) => finish(lp, exchange, Err(Error::Gss(err))),
        },
        Ok(Step::Complete { .. }) => match initiator.into_context() {
            Ok(context) => established(lp, exchange, context, false),
            Err(err) => finish(lp, exchange, Err(Error::Gss(err))),
        },
    }
}

fn negotiate(lp: &mut Loop, exchange: &Shared, token: Vec<u8>) {
    let now = seconds();
    let tkey = Tkey {
        algorithm: GSS_TSIG.to_owned(),
        inception: now as u32,
        expiration: (now as u32).wrapping_add(KEY_LIFETIME),
        mode: TKEY_MODE_GSSAPI,
        error: 0,
        key: token,
        other: Vec::new(),
    };
    let id = match random::<2>(lp) {
        Ok(bytes) => u16::from_be_bytes(bytes),
        Err(err) => return finish(lp, exchange, Err(Error::Io(err))),
    };
    let key_name = exchange.borrow().key_name.clone();
    let query = match update::tkey_query(id, &key_name, &tkey) {
        Ok(query) => query,
        Err(err) => return finish(lp, exchange, Err(err)),
    };
    send(
        lp,
        exchange,
        id,
        query,
        Box::new({
            let at = Rc::clone(exchange);
            move |lp, answer| negotiated(lp, &at, id, answer)
        }),
    );
}

fn negotiated(lp: &mut Loop, exchange: &Shared, id: u16, answer: Vec<u8>) {
    let checked = (|| -> Result<(Vec<u8>, Option<Signed>)> {
        let read = update::answer(&answer)?;
        if read.id != id {
            return Err(Error::Malformed("an answer to another query"));
        }
        if read.rcode != RCODE_NOERROR {
            return Err(Error::Rejected { rcode: read.rcode });
        }
        let response = message::parse(&answer)?;
        let key_name = exchange.borrow().key_name.clone();
        let record = response
            .answers
            .iter()
            .find(|record| record.data.rtype() == TYPE_TKEY && message::same_name(&record.name, &key_name))
            .ok_or(Error::Malformed("a TKEY answer without its key's record"))?;
        let message::Data::Other { bytes, .. } = &record.data else {
            return Err(Error::Malformed("a TKEY record that does not decode"));
        };
        let tkey = Tkey::decode(bytes)?;
        if tkey.error != 0 {
            return Err(Error::Refused { error: tkey.error });
        }
        if tkey.mode != TKEY_MODE_GSSAPI {
            return Err(Error::Malformed("a TKEY answer of another mode"));
        }
        Ok((tkey.key, read.signed))
    })();
    match checked {
        Ok((token, signed)) => {
            let owed = {
                let mut held = exchange.borrow_mut();
                held.last_signed = signed;
                held.owed.take()
            };
            match owed {
                Some(context) => established(lp, exchange, context, true),
                None => step(lp, exchange, token),
            }
        }
        Err(err) => finish(lp, exchange, Err(err)),
    }
}

fn established(lp: &mut Loop, exchange: &Shared, mut context: Context, signature_required: bool) {
    let last = exchange.borrow_mut().last_signed.take();
    let key_name = exchange.borrow().key_name.clone();
    let checked = match last {
        Some(signed) => verify(&mut context, &signed, &key_name, None),
        None if signature_required => Err(Error::Unverified("an unsigned answer to the last TKEY query")),
        None => Ok(()),
    };
    if let Err(err) = checked {
        return finish(lp, exchange, Err(err));
    }
    let id = match random::<2>(lp) {
        Ok(bytes) => u16::from_be_bytes(bytes),
        Err(err) => return finish(lp, exchange, Err(Error::Io(err))),
    };
    let signed = (|| -> Result<(Vec<u8>, Vec<u8>)> {
        let held = exchange.borrow();
        let unsigned = update::message(id, &held.zone, &held.prerequisites, &held.changes)?;
        let mut tsig = Tsig {
            algorithm: GSS_TSIG.to_owned(),
            time_signed: seconds(),
            fudge: FUDGE,
            mac: Vec::new(),
            original_id: id,
            error: 0,
            other: Vec::new(),
        };
        let input = update::mac_input(&unsigned, &held.key_name, &tsig, None)?;
        tsig.mac = context.get_mic(&input).map_err(Error::Gss)?;
        let message = update::signed(&unsigned, &held.key_name, &tsig)?;
        Ok((message, tsig.mac))
    })();
    let (message, request_mac) = match signed {
        Ok(signed) => signed,
        Err(err) => return finish(lp, exchange, Err(err)),
    };
    exchange.borrow_mut().context = Some(context);
    send(
        lp,
        exchange,
        id,
        message,
        Box::new({
            let at = Rc::clone(exchange);
            move |lp, answer| answered(lp, &at, id, &request_mac, &answer)
        }),
    );
}

fn answered(lp: &mut Loop, exchange: &Shared, id: u16, request_mac: &[u8], answer: &[u8]) {
    let outcome = (|| -> Result<()> {
        let read = update::answer(answer)?;
        if read.id != id {
            return Err(Error::Malformed("an answer to another update"));
        }
        if read.opcode != OPCODE_UPDATE {
            return Err(Error::Malformed("an answer of another opcode"));
        }
        let Some(signed) = read.signed else {
            if read.rcode != RCODE_NOERROR {
                return Err(Error::Rejected { rcode: read.rcode });
            }
            return Err(Error::Unverified("an unsigned answer to a signed update"));
        };
        let mut held = exchange.borrow_mut();
        let key_name = held.key_name.clone();
        let context = held.context.as_mut().expect("the update's context");
        verify(context, &signed, &key_name, Some(request_mac))?;
        if read.rcode != RCODE_NOERROR {
            return Err(Error::Rejected { rcode: read.rcode });
        }
        Ok(())
    })();
    finish(lp, exchange, outcome);
}

fn verify(context: &mut Context, signed: &Signed, key_name: &str, request_mac: Option<&[u8]>) -> Result<()> {
    if signed.tsig.error != 0 {
        return Err(Error::Refused {
            error: signed.tsig.error,
        });
    }
    if !message::same_name(&signed.key_name, key_name) {
        return Err(Error::Unverified("an answer signed under another key"));
    }
    if !message::same_name(&signed.tsig.algorithm, GSS_TSIG) {
        return Err(Error::Unverified("an answer signed with another algorithm"));
    }
    let input = update::mac_input(&signed.message, &signed.key_name, &signed.tsig, request_mac)?;
    context
        .verify_mic(&input, &signed.tsig.mac)
        .map_err(|_| Error::Unverified("a signature that does not verify"))?;
    if !signed.tsig.signed_near(seconds()) {
        return Err(Error::Unverified(
            "an answer signed outside its fudge of this clock",
        ));
    }
    Ok(())
}

fn send(lp: &mut Loop, exchange: &Shared, id: u16, message: Vec<u8>, then: Then) {
    let Some(conn) = exchange.borrow().conn else {
        return;
    };
    let length = u16::try_from(message.len()).unwrap_or(u16::MAX).to_be_bytes();
    let pdu = [&length[..], &message].concat();
    let sent = if lp.config().match_replies {
        let at = Rc::clone(exchange);
        lp.request(
            conn,
            pdu,
            move |lp, reply: std::result::Result<Message, CloseReason>| match reply {
                Ok(mut message) => then(lp, message.body.take()),
                Err(reason) => closed(lp, &at, reason),
            },
        )
        .map(|_| ())
    } else {
        exchange.borrow_mut().waiting = Some((id, then));
        lp.send(conn, pdu)
    };
    if let Err(err) = sent {
        finish(lp, exchange, Err(Error::Io(err)));
    }
}

fn received(lp: &mut Loop, exchange: &Shared, mut message: Message) {
    let body = message.body.take();
    let waiting = {
        let mut held = exchange.borrow_mut();
        let matches = matches!((&held.waiting, &body[..]), (Some((id, _)), [high, low, ..])
            if u16::from_be_bytes([*high, *low]) == *id);
        if matches { held.waiting.take() } else { None }
    };
    if let Some((_, then)) = waiting {
        then(lp, body);
    }
}

fn closed(lp: &mut Loop, exchange: &Shared, reason: CloseReason) {
    exchange.borrow_mut().conn = None;
    let err = std::io::Error::new(
        std::io::ErrorKind::ConnectionAborted,
        format!("the server closed the connection: {reason:?}"),
    );
    finish(lp, exchange, Err(Error::Io(err)));
}

fn finish(lp: &mut Loop, exchange: &Shared, outcome: Result<()>) {
    let (done, timer, conn) = {
        let mut held = exchange.borrow_mut();
        held.waiting = None;
        (held.done.take(), held.timer.take(), held.conn.take())
    };
    let Some(done) = done else {
        return;
    };
    if let Some(timer) = timer {
        lp.cancel_timer(timer);
    }
    if let Some(conn) = conn {
        lp.close_now(conn);
    }
    done(lp, outcome);
}

fn seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
