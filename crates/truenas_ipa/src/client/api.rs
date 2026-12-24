// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsFd;
use std::rc::Rc;
use std::time::{Duration, Instant};

use serde_json::Value;
use truenas_gssapi::{Initiator, InitiatorCred, Name, Oid, Step};
use truenas_ldap::client::{Connector, Framer, Loop, Resolver};
use truenas_rds_common::event_loop::{self, Dial, Dialing, Handshake, Outcome, later, on_tls_handshake, tcp};
use truenas_rds_common::http::{self, Frame, Response};
use truenas_ros::net::client::{JoinError, Message, TimerId};
use truenas_ros::net::{ConnId, ConnectOpts, Framing, ServerAddr};

use crate::api::{self, Challenge, Issued, Reason};
use crate::error::{Error, Result};
use crate::names;

type Callback<T> = Box<dyn FnOnce(&mut Loop, Result<T>)>;

const ROUNDS: u32 = 4;

/// FreeIPA's JSON API at one server, reached over HTTPS and authenticated with Negotiate (RFC 4559).
///
/// Each call opens a connection of its own on the loop, under kernel TLS through the caller's [`Connector`],
/// which must trust the domain's CA and checks that the certificate names the server. The SPNEGO context is
/// toward `HTTP@<server>` with the tickets of the credential cache that the API names, or of the default one.
/// The first token goes with the request, and a 401 whose challenge carries a token continues the context.
/// The answer is trusted only once the context is complete, so a server that does not prove itself to the
/// client is refused. A call that does not end within its timeout, thirty seconds unless set, fails.
///
/// A name's addresses are tried in order, each where the last could not be reached, and each address but the
/// last has an equal share of what is left of the timeout to connect in. A call dials through
/// `truenas_rds_common`'s `dial`, so one that finds the loop's connections all in use waits for a place
/// within its timeout, behind the dials of the loop that came before it.
///
/// FreeIPA reaches its directory on the caller's behalf through constrained delegation, so the credential
/// cache must hold a forwardable ticket-granting ticket (RFC 4120 §2.6). The server refuses a call made with
/// one that is not forwardable as `ACIError`.
#[derive(Clone, Debug)]
pub struct Api {
    server: String,
    connector: Connector,
    resolver: Resolver,
    ccache: Option<String>,
    timeout: Duration,
    port: u16,
}

impl Api {
    /// The API at the server `server`, a DNS name, through `connector`, with names looked up through
    /// `resolver`, as the principal of the credential cache `ccache`, or of the default one.
    pub fn new(server: &str, connector: Connector, resolver: Resolver, ccache: Option<&str>) -> Result<Api> {
        Ok(Api {
            server: names::host(server)?,
            connector,
            resolver,
            ccache: ccache.map(str::to_owned),
            timeout: Duration::from_secs(30),
            port: 443,
        })
    }

    /// The API at the port `port` of the server in place of 443. Host and Referer still leave out the port,
    /// unlike the Host of RFC 9112 §3.2, since the server redirects a request whose Host is anything but its
    /// plain name.
    pub fn with_port(mut self, port: u16) -> Api {
        self.port = port;
        self
    }

    /// The API with each call bounded by `timeout`.
    pub fn with_timeout(mut self, timeout: Duration) -> Api {
        self.timeout = timeout;
        self
    }

    /// Post `body`, a call that [`api::body`] writes, and run `done` with its `result`.
    pub fn call(&self, lp: &mut Loop, body: Vec<u8>, done: impl FnOnce(&mut Loop, Result<Value>) + 'static) {
        let call = Rc::new(RefCell::new(Call {
            api: self.clone(),
            body,
            initiator: None,
            dialing: None,
            handshake: None,
            conn: None,
            rounds: 0,
            deadline: Instant::now() + self.timeout,
            timer: None,
            done: Some(Box::new(done)),
        }));
        let expired = Rc::clone(&call);
        let timer = lp.timer(self.timeout, move |lp| {
            expired.borrow_mut().timer = None;
            let error = io::Error::new(io::ErrorKind::TimedOut, "the call did not end in time");
            finish(lp, &expired, Err(Error::Https(truenas_ldap::Error::Io(error))));
        });
        call.borrow_mut().timer = Some(timer);
        let port = self.port;
        match self.server.parse::<IpAddr>() {
            Ok(ip) => dial(lp, call, VecDeque::from([tcp(SocketAddr::new(ip, port))])),
            Err(_) => {
                let server = self.server.clone();
                self.resolver
                    .resolve_name(lp, &server, move |lp, found| match found {
                        Ok(found) => {
                            let addresses = found
                                .addresses
                                .iter()
                                .map(|ip| tcp(SocketAddr::new(*ip, port)))
                                .collect();
                            dial(lp, call, addresses);
                        }
                        Err(error) => {
                            finish(lp, &call, Err(Error::Https(truenas_ldap::Error::Resolve(error))))
                        }
                    });
            }
        }
    }

    /// Have the CA issue a certificate for the request `csr`, in PEM, for the principal `principal`, which
    /// `cert_request` checks the request against. A host may ask for its own certificate.
    pub fn request_certificate(
        &self,
        lp: &mut Loop,
        csr: &[u8],
        principal: &str,
        done: impl FnOnce(&mut Loop, Result<Issued>) + 'static,
    ) {
        let body = match api::certificate_request(csr, principal) {
            Ok(body) => body,
            Err(error) => return later(lp, done, Err(error)),
        };
        self.call(lp, body, move |lp, result| {
            done(lp, result.and_then(|result| Issued::from_result(&result)))
        });
    }

    /// Revoke the certificate whose serial number is `serial`, its bytes from the most significant, for
    /// `reason`.
    pub fn revoke_certificate(
        &self,
        lp: &mut Loop,
        serial: &[u8],
        reason: Reason,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let body = api::certificate_revocation(serial, reason);
        self.call(lp, body, move |lp, result| done(lp, result.map(drop)));
    }
}

struct Call {
    api: Api,
    body: Vec<u8>,
    initiator: Option<Initiator>,
    dialing: Option<Dialing>,
    handshake: Option<Handshake<(), truenas_ldap::Error>>,
    conn: Option<ConnId>,
    rounds: u32,
    deadline: Instant,
    timer: Option<TimerId>,
    done: Option<Callback<Value>>,
}

type Shared = Rc<RefCell<Call>>;

fn framer() -> Framer {
    Box::new(|received| match http::frame(received) {
        Frame::Complete(length) | Frame::Sized(length) => Framing::Complete {
            header_len: 0,
            body_len: length,
        },
        Frame::Incomplete { in_message: false } => Framing::More,
        Frame::Incomplete { in_message: true } => Framing::MoreInMessage,
        Frame::Invalid => Framing::Invalid,
    })
}

fn dial(lp: &mut Loop, call: Shared, addresses: VecDeque<ServerAddr>) {
    if call.borrow().done.is_none() {
        return;
    }
    let request = Dial {
        addresses,
        opts: ConnectOpts::default().tls(),
        deadline: Some(call.borrow().deadline),
        ..Dial::default()
    };
    let (started, connected) = (Rc::clone(&call), Rc::clone(&call));
    let dialing = event_loop::dial(
        lp,
        request,
        framer,
        move |lp, conn| handshake(lp, &started, conn),
        move |lp, result| connected_to(lp, connected, result),
    );
    call.borrow_mut().dialing = Some(dialing);
}

fn handshake(lp: &mut Loop, call: &Shared, conn: ConnId) {
    let (connector, server) = {
        let call = call.borrow();
        (call.api.connector.clone(), call.api.server.clone())
    };
    let timeout = lp.config().tls_handshake_timeout;
    let handshake = on_tls_handshake(lp, conn, move |fd| {
        let socket = TcpStream::from(fd);
        socket
            .set_nonblocking(false)
            .and_then(|()| socket.set_read_timeout(timeout))
            .and_then(|()| socket.set_write_timeout(timeout))
            .map_err(truenas_ldap::Error::Io)
            .and_then(|()| {
                connector
                    .connect(socket.as_fd(), &server)
                    .map(drop)
                    .map_err(truenas_ldap::Error::Tls)
            })
            .and_then(|()| {
                socket
                    .set_read_timeout(None)
                    .and_then(|()| socket.set_write_timeout(None))
                    .map_err(truenas_ldap::Error::Io)
            })
    });
    call.borrow_mut().handshake = Some(handshake);
}

fn connected_to(lp: &mut Loop, call: Shared, result: io::Result<(ConnId, usize)>) {
    let handshake = {
        let mut state = call.borrow_mut();
        state.dialing = None;
        state.handshake.take()
    };
    let outcome = handshake.and_then(|handshake| handshake.take(lp));
    let conn = match (result, outcome) {
        (Ok((conn, _)), _) => conn,
        (Err(_), Some(Outcome::Ran(Err(error)))) => return finish(lp, &call, Err(Error::Https(error))),
        (Err(_), Some(Outcome::Refused(error))) | (Err(error), _) => {
            let error = truenas_ldap::Error::Io(error);
            return finish(lp, &call, Err(Error::Https(error)));
        }
    };
    if call.borrow().done.is_none() {
        return lp.close_now(conn);
    }
    call.borrow_mut().conn = Some(conn);
    let received = Rc::clone(&call);
    lp.on_message(conn, move |lp, message| receive(lp, &received, message));
    let closed = Rc::clone(&call);
    lp.on_close(conn, move |lp, reason| {
        let error = Error::Https(truenas_ldap::Error::Closed(reason));
        closed.borrow_mut().conn = None;
        finish(lp, &closed, Err(error));
    });
    let (server, ccache) = {
        let call = call.borrow();
        (call.api.server.clone(), call.api.ccache.clone())
    };
    lp.offload(
        move || -> std::result::Result<(Initiator, Vec<u8>), truenas_gssapi::Error> {
            let mut initiator = Initiator::new(Name::service("HTTP", &server)?, &Oid::spnego());
            if let Some(ccache) = ccache {
                initiator = initiator.with_credential(InitiatorCred::from_ccache(&ccache)?);
            }
            let token = match initiator.step(&[])? {
                Step::Continue { token } | Step::Complete { token } => token,
            };
            Ok((initiator, token))
        },
        move |lp, primed: std::result::Result<_, JoinError>| match primed {
            Ok(Ok((initiator, token))) => {
                call.borrow_mut().initiator = Some(initiator);
                send(lp, &call, &token);
            }
            Ok(Err(error)) => finish(lp, &call, Err(Error::Https(truenas_ldap::Error::Gss(error)))),
            Err(_) => {
                let error = io::Error::other("the first step of Negotiate did not run");
                finish(lp, &call, Err(Error::Https(truenas_ldap::Error::Io(error))));
            }
        },
    );
}

fn send(lp: &mut Loop, call: &Shared, token: &[u8]) {
    let (conn, request) = {
        let mut state = call.borrow_mut();
        state.rounds += 1;
        if state.rounds > ROUNDS {
            drop(state);
            return finish(
                lp,
                call,
                Err(Error::Malformed(
                    "Negotiate that did not end in its rounds".into(),
                )),
            );
        }
        (
            state.conn,
            api::request(&state.api.server, Some(token), &state.body),
        )
    };
    let Some(conn) = conn else {
        return;
    };
    match request {
        Ok(request) => {
            if let Err(error) = lp.send(conn, request) {
                finish(lp, call, Err(Error::Https(truenas_ldap::Error::Io(error))));
            }
        }
        Err(error) => finish(lp, call, Err(error)),
    }
}

fn receive(lp: &mut Loop, call: &Shared, mut message: Message) {
    let bytes = message.body.take();
    let response = match Response::decode(&bytes) {
        Ok(response) => response,
        Err(error) => return finish(lp, call, Err(Error::Http(error))),
    };
    if (100..200).contains(&response.status) {
        return;
    }
    let challenge = match api::challenge(&response) {
        Ok(challenge) => challenge,
        Err(error) => return finish(lp, call, Err(error)),
    };
    let step = |call: &Shared, token: &[u8]| -> Result<Step> {
        let mut state = call.borrow_mut();
        let initiator = state
            .initiator
            .as_mut()
            .ok_or_else(|| Error::Malformed("a response before the request".into()))?;
        initiator
            .step(token)
            .map_err(|error| Error::Https(truenas_ldap::Error::Gss(error)))
    };
    match (response.status, challenge) {
        (401, Challenge::Token(token)) => match step(call, &token) {
            Ok(Step::Continue { token }) => send(lp, call, &token),
            Ok(Step::Complete { .. }) => finish(lp, call, Err(status(&response))),
            Err(error) => finish(lp, call, Err(error)),
        },
        (200..=299, challenge) => {
            if let Challenge::Token(token) = challenge {
                match step(call, &token) {
                    Ok(Step::Complete { .. }) => {}
                    Ok(Step::Continue { .. }) => {
                        let error = Error::Malformed(
                            "a final Negotiate token that did not complete the context".into(),
                        );
                        return finish(lp, call, Err(error));
                    }
                    Err(error) => return finish(lp, call, Err(error)),
                }
            }
            let established = call
                .borrow()
                .initiator
                .as_ref()
                .is_some_and(Initiator::is_established);
            if !established {
                let error = Error::Malformed("an answer from a server that did not prove itself".into());
                return finish(lp, call, Err(error));
            }
            finish(lp, call, api::answer(&response.body));
        }
        _ => finish(lp, call, Err(status(&response))),
    }
}

fn status(response: &Response) -> Error {
    Error::Status {
        status: response.status,
        reason: response.reason.clone(),
    }
}

fn finish(lp: &mut Loop, call: &Shared, result: Result<Value>) {
    let (done, conn, timer, dialing) = {
        let mut state = call.borrow_mut();
        (
            state.done.take(),
            state.conn.take(),
            state.timer.take(),
            state.dialing.take(),
        )
    };
    if let Some(timer) = timer {
        lp.cancel_timer(timer);
    }
    if let Some(dialing) = dialing {
        dialing.abandon(lp);
    }
    if let Some(conn) = conn {
        lp.close_now(conn);
    }
    if let Some(done) = done {
        done(lp, result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9112 §6.3 rule 6: once the header section gives the length, the loop reads the rest of the answer
    /// itself, and an answer whose end is not known yet is read as its bytes come.
    #[test]
    fn rfc9112_6_3_an_answer_is_read_to_its_length() {
        let mut framer = framer();
        let sized = Framing::Complete {
            header_len: 0,
            body_len: 43,
        };
        assert_eq!(framer(b""), Framing::More);
        assert_eq!(framer(b"HTTP/1.1 200 OK\r\nContent-Le"), Framing::MoreInMessage);
        assert_eq!(framer(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"), sized);
        assert_eq!(framer(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nab"), sized);
        assert_eq!(
            framer(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"),
            sized
        );
        assert_eq!(
            framer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab"),
            Framing::MoreInMessage
        );
        assert_eq!(framer(b"HTTP/2 200 OK\r\n\r\n"), Framing::Invalid);
    }
}
