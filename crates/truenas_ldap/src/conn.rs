// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::ber::peek_header;
use crate::error::{Error, Result};
use crate::extended::{self, NOTICE_OF_DISCONNECTION, PasswordModify};
use crate::message::{
    AddRequest, Authentication, BindRequest, CompareRequest, Control, ExtendedRequest, ExtendedResponse,
    IntermediateResponse, LdapResult, MAX_INT, Message, MessageId, ModifyDnRequest, ModifyRequest, Op,
    ResultCode, SearchRequest, SearchResultEntry,
};
use crate::sasl::{GssInitiator, GssMechanism, Mechanism, Protection, RECEIVE_MAX, SecurityLayer};

/// The longest message the client takes, with its header, whether or not a security layer is in. A group
/// whose members a server gives in one entry is one message, so the bound is set well past any directory's
/// largest.
pub const MESSAGE_MAX: usize = 256 << 20;

/// How many operations a session abandons after one before it drops that one's message ID, as
/// [`Connection`] says.
pub const ABANDONED_KEPT: usize = 1024;

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use truenas_ros::secrets::scrub_vec;

/// How the transport delimits what [`Connection::receive`] takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// Each frame is one `LDAPMessage`, delimited by its BER header, of no more than [`MESSAGE_MAX`] bytes.
    Ber,
    /// Each frame is one SASL buffer, whose four-byte big-endian length the transport strips, and whose token
    /// must be no more than `max` bytes.
    Sasl {
        /// The largest token the client takes.
        max: u32,
    },
}

/// The kind of an operation in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// A bind, simple or SASL.
    Bind,
    /// A search (RFC 4511 §4.5), whose entries and references come before it is done.
    Search,
    /// A change to an entry's attributes (RFC 4511 §4.6).
    Modify,
    /// The addition of an entry (RFC 4511 §4.7).
    Add,
    /// The removal of an entry, which must have no entries below it (RFC 4511 §4.8).
    Delete,
    /// A rename or a move of an entry (RFC 4511 §4.9).
    ModifyDn,
    /// A comparison of a value with an attribute of an entry (RFC 4511 §4.10).
    Compare,
    /// An extended operation.
    Extended,
    /// StartTLS.
    StartTls,
}

/// How an operation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// The `LDAPResult` of a bind, a search's done, a modify, an add, a delete, a modify DN or a compare.
    Result(LdapResult<'static>),
    /// The response of an extended operation or of StartTLS.
    Extended(ExtendedResponse<'static>),
}

impl Response {
    /// The `LDAPResult`.
    pub fn result(&self) -> &LdapResult<'static> {
        match self {
            Response::Result(result) => result,
            Response::Extended(resp) => &resp.result,
        }
    }
}

/// What a received frame produced.
#[derive(Debug)]
pub enum Event {
    /// A search returned an entry.
    Entry {
        /// The search's message ID.
        id: MessageId,
        /// The entry as the server sent it (RFC 4511 §4.5.2).
        entry: SearchResultEntry<'static>,
        /// The controls that came with it.
        controls: Vec<Control<'static>>,
    },
    /// A search returned a continuation reference.
    Reference {
        /// The search's message ID.
        id: MessageId,
        /// The URIs of the servers that hold what the search missed, each an LDAP URL (RFC 4511 §4.5.3).
        uris: Vec<String>,
        /// The controls that came with it.
        controls: Vec<Control<'static>>,
    },
    /// An operation returned an intermediate response.
    Intermediate {
        /// The operation's message ID.
        id: MessageId,
        /// The response, whose name and value the operation defines (RFC 4511 §4.13).
        response: IntermediateResponse<'static>,
        /// The controls that came with it.
        controls: Vec<Control<'static>>,
    },
    /// An operation ended. A bind ended in success has installed any layer it negotiated.
    Done {
        /// The operation's message ID, which for a multi-step bind is its first step's.
        id: MessageId,
        /// What the operation was.
        operation: Operation,
        /// The server's response.
        response: Response,
        /// The controls that came with it.
        controls: Vec<Control<'static>>,
    },
    /// A SASL bind failed on this side, and the connection is closed.
    BindFailed {
        /// The bind's first message ID.
        id: MessageId,
        /// What failed.
        error: Error,
    },
    /// An unsolicited notification other than a Notice of Disconnection (RFC 4511 §4.4).
    Unsolicited(ExtendedResponse<'static>),
    /// The server gave notice that it ends the session (RFC 4511 §4.4.1). The connection is closed.
    Disconnected(LdapResult<'static>),
}

enum Exclusive {
    Bind {
        first: MessageId,
        step: MessageId,
        mechanism: Option<Mechanism>,
    },
    StartTls,
    TlsHandshake,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pending {
    Live(Operation),
    Abandoned,
}

/// One LDAP session.
///
/// An abandoned operation's message ID is kept so that what the server sent for it before it took the abandon
/// is dropped and does not close the session. The ID is dropped once the operation's final response comes,
/// once a later bind is answered, since a server ends every operation before it answers a bind (RFC 4511
/// §4.2.1), or once [`ABANDONED_KEPT`] operations have been abandoned after it, since an abandoned search
/// ends with no response (§4.11).
pub struct Connection {
    next_id: MessageId,
    pending: HashMap<MessageId, Pending>,
    abandoned: VecDeque<MessageId>,
    exclusive: Option<Exclusive>,
    tls: bool,
    layer: Option<SecurityLayer>,
    plain_in: Vec<u8>,
    outbound: VecDeque<Vec<u8>>,
    events: VecDeque<Event>,
    closed: bool,
    binds: u64,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("in_flight", &self.pending.len())
            .field("tls", &self.tls)
            .field("layer", &self.layer)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.outbound.iter_mut().for_each(scrub_vec);
        scrub_vec(&mut self.plain_in);
    }
}

impl Connection {
    /// A session over a transport that already has TLS, as `ldaps://` does, or none.
    pub fn new(tls: bool) -> Connection {
        Connection {
            next_id: 1,
            pending: HashMap::new(),
            abandoned: VecDeque::new(),
            exclusive: None,
            tls,
            layer: None,
            plain_in: Vec::new(),
            outbound: VecDeque::new(),
            events: VecDeque::new(),
            closed: false,
            binds: 0,
        }
    }

    /// How the transport delimits the frames [`receive`](Self::receive) takes now.
    pub fn framing(&self) -> Framing {
        if self.layer.is_some() {
            Framing::Sasl { max: RECEIVE_MAX }
        } else {
            Framing::Ber
        }
    }

    /// Whether the connection has failed, unbound, or been told the server ends the session.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether the transport carries TLS.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// The security layer in effect, if one is.
    pub fn layer(&self) -> Option<&SecurityLayer> {
        self.layer.as_ref()
    }

    /// How many binds the session has begun. Each may change the identity that the server holds the session
    /// to be, whatever its result, since a bind that fails leaves the session anonymous (RFC 4511 §4.2.1).
    pub fn binds(&self) -> u64 {
        self.binds
    }

    /// The operations in flight.
    pub fn in_flight(&self) -> usize {
        self.pending
            .values()
            .filter(|p| matches!(p, Pending::Live(_)))
            .count()
    }

    /// The next bytes to send, in order.
    pub fn transmit(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front()
    }

    /// The next event.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    fn ready(&self) -> Result<()> {
        if self.closed {
            return Err(Error::State("the connection is closed"));
        }
        match self.exclusive {
            Some(Exclusive::Bind { .. }) => Err(Error::State("a bind is in progress")),
            Some(Exclusive::StartTls) => Err(Error::State("StartTLS is in progress")),
            Some(Exclusive::TlsHandshake) => Err(Error::State("the TLS handshake is in progress")),
            None => Ok(()),
        }
    }

    fn allocate(&mut self) -> MessageId {
        loop {
            let id = self.next_id;
            self.next_id = if i64::from(id) >= MAX_INT { 1 } else { id + 1 };
            if !self.pending.contains_key(&id) {
                return id;
            }
        }
    }

    fn send(&mut self, id: MessageId, op: Op<'_>, controls: &[Control<'_>]) -> Result<()> {
        let message = Message {
            id,
            op,
            controls: controls.to_vec(),
        };
        let bytes = message.encode();
        let bytes = match &mut self.layer {
            Some(layer) => layer.wrap(bytes)?,
            None => bytes,
        };
        self.outbound.push_back(bytes);
        Ok(())
    }

    fn request(&mut self, operation: Operation, op: Op<'_>, controls: &[Control<'_>]) -> Result<MessageId> {
        self.ready()?;
        let id = self.allocate();
        self.send(id, op, controls)?;
        self.pending.insert(id, Pending::Live(operation));
        Ok(id)
    }

    fn bind(
        &mut self,
        name: &str,
        auth: Authentication<'_>,
        mechanism: Option<Mechanism>,
        controls: &[Control<'_>],
    ) -> Result<MessageId> {
        self.ready()?;
        if self.in_flight() > 0 {
            return Err(Error::State("operations are in flight"));
        }
        if self.layer.is_some() {
            return Err(Error::State("a security layer is in effect"));
        }
        let id = self.allocate();
        let request = BindRequest {
            version: 3,
            name: Cow::Borrowed(name),
            auth,
        };
        self.send(id, Op::BindRequest(request), controls)?;
        self.pending.insert(id, Pending::Live(Operation::Bind));
        self.exclusive = Some(Exclusive::Bind {
            first: id,
            step: id,
            mechanism,
        });
        self.binds += 1;
        Ok(id)
    }

    /// A simple bind as `dn` with `password`, neither of which may be empty (RFC 4513 §5.1.2 and §5.1.3).
    pub fn bind_simple(&mut self, dn: &str, password: &[u8]) -> Result<MessageId> {
        self.bind_simple_with(dn, password, &[])
    }

    /// [`Connection::bind_simple`] with the request controls `controls` (RFC 4511 §4.1.11).
    pub fn bind_simple_with(
        &mut self,
        dn: &str,
        password: &[u8],
        controls: &[Control<'_>],
    ) -> Result<MessageId> {
        if password.is_empty() {
            return Err(Error::Refused(
                "an empty password, which a server may take as an anonymous bind",
            ));
        }
        if dn.is_empty() {
            return Err(Error::Refused(
                "a password with an empty DN, which a server may take as an anonymous bind",
            ));
        }
        self.bind(
            dn,
            Authentication::Simple(Cow::Borrowed(password)),
            None,
            controls,
        )
    }

    /// An anonymous simple bind, with no name and no password (RFC 4513 §5.1.1).
    pub fn bind_anonymous(&mut self) -> Result<MessageId> {
        self.bind("", Authentication::Simple(Cow::Borrowed(&[])), None, &[])
    }

    /// A SASL EXTERNAL bind, as `authzid` or, when empty, as the identity the transport authenticated.
    pub fn bind_external(&mut self, authzid: &str) -> Result<MessageId> {
        let mut mechanism = Mechanism::external(authzid);
        let credentials = mechanism.start()?;
        let auth = sasl_auth(mechanism.name(), credentials.as_deref());
        self.bind("", auth, Some(mechanism), &[])
    }

    /// A GSSAPI or GSS-SPNEGO bind through `initiator` with `protection`, as `authzid` or, when empty, as the
    /// authenticated identity. GSS-SPNEGO takes no `authzid`, and over TLS no protection is asked for.
    pub fn bind_gss(
        &mut self,
        mechanism: GssMechanism,
        initiator: Box<dyn GssInitiator>,
        protection: Protection,
        authzid: &str,
    ) -> Result<MessageId> {
        self.ready()?;
        if self.tls && protection != Protection::None {
            return Err(Error::Refused("a SASL security layer over TLS"));
        }
        let mut mechanism = Mechanism::gss(mechanism, initiator, protection, authzid)?;
        let credentials = mechanism.start()?;
        let auth = sasl_auth(mechanism.name(), credentials.as_deref());
        self.bind("", auth, Some(mechanism), &[])
    }

    /// Send a search of `request` with `controls`, and give the message ID that each of its [`Event`]s
    /// carries.
    pub fn search(&mut self, request: &SearchRequest<'_>, controls: &[Control<'_>]) -> Result<MessageId> {
        self.request(Operation::Search, Op::SearchRequest(request.clone()), controls)
    }

    /// Send a modify of `request` with `controls`, and give the message ID that its [`Event::Done`] carries.
    pub fn modify(&mut self, request: &ModifyRequest<'_>, controls: &[Control<'_>]) -> Result<MessageId> {
        self.request(Operation::Modify, Op::ModifyRequest(request.clone()), controls)
    }

    /// Send an add of `request` with `controls`, and give the message ID that its [`Event::Done`] carries. An
    /// attribute with no values is refused.
    pub fn add(&mut self, request: &AddRequest<'_>, controls: &[Control<'_>]) -> Result<MessageId> {
        if request.attributes.iter().any(|a| a.values.is_empty()) {
            return Err(Error::Refused("an added attribute with no values"));
        }
        self.request(Operation::Add, Op::AddRequest(request.clone()), controls)
    }

    /// Send a delete of the entry `dn` with `controls`, and give the message ID that its [`Event::Done`]
    /// carries.
    pub fn delete(&mut self, dn: &str, controls: &[Control<'_>]) -> Result<MessageId> {
        self.request(Operation::Delete, Op::DelRequest(Cow::Borrowed(dn)), controls)
    }

    /// Send a modify DN of `request` with `controls`, and give the message ID that its [`Event::Done`]
    /// carries.
    pub fn modify_dn(
        &mut self,
        request: &ModifyDnRequest<'_>,
        controls: &[Control<'_>],
    ) -> Result<MessageId> {
        self.request(
            Operation::ModifyDn,
            Op::ModifyDnRequest(request.clone()),
            controls,
        )
    }

    /// Send a compare of `request` with `controls`, and give the message ID that its [`Event::Done`] carries.
    pub fn compare(&mut self, request: &CompareRequest<'_>, controls: &[Control<'_>]) -> Result<MessageId> {
        self.request(Operation::Compare, Op::CompareRequest(request.clone()), controls)
    }

    /// An extended operation. StartTLS goes through [`start_tls`](Self::start_tls) alone.
    pub fn extended(&mut self, request: &ExtendedRequest<'_>, controls: &[Control<'_>]) -> Result<MessageId> {
        if request.name == extended::START_TLS {
            return Err(Error::Refused("StartTLS outside start_tls"));
        }
        if !crate::filter::numericoid(&request.name) {
            return Err(Error::Refused(
                "an extended operation whose name is not a numeric OID",
            ));
        }
        self.request(
            Operation::Extended,
            Op::ExtendedRequest(request.clone()),
            controls,
        )
    }

    /// A Password Modify (RFC 3062). Its value carries the passwords and is burned once it is in the message.
    pub fn password_modify(
        &mut self,
        request: PasswordModify<'_>,
        controls: &[Control<'_>],
    ) -> Result<MessageId> {
        let value = request.value();
        let op = ExtendedRequest {
            name: Cow::Borrowed(extended::PASSWORD_MODIFY),
            value: value.as_ref().map(|v| Cow::Borrowed(v.as_bytes())),
        };
        self.request(Operation::Extended, Op::ExtendedRequest(op), controls)
    }

    /// StartTLS (RFC 4511 §4.14). On its success the caller runs the TLS handshake on the transport and then
    /// calls [`tls_established`](Self::tls_established).
    pub fn start_tls(&mut self) -> Result<MessageId> {
        self.ready()?;
        if self.tls {
            return Err(Error::State("TLS is already established"));
        }
        if self.layer.is_some() {
            return Err(Error::State("a security layer is in effect"));
        }
        if self.in_flight() > 0 {
            return Err(Error::State("operations are in flight"));
        }
        let id = self.allocate();
        self.send(id, Op::ExtendedRequest(extended::start_tls()), &[])?;
        self.pending.insert(id, Pending::Live(Operation::StartTls));
        self.exclusive = Some(Exclusive::StartTls);
        Ok(id)
    }

    /// The TLS handshake that StartTLS agreed to is done.
    pub fn tls_established(&mut self) -> Result<()> {
        match self.exclusive {
            Some(Exclusive::TlsHandshake) => {
                self.exclusive = None;
                self.tls = true;
                Ok(())
            }
            _ => Err(Error::State("no StartTLS awaits its handshake")),
        }
    }

    /// An abandon of the operation `id`, whose remaining responses are then dropped. Abandon asks for no
    /// response, and a bind or StartTLS cannot be abandoned (RFC 4511 §4.11).
    pub fn abandon(&mut self, id: MessageId) -> Result<()> {
        self.ready()?;
        match self.pending.get(&id) {
            Some(Pending::Live(op)) if !matches!(op, Operation::Bind | Operation::StartTls) => {}
            _ => return Err(Error::State("no operation in flight with that message ID")),
        }
        let abandon_id = self.allocate();
        self.send(abandon_id, Op::AbandonRequest(id), &[])?;
        self.pending.insert(id, Pending::Abandoned);
        self.abandoned.push_back(id);
        if self.abandoned.len() > ABANDONED_KEPT
            && let Some(oldest) = self.abandoned.pop_front()
            && self.pending.get(&oldest) == Some(&Pending::Abandoned)
        {
            self.pending.remove(&oldest);
        }
        Ok(())
    }

    /// An unbind, after which the connection is closed (RFC 4511 §4.3).
    pub fn unbind(&mut self) -> Result<()> {
        self.ready()?;
        let id = self.allocate();
        self.send(id, Op::UnbindRequest, &[])?;
        self.closed = true;
        self.pending.clear();
        self.abandoned.clear();
        Ok(())
    }

    /// One frame the transport delimited as [`framing`](Self::framing) says. An error closes the connection.
    pub fn receive(&mut self, frame: &[u8]) -> Result<()> {
        if self.closed {
            return Err(Error::State("the connection is closed"));
        }
        let result = if self.layer.is_some() {
            self.receive_buffer(frame)
        } else {
            Message::decode(frame).and_then(|message| self.handle(message.into_owned()))
        };
        if result.is_err() {
            self.close();
        }
        result
    }

    fn receive_buffer(&mut self, token: &[u8]) -> Result<()> {
        if token.len() > RECEIVE_MAX as usize {
            return Err(Error::Malformed(
                "a SASL buffer past the largest the client takes",
            ));
        }
        let layer = self.layer.as_mut().ok_or(Error::State("no security layer"))?;
        let mut plain = layer.unwrap(token)?;
        append_burning(&mut self.plain_in, &plain);
        scrub_vec(&mut plain);
        let mut consumed = 0;
        loop {
            let rest = &self.plain_in[consumed..];
            let Some((_, header, len)) = peek_header(rest)? else {
                break;
            };
            if header.saturating_add(len) > MESSAGE_MAX {
                return Err(Error::Malformed("a message past the longest the client takes"));
            }
            let Some(end) = header.checked_add(len).filter(|&end| end <= rest.len()) else {
                break;
            };
            let message = Message::decode(&rest[..end])?.into_owned();
            consumed += end;
            self.handle(message)?;
            if self.closed {
                break;
            }
        }
        if consumed > 0 {
            let rest = self.plain_in[consumed..].to_vec();
            scrub_vec(&mut self.plain_in);
            self.plain_in = rest;
        }
        Ok(())
    }

    fn close(&mut self) {
        self.closed = true;
        self.exclusive = None;
        self.pending.clear();
        self.abandoned.clear();
    }

    fn forget_abandoned(&mut self, id: MessageId) {
        self.pending.remove(&id);
        self.abandoned.retain(|&abandoned| abandoned != id);
    }

    fn handle(&mut self, message: Message<'static>) -> Result<()> {
        let Message { id, op, controls } = message;
        if id == 0 {
            return match op {
                Op::ExtendedResponse(resp) if resp.name.as_deref() == Some(NOTICE_OF_DISCONNECTION) => {
                    self.close();
                    self.events.push_back(Event::Disconnected(resp.result));
                    Ok(())
                }
                Op::ExtendedResponse(resp) => {
                    self.events.push_back(Event::Unsolicited(resp));
                    Ok(())
                }
                _ => Err(Error::Malformed(
                    "an unsolicited message that is not an extended response",
                )),
            };
        }
        let operation = match self.pending.get(&id) {
            Some(Pending::Live(operation)) => *operation,
            Some(Pending::Abandoned) => {
                if is_final(&op) {
                    self.forget_abandoned(id);
                }
                return Ok(());
            }
            None => return Err(Error::Malformed("a response to no request in flight")),
        };
        match (operation, op) {
            (Operation::Bind, Op::BindResponse(resp)) => {
                self.on_bind(id, resp.result, resp.server_sasl_creds, controls)
            }
            (Operation::Search, Op::SearchResultEntry(entry)) => {
                self.events.push_back(Event::Entry { id, entry, controls });
                Ok(())
            }
            (Operation::Search, Op::SearchResultReference(uris)) => {
                let uris = uris.into_iter().map(Cow::into_owned).collect();
                self.events.push_back(Event::Reference { id, uris, controls });
                Ok(())
            }
            (_, Op::IntermediateResponse(response)) => {
                self.events.push_back(Event::Intermediate {
                    id,
                    response,
                    controls,
                });
                Ok(())
            }
            (Operation::StartTls, Op::ExtendedResponse(resp)) => {
                self.pending.remove(&id);
                self.exclusive = if resp.result.code == ResultCode::SUCCESS {
                    Some(Exclusive::TlsHandshake)
                } else {
                    None
                };
                let response = Response::Extended(resp);
                self.events.push_back(Event::Done {
                    id,
                    operation: Operation::StartTls,
                    response,
                    controls,
                });
                Ok(())
            }
            (Operation::Extended, Op::ExtendedResponse(resp)) => {
                self.done(id, operation, Response::Extended(resp), controls)
            }
            (Operation::Search, Op::SearchResultDone(result))
            | (Operation::Modify, Op::ModifyResponse(result))
            | (Operation::Add, Op::AddResponse(result))
            | (Operation::Delete, Op::DelResponse(result))
            | (Operation::ModifyDn, Op::ModifyDnResponse(result))
            | (Operation::Compare, Op::CompareResponse(result)) => {
                self.done(id, operation, Response::Result(result), controls)
            }
            _ => Err(Error::Malformed("a response that does not match its request")),
        }
    }

    fn done(
        &mut self,
        id: MessageId,
        operation: Operation,
        response: Response,
        controls: Vec<Control<'static>>,
    ) -> Result<()> {
        self.pending.remove(&id);
        self.events.push_back(Event::Done {
            id,
            operation,
            response,
            controls,
        });
        Ok(())
    }

    fn on_bind(
        &mut self,
        id: MessageId,
        result: LdapResult<'static>,
        server_creds: Option<Cow<'static, [u8]>>,
        controls: Vec<Control<'static>>,
    ) -> Result<()> {
        let Some(Exclusive::Bind {
            first,
            step,
            mechanism,
        }) = self.exclusive.take()
        else {
            return Err(Error::Malformed("a bind response with no bind in progress"));
        };
        if id != step {
            return Err(Error::Malformed("a bind response to another step"));
        }
        self.pending.remove(&id);
        for abandoned in std::mem::take(&mut self.abandoned) {
            if self.pending.get(&abandoned) == Some(&Pending::Abandoned) {
                self.pending.remove(&abandoned);
            }
        }
        match result.code {
            ResultCode::SASL_BIND_IN_PROGRESS => {
                let Some(mut mechanism) = mechanism else {
                    return Err(Error::Malformed("saslBindInProgress for a simple bind"));
                };
                let credentials = match mechanism.challenge(server_creds.as_deref().unwrap_or_default()) {
                    Ok(credentials) => credentials,
                    Err(error) => return self.bind_failed(first, error),
                };
                let next = self.allocate();
                let auth = sasl_auth(mechanism.name(), credentials.as_deref());
                let request = BindRequest {
                    version: 3,
                    name: Cow::Borrowed(""),
                    auth,
                };
                self.send(next, Op::BindRequest(request), &[])?;
                self.pending.insert(next, Pending::Live(Operation::Bind));
                self.exclusive = Some(Exclusive::Bind {
                    first,
                    step: next,
                    mechanism: Some(mechanism),
                });
            }
            ResultCode::SUCCESS => {
                if let Some(mechanism) = mechanism {
                    match mechanism.finish(server_creds.as_deref()) {
                        Ok(layer) => self.layer = layer,
                        Err(error) => return self.bind_failed(first, error),
                    }
                }
                let response = Response::Result(result);
                self.events.push_back(Event::Done {
                    id: first,
                    operation: Operation::Bind,
                    response,
                    controls,
                });
            }
            _ => {
                let response = Response::Result(result);
                self.events.push_back(Event::Done {
                    id: first,
                    operation: Operation::Bind,
                    response,
                    controls,
                });
            }
        }
        Ok(())
    }

    fn bind_failed(&mut self, first: MessageId, error: Error) -> Result<()> {
        self.close();
        self.events.push_back(Event::BindFailed { id: first, error });
        Ok(())
    }
}

fn is_final(op: &Op<'_>) -> bool {
    !matches!(
        op,
        Op::SearchResultEntry(_) | Op::SearchResultReference(_) | Op::IntermediateResponse(_)
    )
}

fn sasl_auth<'a>(mechanism: &'a str, credentials: Option<&'a [u8]>) -> Authentication<'a> {
    Authentication::Sasl {
        mechanism: Cow::Borrowed(mechanism),
        credentials: credentials.map(Cow::Borrowed),
    }
}

fn append_burning(buf: &mut Vec<u8>, bytes: &[u8]) {
    if buf.len() + bytes.len() > buf.capacity() {
        let mut grown = Vec::with_capacity((buf.len() + bytes.len()).max(buf.capacity() * 2));
        grown.extend_from_slice(buf);
        scrub_vec(buf);
        *buf = grown;
    }
    buf.extend_from_slice(bytes);
}
