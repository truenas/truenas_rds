// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! LDAP messages, every operation of RFC 4511 §4 in both directions.
//!
//! A message encodes from data it borrows and decodes into views of the input, so a password goes into a
//! request without a copy of its own and a large entry is read without one. [`Message::into_owned`] keeps a
//! decoded message past its input.
//!
//! A decoder ignores the trailing components of a SEQUENCE whose tags it does not recognize, as §4 requires,
//! once it has read every component it knows. Strings that name something, a DN, an attribute description, an
//! OID or a URI, must be UTF-8. A diagnostic message is decoded lossily.

use crate::ber::{Node, Reader, tag};
use crate::controls::SYNC_STATE;
use crate::error::{Error, Result};
use crate::filter::Filter;
use std::borrow::Cow;
use std::fmt;

/// `maxInt` (§4.1.1).
pub const MAX_INT: i64 = 2_147_483_647;

/// A message ID, from 0 to `maxInt` (§4.1.1.1). Zero is the ID of an unsolicited notification.
pub type MessageId = i32;

/// A string a message borrows or owns.
pub type Str<'a> = Cow<'a, str>;

/// Bytes a message borrows or owns.
pub type Bytes<'a> = Cow<'a, [u8]>;

/// The `resultCode` of an `LDAPResult` (§4.1.9). The enumeration is extensible, so any value from 0 to
/// `maxInt` decodes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResultCode(pub u32);

macro_rules! result_codes {
    ($($name:ident = $value:literal, $text:literal;)*) => {
        impl ResultCode {
            $(
                #[doc = concat!("`", $text, "` (", stringify!($value), ").")]
                pub const $name: ResultCode = ResultCode($value);
            )*

            /// The name §4.1.9 gives the code, if it gives one.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some($text),)*
                    _ => None,
                }
            }
        }
    };
}

result_codes! {
    SUCCESS = 0, "success";
    OPERATIONS_ERROR = 1, "operationsError";
    PROTOCOL_ERROR = 2, "protocolError";
    TIME_LIMIT_EXCEEDED = 3, "timeLimitExceeded";
    SIZE_LIMIT_EXCEEDED = 4, "sizeLimitExceeded";
    COMPARE_FALSE = 5, "compareFalse";
    COMPARE_TRUE = 6, "compareTrue";
    AUTH_METHOD_NOT_SUPPORTED = 7, "authMethodNotSupported";
    STRONGER_AUTH_REQUIRED = 8, "strongerAuthRequired";
    REFERRAL = 10, "referral";
    ADMIN_LIMIT_EXCEEDED = 11, "adminLimitExceeded";
    UNAVAILABLE_CRITICAL_EXTENSION = 12, "unavailableCriticalExtension";
    CONFIDENTIALITY_REQUIRED = 13, "confidentialityRequired";
    SASL_BIND_IN_PROGRESS = 14, "saslBindInProgress";
    NO_SUCH_ATTRIBUTE = 16, "noSuchAttribute";
    UNDEFINED_ATTRIBUTE_TYPE = 17, "undefinedAttributeType";
    INAPPROPRIATE_MATCHING = 18, "inappropriateMatching";
    CONSTRAINT_VIOLATION = 19, "constraintViolation";
    ATTRIBUTE_OR_VALUE_EXISTS = 20, "attributeOrValueExists";
    INVALID_ATTRIBUTE_SYNTAX = 21, "invalidAttributeSyntax";
    NO_SUCH_OBJECT = 32, "noSuchObject";
    ALIAS_PROBLEM = 33, "aliasProblem";
    INVALID_DN_SYNTAX = 34, "invalidDNSyntax";
    ALIAS_DEREFERENCING_PROBLEM = 36, "aliasDereferencingProblem";
    INAPPROPRIATE_AUTHENTICATION = 48, "inappropriateAuthentication";
    INVALID_CREDENTIALS = 49, "invalidCredentials";
    INSUFFICIENT_ACCESS_RIGHTS = 50, "insufficientAccessRights";
    BUSY = 51, "busy";
    UNAVAILABLE = 52, "unavailable";
    UNWILLING_TO_PERFORM = 53, "unwillingToPerform";
    LOOP_DETECT = 54, "loopDetect";
    NAMING_VIOLATION = 64, "namingViolation";
    OBJECT_CLASS_VIOLATION = 65, "objectClassViolation";
    NOT_ALLOWED_ON_NON_LEAF = 66, "notAllowedOnNonLeaf";
    NOT_ALLOWED_ON_RDN = 67, "notAllowedOnRDN";
    ENTRY_ALREADY_EXISTS = 68, "entryAlreadyExists";
    OBJECT_CLASS_MODS_PROHIBITED = 69, "objectClassModsProhibited";
    AFFECTS_MULTIPLE_DSAS = 71, "affectsMultipleDSAs";
    OTHER = 80, "other";
}

impl fmt::Display for ResultCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({})", self.0),
            None => write!(f, "result code {}", self.0),
        }
    }
}

impl fmt::Debug for ResultCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// An `LDAPResult` (§4.1.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdapResult<'a> {
    /// The result code.
    pub code: ResultCode,
    /// The `matchedDN`.
    pub matched_dn: Str<'a>,
    /// The `diagnosticMessage`.
    pub diagnostic: Str<'a>,
    /// The URIs of a `referral`, empty when it is absent.
    pub referral: Vec<Str<'a>>,
}

impl<'a> LdapResult<'a> {
    /// A result with `code` and every other field empty.
    pub fn new(code: ResultCode) -> LdapResult<'a> {
        LdapResult {
            code,
            matched_dn: Cow::Borrowed(""),
            diagnostic: Cow::Borrowed(""),
            referral: Vec::new(),
        }
    }

    /// The result past the input it was decoded from.
    pub fn into_owned(self) -> LdapResult<'static> {
        LdapResult {
            code: self.code,
            matched_dn: owned(self.matched_dn),
            diagnostic: owned(self.diagnostic),
            referral: self.referral.into_iter().map(owned).collect(),
        }
    }

    /// `Ok` for `success`, and the result as an error otherwise.
    pub fn success(&self) -> Result<()> {
        if self.code == ResultCode::SUCCESS {
            Ok(())
        } else {
            Err(Error::Server {
                code: self.code,
                message: self.diagnostic.to_string(),
            })
        }
    }

    fn components(&self) -> Vec<Node<'_>> {
        let mut out = vec![
            Node::integer(tag::ENUMERATED, self.code.0.into()),
            str_node(tag::OCTET_STRING, &self.matched_dn),
            str_node(tag::OCTET_STRING, &self.diagnostic),
        ];
        if !self.referral.is_empty() {
            let uris = self
                .referral
                .iter()
                .map(|uri| str_node(tag::OCTET_STRING, uri))
                .collect();
            out.push(Node::Constructed(tag::context(3, true), uris));
        }
        out
    }

    fn decode_components(r: &mut Reader<'a>) -> Result<LdapResult<'a>> {
        let code = r.integer(tag::ENUMERATED, "a result code")?;
        let code = u32::try_from(code).ok().filter(|&c| i64::from(c) <= MAX_INT);
        let code = ResultCode(code.ok_or(Error::Malformed("a result code past maxInt"))?);
        let matched_dn = utf8(r.expect(tag::OCTET_STRING, "a matched DN")?, "a matched DN")?;
        let diagnostic = String::from_utf8_lossy(r.expect(tag::OCTET_STRING, "a diagnostic message")?);
        let mut referral = Vec::new();
        if let Some(uris) = r.optional(tag::context(3, true))? {
            referral = uri_list(uris, "a referral")?;
        }
        Ok(LdapResult {
            code,
            matched_dn,
            diagnostic,
            referral,
        })
    }
}

/// A `Control` (§4.1.11).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control<'a> {
    /// The `controlType`, an OID.
    pub oid: Str<'a>,
    /// The `criticality`.
    pub critical: bool,
    /// The `controlValue`.
    pub value: Option<Bytes<'a>>,
}

impl<'a> Control<'a> {
    /// The control past the input it was decoded from.
    pub fn into_owned(self) -> Control<'static> {
        Control {
            oid: owned(self.oid),
            critical: self.critical,
            value: self.value.map(owned_bytes),
        }
    }

    fn node(&self) -> Node<'_> {
        let mut parts = vec![str_node(tag::OCTET_STRING, &self.oid)];
        if self.critical {
            parts.push(Node::boolean(tag::BOOLEAN, true));
        }
        if let Some(value) = &self.value {
            parts.push(Node::octets(tag::OCTET_STRING, value));
        }
        Node::Constructed(tag::SEQUENCE, parts)
    }

    fn decode(contents: &'a [u8]) -> Result<Control<'a>> {
        let mut r = Reader::new(contents);
        let oid = utf8(r.expect(tag::OCTET_STRING, "a control type")?, "a control type")?;
        let critical = match r.optional(tag::BOOLEAN)? {
            Some(contents) => crate::ber::decode_boolean(contents, "a control's criticality")?,
            None => false,
        };
        let value = r.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
        skip_rest(r)?;
        Ok(Control { oid, critical, value })
    }
}

/// An `LDAPMessage` (§4.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    /// The `messageID`.
    pub id: MessageId,
    /// The `protocolOp`.
    pub op: Op<'a>,
    /// The `controls`, empty when they are absent.
    pub controls: Vec<Control<'a>>,
}

impl<'a> Message<'a> {
    /// The message encoded, in a buffer of exactly its length.
    pub fn encode(&self) -> Vec<u8> {
        self.node().encode()
    }

    /// The message as an encoding tree.
    pub fn node(&self) -> Node<'_> {
        let mut parts = vec![Node::integer(tag::INTEGER, self.id.into()), self.op.node()];
        if !self.controls.is_empty() {
            parts.push(Node::Constructed(
                tag::context(0, true),
                self.controls.iter().map(Control::node).collect(),
            ));
        }
        Node::Constructed(tag::SEQUENCE, parts)
    }

    /// One message, which must fill `buf` exactly. An unsolicited notification whose `responseName` follows
    /// its `extendedResp` in the message, as [MS-ADTS] 5.1.1.6 lays out the Notice of Disconnection, has that
    /// name read into the response.
    pub fn decode(buf: &'a [u8]) -> Result<Message<'a>> {
        let mut outer = Reader::new(buf);
        let mut r = outer.constructed(tag::SEQUENCE, "an LDAPMessage")?;
        outer.finish("bytes after an LDAPMessage")?;
        let id = r.integer(tag::INTEGER, "a message ID")?;
        if !(0..=MAX_INT).contains(&id) {
            return Err(Error::Malformed("a message ID past maxInt"));
        }
        let (op_tag, op_contents) = r.element()?;
        let mut op = Op::decode(op_tag, op_contents)?;
        if id == 0
            && let Op::ExtendedResponse(response) = &mut op
            && response.name.is_none()
            && let Some(name) = r.optional(RESPONSE_NAME)?
        {
            response.name = Some(utf8(name, "an extended response name")?);
        }
        let mut controls = Vec::new();
        if let Some(list) = r.optional(tag::context(0, true))? {
            let mut list = Reader::new(list);
            while !list.is_empty() {
                controls.push(Control::decode(list.expect(tag::SEQUENCE, "a control")?)?);
            }
        }
        skip_rest(r)?;
        if matches!(&op, Op::SearchResultReference(uris) if uris.is_empty())
            && !controls.iter().any(|control| control.oid == SYNC_STATE)
        {
            return Err(Error::Malformed(
                "a search result reference with no URIs and no Sync State Control",
            ));
        }
        Ok(Message {
            id: id as MessageId,
            op,
            controls,
        })
    }

    /// The message past the input it was decoded from.
    pub fn into_owned(self) -> Message<'static> {
        Message {
            id: self.id,
            op: self.op.into_owned(),
            controls: self.controls.into_iter().map(Control::into_owned).collect(),
        }
    }
}

/// The `protocolOp` of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op<'a> {
    /// `bindRequest` (§4.2).
    BindRequest(BindRequest<'a>),
    /// `bindResponse` (§4.2.2).
    BindResponse(BindResponse<'a>),
    /// `unbindRequest` (§4.3).
    UnbindRequest,
    /// `searchRequest` (§4.5.1).
    SearchRequest(SearchRequest<'a>),
    /// `searchResEntry` (§4.5.2).
    SearchResultEntry(SearchResultEntry<'a>),
    /// `searchResDone` (§4.5.2).
    SearchResultDone(LdapResult<'a>),
    /// `searchResRef`, the URIs of a continuation reference (§4.5.3). They are none only in a reference that
    /// carries a Sync State Control, which RFC 4533 §3.3.2 and §3.4.2 send empty for a reference that is
    /// unchanged or gone.
    SearchResultReference(Vec<Str<'a>>),
    /// `modifyRequest` (§4.6).
    ModifyRequest(ModifyRequest<'a>),
    /// `modifyResponse` (§4.6).
    ModifyResponse(LdapResult<'a>),
    /// `addRequest` (§4.7).
    AddRequest(AddRequest<'a>),
    /// `addResponse` (§4.7).
    AddResponse(LdapResult<'a>),
    /// `delRequest`, the DN of the entry (§4.8).
    DelRequest(Str<'a>),
    /// `delResponse` (§4.8).
    DelResponse(LdapResult<'a>),
    /// `modDNRequest` (§4.9).
    ModifyDnRequest(ModifyDnRequest<'a>),
    /// `modDNResponse` (§4.9).
    ModifyDnResponse(LdapResult<'a>),
    /// `compareRequest` (§4.10).
    CompareRequest(CompareRequest<'a>),
    /// `compareResponse` (§4.10).
    CompareResponse(LdapResult<'a>),
    /// `abandonRequest`, the ID of the operation to abandon (§4.11).
    AbandonRequest(MessageId),
    /// `extendedReq` (§4.12).
    ExtendedRequest(ExtendedRequest<'a>),
    /// `extendedResp` (§4.12).
    ExtendedResponse(ExtendedResponse<'a>),
    /// `intermediateResponse` (§4.13).
    IntermediateResponse(IntermediateResponse<'a>),
}

const BIND_REQUEST: u8 = tag::application(0, true);
const BIND_RESPONSE: u8 = tag::application(1, true);
const UNBIND_REQUEST: u8 = tag::application(2, false);
const SEARCH_REQUEST: u8 = tag::application(3, true);
const SEARCH_RESULT_ENTRY: u8 = tag::application(4, true);
const SEARCH_RESULT_DONE: u8 = tag::application(5, true);
const MODIFY_REQUEST: u8 = tag::application(6, true);
const MODIFY_RESPONSE: u8 = tag::application(7, true);
const ADD_REQUEST: u8 = tag::application(8, true);
const ADD_RESPONSE: u8 = tag::application(9, true);
const DEL_REQUEST: u8 = tag::application(10, false);
const DEL_RESPONSE: u8 = tag::application(11, true);
const MODIFY_DN_REQUEST: u8 = tag::application(12, true);
const MODIFY_DN_RESPONSE: u8 = tag::application(13, true);
const COMPARE_REQUEST: u8 = tag::application(14, true);
const COMPARE_RESPONSE: u8 = tag::application(15, true);
const ABANDON_REQUEST: u8 = tag::application(16, false);
const SEARCH_RESULT_REFERENCE: u8 = tag::application(19, true);
const EXTENDED_REQUEST: u8 = tag::application(23, true);
const EXTENDED_RESPONSE: u8 = tag::application(24, true);
const INTERMEDIATE_RESPONSE: u8 = tag::application(25, true);

impl<'a> Op<'a> {
    fn node(&self) -> Node<'_> {
        match self {
            Op::BindRequest(req) => Node::Constructed(BIND_REQUEST, req.components()),
            Op::BindResponse(resp) => Node::Constructed(BIND_RESPONSE, resp.components()),
            Op::UnbindRequest => Node::octets(UNBIND_REQUEST, &[]),
            Op::SearchRequest(req) => Node::Constructed(SEARCH_REQUEST, req.components()),
            Op::SearchResultEntry(entry) => Node::Constructed(SEARCH_RESULT_ENTRY, entry.components()),
            Op::SearchResultDone(result) => Node::Constructed(SEARCH_RESULT_DONE, result.components()),
            Op::SearchResultReference(uris) => Node::Constructed(
                SEARCH_RESULT_REFERENCE,
                uris.iter().map(|uri| str_node(tag::OCTET_STRING, uri)).collect(),
            ),
            Op::ModifyRequest(req) => Node::Constructed(MODIFY_REQUEST, req.components()),
            Op::ModifyResponse(result) => Node::Constructed(MODIFY_RESPONSE, result.components()),
            Op::AddRequest(req) => Node::Constructed(ADD_REQUEST, req.components()),
            Op::AddResponse(result) => Node::Constructed(ADD_RESPONSE, result.components()),
            Op::DelRequest(dn) => str_node(DEL_REQUEST, dn),
            Op::DelResponse(result) => Node::Constructed(DEL_RESPONSE, result.components()),
            Op::ModifyDnRequest(req) => Node::Constructed(MODIFY_DN_REQUEST, req.components()),
            Op::ModifyDnResponse(result) => Node::Constructed(MODIFY_DN_RESPONSE, result.components()),
            Op::CompareRequest(req) => Node::Constructed(COMPARE_REQUEST, req.components()),
            Op::CompareResponse(result) => Node::Constructed(COMPARE_RESPONSE, result.components()),
            Op::AbandonRequest(id) => Node::integer(ABANDON_REQUEST, (*id).into()),
            Op::ExtendedRequest(req) => Node::Constructed(EXTENDED_REQUEST, req.components()),
            Op::ExtendedResponse(resp) => Node::Constructed(EXTENDED_RESPONSE, resp.components()),
            Op::IntermediateResponse(resp) => Node::Constructed(INTERMEDIATE_RESPONSE, resp.components()),
        }
    }

    fn decode(op_tag: u8, contents: &'a [u8]) -> Result<Op<'a>> {
        let mut r = Reader::new(contents);
        let op = match op_tag {
            BIND_REQUEST => Op::BindRequest(BindRequest::decode(&mut r)?),
            BIND_RESPONSE => Op::BindResponse(BindResponse::decode(&mut r)?),
            UNBIND_REQUEST => {
                if !contents.is_empty() {
                    return Err(Error::Malformed("an unbind request with contents"));
                }
                Op::UnbindRequest
            }
            SEARCH_REQUEST => Op::SearchRequest(SearchRequest::decode(&mut r)?),
            SEARCH_RESULT_ENTRY => Op::SearchResultEntry(SearchResultEntry::decode(&mut r)?),
            SEARCH_RESULT_DONE => Op::SearchResultDone(LdapResult::decode_components(&mut r)?),
            SEARCH_RESULT_REFERENCE => {
                return Ok(Op::SearchResultReference(uris(
                    contents,
                    "a search result reference",
                )?));
            }
            MODIFY_REQUEST => Op::ModifyRequest(ModifyRequest::decode(&mut r)?),
            MODIFY_RESPONSE => Op::ModifyResponse(LdapResult::decode_components(&mut r)?),
            ADD_REQUEST => Op::AddRequest(AddRequest::decode(&mut r)?),
            ADD_RESPONSE => Op::AddResponse(LdapResult::decode_components(&mut r)?),
            DEL_REQUEST => return Ok(Op::DelRequest(utf8(contents, "a DN to delete")?)),
            DEL_RESPONSE => Op::DelResponse(LdapResult::decode_components(&mut r)?),
            MODIFY_DN_REQUEST => Op::ModifyDnRequest(ModifyDnRequest::decode(&mut r)?),
            MODIFY_DN_RESPONSE => Op::ModifyDnResponse(LdapResult::decode_components(&mut r)?),
            COMPARE_REQUEST => Op::CompareRequest(CompareRequest::decode(&mut r)?),
            COMPARE_RESPONSE => Op::CompareResponse(LdapResult::decode_components(&mut r)?),
            ABANDON_REQUEST => {
                let id = crate::ber::decode_integer(contents, "an abandoned message ID")?;
                if !(0..=MAX_INT).contains(&id) {
                    return Err(Error::Malformed("an abandoned message ID past maxInt"));
                }
                return Ok(Op::AbandonRequest(id as MessageId));
            }
            EXTENDED_REQUEST => Op::ExtendedRequest(ExtendedRequest::decode(&mut r)?),
            EXTENDED_RESPONSE => Op::ExtendedResponse(ExtendedResponse::decode(&mut r)?),
            INTERMEDIATE_RESPONSE => Op::IntermediateResponse(IntermediateResponse::decode(&mut r)?),
            _ => return Err(Error::Malformed("an unknown protocol operation")),
        };
        skip_rest(r)?;
        Ok(op)
    }

    /// The operation past the input it was decoded from.
    pub fn into_owned(self) -> Op<'static> {
        match self {
            Op::BindRequest(req) => Op::BindRequest(req.into_owned()),
            Op::BindResponse(resp) => Op::BindResponse(resp.into_owned()),
            Op::UnbindRequest => Op::UnbindRequest,
            Op::SearchRequest(req) => Op::SearchRequest(req.into_owned()),
            Op::SearchResultEntry(entry) => Op::SearchResultEntry(entry.into_owned()),
            Op::SearchResultDone(result) => Op::SearchResultDone(result.into_owned()),
            Op::SearchResultReference(uris) => {
                Op::SearchResultReference(uris.into_iter().map(owned).collect())
            }
            Op::ModifyRequest(req) => Op::ModifyRequest(req.into_owned()),
            Op::ModifyResponse(result) => Op::ModifyResponse(result.into_owned()),
            Op::AddRequest(req) => Op::AddRequest(req.into_owned()),
            Op::AddResponse(result) => Op::AddResponse(result.into_owned()),
            Op::DelRequest(dn) => Op::DelRequest(owned(dn)),
            Op::DelResponse(result) => Op::DelResponse(result.into_owned()),
            Op::ModifyDnRequest(req) => Op::ModifyDnRequest(req.into_owned()),
            Op::ModifyDnResponse(result) => Op::ModifyDnResponse(result.into_owned()),
            Op::CompareRequest(req) => Op::CompareRequest(req.into_owned()),
            Op::CompareResponse(result) => Op::CompareResponse(result.into_owned()),
            Op::AbandonRequest(id) => Op::AbandonRequest(id),
            Op::ExtendedRequest(req) => Op::ExtendedRequest(req.into_owned()),
            Op::ExtendedResponse(resp) => Op::ExtendedResponse(resp.into_owned()),
            Op::IntermediateResponse(resp) => Op::IntermediateResponse(resp.into_owned()),
        }
    }
}

/// A `BindRequest` (§4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindRequest<'a> {
    /// The protocol `version`, 3 for this protocol.
    pub version: u8,
    /// The `name`, a DN, or empty.
    pub name: Str<'a>,
    /// The `authentication`.
    pub auth: Authentication<'a>,
}

/// The `AuthenticationChoice` of a bind.
#[derive(Clone, PartialEq, Eq)]
pub enum Authentication<'a> {
    /// `simple`, the password.
    Simple(Bytes<'a>),
    /// `sasl`, a step of a SASL mechanism's exchange.
    Sasl {
        /// The SASL mechanism.
        mechanism: Str<'a>,
        /// The `credentials`, absent when the mechanism sends none at this step.
        credentials: Option<Bytes<'a>>,
    },
}

impl fmt::Debug for Authentication<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Authentication::Simple(_) => f.write_str("Simple(..)"),
            Authentication::Sasl {
                mechanism,
                credentials,
            } => f
                .debug_struct("Sasl")
                .field("mechanism", mechanism)
                .field("credentials", &credentials.as_ref().map(|c| c.len()))
                .finish(),
        }
    }
}

const SIMPLE: u8 = tag::context(0, false);
const SASL: u8 = tag::context(3, true);

impl<'a> BindRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let auth = match &self.auth {
            Authentication::Simple(password) => Node::octets(SIMPLE, password),
            Authentication::Sasl {
                mechanism,
                credentials,
            } => {
                let mut parts = vec![str_node(tag::OCTET_STRING, mechanism)];
                if let Some(credentials) = credentials {
                    parts.push(Node::octets(tag::OCTET_STRING, credentials));
                }
                Node::Constructed(SASL, parts)
            }
        };
        vec![
            Node::integer(tag::INTEGER, self.version.into()),
            str_node(tag::OCTET_STRING, &self.name),
            auth,
        ]
    }

    fn decode(r: &mut Reader<'a>) -> Result<BindRequest<'a>> {
        let version = r.integer(tag::INTEGER, "a bind version")?;
        let version = u8::try_from(version).ok().filter(|v| (1..=127).contains(v));
        let version = version.ok_or(Error::Malformed("a bind version outside 1 to 127"))?;
        let name = utf8(r.expect(tag::OCTET_STRING, "a bind name")?, "a bind name")?;
        let auth = match r.element()? {
            (SIMPLE, password) => Authentication::Simple(Cow::Borrowed(password)),
            (SASL, contents) => {
                let mut sasl = Reader::new(contents);
                let mechanism = utf8(
                    sasl.expect(tag::OCTET_STRING, "a SASL mechanism")?,
                    "a SASL mechanism",
                )?;
                let credentials = sasl.optional(tag::OCTET_STRING)?.map(Cow::Borrowed);
                skip_rest(sasl)?;
                Authentication::Sasl {
                    mechanism,
                    credentials,
                }
            }
            _ => return Err(Error::Malformed("an unknown authentication choice")),
        };
        Ok(BindRequest { version, name, auth })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> BindRequest<'static> {
        let auth = match self.auth {
            Authentication::Simple(password) => Authentication::Simple(owned_bytes(password)),
            Authentication::Sasl {
                mechanism,
                credentials,
            } => Authentication::Sasl {
                mechanism: owned(mechanism),
                credentials: credentials.map(owned_bytes),
            },
        };
        BindRequest {
            version: self.version,
            name: owned(self.name),
            auth,
        }
    }
}

/// A `BindResponse` (§4.2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindResponse<'a> {
    /// The `LDAPResult` that the response begins with, whose code is `saslBindInProgress` while a SASL bind
    /// goes on.
    pub result: LdapResult<'a>,
    /// The `serverSaslCreds`.
    pub server_sasl_creds: Option<Bytes<'a>>,
}

const SERVER_SASL_CREDS: u8 = tag::context(7, false);

impl<'a> BindResponse<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let mut parts = self.result.components();
        if let Some(creds) = &self.server_sasl_creds {
            parts.push(Node::octets(SERVER_SASL_CREDS, creds));
        }
        parts
    }

    fn decode(r: &mut Reader<'a>) -> Result<BindResponse<'a>> {
        let result = LdapResult::decode_components(r)?;
        let server_sasl_creds = r.optional(SERVER_SASL_CREDS)?.map(Cow::Borrowed);
        Ok(BindResponse {
            result,
            server_sasl_creds,
        })
    }

    /// The response past the input it was decoded from.
    pub fn into_owned(self) -> BindResponse<'static> {
        BindResponse {
            result: self.result.into_owned(),
            server_sasl_creds: self.server_sasl_creds.map(owned_bytes),
        }
    }
}

/// The `scope` of a search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// `baseObject` (0).
    Base,
    /// `singleLevel` (1).
    OneLevel,
    /// `wholeSubtree` (2).
    Subtree,
}

/// The `derefAliases` of a search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerefAliases {
    /// `neverDerefAliases` (0).
    Never,
    /// `derefInSearching` (1).
    InSearching,
    /// `derefFindingBaseObj` (2).
    FindingBase,
    /// `derefAlways` (3).
    Always,
}

/// A `SearchRequest` (§4.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRequest<'a> {
    /// The `baseObject`.
    pub base: Str<'a>,
    /// How far below `base` the search looks.
    pub scope: Scope,
    /// The `derefAliases`.
    pub deref: DerefAliases,
    /// The `sizeLimit`, 0 for none.
    pub size_limit: i32,
    /// The `timeLimit` in seconds, 0 for none.
    pub time_limit: i32,
    /// The `typesOnly`.
    pub types_only: bool,
    /// Which entries to give of those within the scope.
    pub filter: Filter<'a>,
    /// The `attributes`, selectors of what to return.
    pub attributes: Vec<Str<'a>>,
}

impl<'a> SearchRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let scope = match self.scope {
            Scope::Base => 0,
            Scope::OneLevel => 1,
            Scope::Subtree => 2,
        };
        let deref = match self.deref {
            DerefAliases::Never => 0,
            DerefAliases::InSearching => 1,
            DerefAliases::FindingBase => 2,
            DerefAliases::Always => 3,
        };
        vec![
            str_node(tag::OCTET_STRING, &self.base),
            Node::integer(tag::ENUMERATED, scope),
            Node::integer(tag::ENUMERATED, deref),
            Node::integer(tag::INTEGER, self.size_limit.into()),
            Node::integer(tag::INTEGER, self.time_limit.into()),
            Node::boolean(tag::BOOLEAN, self.types_only),
            self.filter.node(),
            Node::Constructed(
                tag::SEQUENCE,
                self.attributes
                    .iter()
                    .map(|attr| str_node(tag::OCTET_STRING, attr))
                    .collect(),
            ),
        ]
    }

    fn decode(r: &mut Reader<'a>) -> Result<SearchRequest<'a>> {
        let base = utf8(r.expect(tag::OCTET_STRING, "a search base")?, "a search base")?;
        let scope = match r.integer(tag::ENUMERATED, "a search scope")? {
            0 => Scope::Base,
            1 => Scope::OneLevel,
            2 => Scope::Subtree,
            _ => return Err(Error::Malformed("an unknown search scope")),
        };
        let deref = match r.integer(tag::ENUMERATED, "an alias dereferencing")? {
            0 => DerefAliases::Never,
            1 => DerefAliases::InSearching,
            2 => DerefAliases::FindingBase,
            3 => DerefAliases::Always,
            _ => return Err(Error::Malformed("an unknown alias dereferencing")),
        };
        let size_limit = limit(
            r.integer(tag::INTEGER, "a size limit")?,
            "a size limit past maxInt",
        )?;
        let time_limit = limit(
            r.integer(tag::INTEGER, "a time limit")?,
            "a time limit past maxInt",
        )?;
        let types_only = r.boolean(tag::BOOLEAN, "a types-only flag")?;
        let filter = Filter::decode(r)?;
        let mut list = r.constructed(tag::SEQUENCE, "an attribute selection")?;
        let mut attributes = Vec::new();
        while !list.is_empty() {
            attributes.push(utf8(
                list.expect(tag::OCTET_STRING, "an attribute selector")?,
                "an attribute selector",
            )?);
        }
        Ok(SearchRequest {
            base,
            scope,
            deref,
            size_limit,
            time_limit,
            types_only,
            filter,
            attributes,
        })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> SearchRequest<'static> {
        SearchRequest {
            base: owned(self.base),
            scope: self.scope,
            deref: self.deref,
            size_limit: self.size_limit,
            time_limit: self.time_limit,
            types_only: self.types_only,
            filter: self.filter.into_owned(),
            attributes: self.attributes.into_iter().map(owned).collect(),
        }
    }
}

/// A `PartialAttribute` (§4.1.7), a description and its values, which may be none. In an `Attribute` there is
/// at least one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialAttribute<'a> {
    /// The `type`, an attribute description.
    pub name: Str<'a>,
    /// The `vals`.
    pub values: Vec<Bytes<'a>>,
}

impl<'a> PartialAttribute<'a> {
    fn node(&self) -> Node<'_> {
        Node::Constructed(
            tag::SEQUENCE,
            vec![
                str_node(tag::OCTET_STRING, &self.name),
                Node::Constructed(
                    tag::SET,
                    self.values
                        .iter()
                        .map(|v| Node::octets(tag::OCTET_STRING, v))
                        .collect(),
                ),
            ],
        )
    }

    pub(crate) fn decode(contents: &'a [u8], at_least_one: bool) -> Result<PartialAttribute<'a>> {
        let mut r = Reader::new(contents);
        let name = utf8(
            r.expect(tag::OCTET_STRING, "an attribute description")?,
            "an attribute description",
        )?;
        let mut set = r.constructed(tag::SET, "an attribute's values")?;
        let mut values = Vec::new();
        while !set.is_empty() {
            values.push(Cow::Borrowed(
                set.expect(tag::OCTET_STRING, "an attribute value")?,
            ));
        }
        if at_least_one && values.is_empty() {
            return Err(Error::Malformed("an attribute with no values"));
        }
        skip_rest(r)?;
        Ok(PartialAttribute { name, values })
    }

    /// The attribute past the input it was decoded from.
    pub fn into_owned(self) -> PartialAttribute<'static> {
        PartialAttribute {
            name: owned(self.name),
            values: self.values.into_iter().map(owned_bytes).collect(),
        }
    }
}

fn attribute_list<'a>(
    r: &mut Reader<'a>,
    at_least_one: bool,
    what: &'static str,
) -> Result<Vec<PartialAttribute<'a>>> {
    let mut list = r.constructed(tag::SEQUENCE, what)?;
    let mut out = Vec::new();
    while !list.is_empty() {
        out.push(PartialAttribute::decode(
            list.expect(tag::SEQUENCE, what)?,
            at_least_one,
        )?);
    }
    Ok(out)
}

/// A `SearchResultEntry` (§4.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResultEntry<'a> {
    /// The `objectName`, a DN.
    pub dn: Str<'a>,
    /// The attributes that the search asked for, without their values where it asked for types only.
    pub attributes: Vec<PartialAttribute<'a>>,
}

impl<'a> SearchResultEntry<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        vec![
            str_node(tag::OCTET_STRING, &self.dn),
            Node::Constructed(
                tag::SEQUENCE,
                self.attributes.iter().map(PartialAttribute::node).collect(),
            ),
        ]
    }

    fn decode(r: &mut Reader<'a>) -> Result<SearchResultEntry<'a>> {
        let dn = utf8(r.expect(tag::OCTET_STRING, "an entry's DN")?, "an entry's DN")?;
        let attributes = attribute_list(r, false, "an entry's attributes")?;
        Ok(SearchResultEntry { dn, attributes })
    }

    /// The entry past the input it was decoded from.
    pub fn into_owned(self) -> SearchResultEntry<'static> {
        SearchResultEntry {
            dn: owned(self.dn),
            attributes: self
                .attributes
                .into_iter()
                .map(PartialAttribute::into_owned)
                .collect(),
        }
    }

    /// The values of the attribute whose description is `name`, matched without regard to ASCII case, or
    /// none.
    pub fn values(&self, name: &str) -> &[Bytes<'a>] {
        self.attributes
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(name))
            .map_or(&[], |a| &a.values)
    }
}

/// The `operation` of a change in a modify request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModifyOperation {
    /// `add` (0).
    Add,
    /// `delete` (1).
    Delete,
    /// `replace` (2).
    Replace,
}

/// One change of a `ModifyRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change<'a> {
    /// Whether the values are added, deleted or put in place of the attribute's.
    pub operation: ModifyOperation,
    /// The attribute and the values that the operation applies.
    pub modification: PartialAttribute<'a>,
}

/// A `ModifyRequest` (§4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModifyRequest<'a> {
    /// The `object`, a DN.
    pub dn: Str<'a>,
    /// The `changes`, applied in order.
    pub changes: Vec<Change<'a>>,
}

impl<'a> ModifyRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let changes = self
            .changes
            .iter()
            .map(|change| {
                let operation = match change.operation {
                    ModifyOperation::Add => 0,
                    ModifyOperation::Delete => 1,
                    ModifyOperation::Replace => 2,
                };
                Node::Constructed(
                    tag::SEQUENCE,
                    vec![
                        Node::integer(tag::ENUMERATED, operation),
                        change.modification.node(),
                    ],
                )
            })
            .collect();
        vec![
            str_node(tag::OCTET_STRING, &self.dn),
            Node::Constructed(tag::SEQUENCE, changes),
        ]
    }

    fn decode(r: &mut Reader<'a>) -> Result<ModifyRequest<'a>> {
        let dn = utf8(r.expect(tag::OCTET_STRING, "a DN to modify")?, "a DN to modify")?;
        let mut list = r.constructed(tag::SEQUENCE, "a list of changes")?;
        let mut changes = Vec::new();
        while !list.is_empty() {
            let mut change = list.constructed(tag::SEQUENCE, "a change")?;
            let operation = match change.integer(tag::ENUMERATED, "a modify operation")? {
                0 => ModifyOperation::Add,
                1 => ModifyOperation::Delete,
                2 => ModifyOperation::Replace,
                _ => return Err(Error::Malformed("an unknown modify operation")),
            };
            let modification =
                PartialAttribute::decode(change.expect(tag::SEQUENCE, "a modification")?, false)?;
            skip_rest(change)?;
            changes.push(Change {
                operation,
                modification,
            });
        }
        Ok(ModifyRequest { dn, changes })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> ModifyRequest<'static> {
        ModifyRequest {
            dn: owned(self.dn),
            changes: self
                .changes
                .into_iter()
                .map(|c| Change {
                    operation: c.operation,
                    modification: c.modification.into_owned(),
                })
                .collect(),
        }
    }
}

/// An `AddRequest` (§4.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddRequest<'a> {
    /// The `entry`, a DN.
    pub dn: Str<'a>,
    /// The `attributes`, each with at least one value.
    pub attributes: Vec<PartialAttribute<'a>>,
}

impl<'a> AddRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        vec![
            str_node(tag::OCTET_STRING, &self.dn),
            Node::Constructed(
                tag::SEQUENCE,
                self.attributes.iter().map(PartialAttribute::node).collect(),
            ),
        ]
    }

    fn decode(r: &mut Reader<'a>) -> Result<AddRequest<'a>> {
        let dn = utf8(r.expect(tag::OCTET_STRING, "a DN to add")?, "a DN to add")?;
        let attributes = attribute_list(r, true, "an entry's attributes")?;
        Ok(AddRequest { dn, attributes })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> AddRequest<'static> {
        AddRequest {
            dn: owned(self.dn),
            attributes: self
                .attributes
                .into_iter()
                .map(PartialAttribute::into_owned)
                .collect(),
        }
    }
}

/// A `ModifyDNRequest` (§4.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModifyDnRequest<'a> {
    /// The `entry`, a DN.
    pub dn: Str<'a>,
    /// The `newrdn`.
    pub new_rdn: Str<'a>,
    /// The `deleteoldrdn`.
    pub delete_old_rdn: bool,
    /// The `newSuperior`.
    pub new_superior: Option<Str<'a>>,
}

const NEW_SUPERIOR: u8 = tag::context(0, false);

impl<'a> ModifyDnRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let mut parts = vec![
            str_node(tag::OCTET_STRING, &self.dn),
            str_node(tag::OCTET_STRING, &self.new_rdn),
            Node::boolean(tag::BOOLEAN, self.delete_old_rdn),
        ];
        if let Some(superior) = &self.new_superior {
            parts.push(str_node(NEW_SUPERIOR, superior));
        }
        parts
    }

    fn decode(r: &mut Reader<'a>) -> Result<ModifyDnRequest<'a>> {
        let dn = utf8(r.expect(tag::OCTET_STRING, "a DN to rename")?, "a DN to rename")?;
        let new_rdn = utf8(r.expect(tag::OCTET_STRING, "a new RDN")?, "a new RDN")?;
        let delete_old_rdn = r.boolean(tag::BOOLEAN, "a delete-old-RDN flag")?;
        let new_superior = match r.optional(NEW_SUPERIOR)? {
            Some(superior) => Some(utf8(superior, "a new superior")?),
            None => None,
        };
        Ok(ModifyDnRequest {
            dn,
            new_rdn,
            delete_old_rdn,
            new_superior,
        })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> ModifyDnRequest<'static> {
        ModifyDnRequest {
            dn: owned(self.dn),
            new_rdn: owned(self.new_rdn),
            delete_old_rdn: self.delete_old_rdn,
            new_superior: self.new_superior.map(owned),
        }
    }
}

/// A `CompareRequest` (§4.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareRequest<'a> {
    /// The `entry`, a DN.
    pub dn: Str<'a>,
    /// The attribute description of the `ava`.
    pub attribute: Str<'a>,
    /// The assertion value of the `ava`.
    pub value: Bytes<'a>,
}

impl<'a> CompareRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        vec![
            str_node(tag::OCTET_STRING, &self.dn),
            Node::Constructed(
                tag::SEQUENCE,
                vec![
                    str_node(tag::OCTET_STRING, &self.attribute),
                    Node::octets(tag::OCTET_STRING, &self.value),
                ],
            ),
        ]
    }

    fn decode(r: &mut Reader<'a>) -> Result<CompareRequest<'a>> {
        let dn = utf8(r.expect(tag::OCTET_STRING, "a DN to compare")?, "a DN to compare")?;
        let mut ava = r.constructed(tag::SEQUENCE, "an assertion")?;
        let attribute = utf8(
            ava.expect(tag::OCTET_STRING, "an attribute description")?,
            "an attribute description",
        )?;
        let value = Cow::Borrowed(ava.expect(tag::OCTET_STRING, "an assertion value")?);
        skip_rest(ava)?;
        Ok(CompareRequest { dn, attribute, value })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> CompareRequest<'static> {
        CompareRequest {
            dn: owned(self.dn),
            attribute: owned(self.attribute),
            value: owned_bytes(self.value),
        }
    }
}

/// An `ExtendedRequest` (§4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedRequest<'a> {
    /// The `requestName`, an OID.
    pub name: Str<'a>,
    /// The `requestValue`.
    pub value: Option<Bytes<'a>>,
}

const REQUEST_NAME: u8 = tag::context(0, false);
const REQUEST_VALUE: u8 = tag::context(1, false);

impl<'a> ExtendedRequest<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let mut parts = vec![str_node(REQUEST_NAME, &self.name)];
        if let Some(value) = &self.value {
            parts.push(Node::octets(REQUEST_VALUE, value));
        }
        parts
    }

    fn decode(r: &mut Reader<'a>) -> Result<ExtendedRequest<'a>> {
        let name = utf8(
            r.expect(REQUEST_NAME, "an extended request name")?,
            "an extended request name",
        )?;
        let value = r.optional(REQUEST_VALUE)?.map(Cow::Borrowed);
        Ok(ExtendedRequest { name, value })
    }

    /// The request past the input it was decoded from.
    pub fn into_owned(self) -> ExtendedRequest<'static> {
        ExtendedRequest {
            name: owned(self.name),
            value: self.value.map(owned_bytes),
        }
    }
}

/// An `ExtendedResponse` (§4.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedResponse<'a> {
    /// The `LDAPResult` that the response begins with.
    pub result: LdapResult<'a>,
    /// The `responseName`, an OID.
    pub name: Option<Str<'a>>,
    /// The `responseValue`.
    pub value: Option<Bytes<'a>>,
}

const RESPONSE_NAME: u8 = tag::context(10, false);
const RESPONSE_VALUE: u8 = tag::context(11, false);

impl<'a> ExtendedResponse<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let mut parts = self.result.components();
        if let Some(name) = &self.name {
            parts.push(str_node(RESPONSE_NAME, name));
        }
        if let Some(value) = &self.value {
            parts.push(Node::octets(RESPONSE_VALUE, value));
        }
        parts
    }

    fn decode(r: &mut Reader<'a>) -> Result<ExtendedResponse<'a>> {
        let result = LdapResult::decode_components(r)?;
        let name = match r.optional(RESPONSE_NAME)? {
            Some(name) => Some(utf8(name, "an extended response name")?),
            None => None,
        };
        let value = r.optional(RESPONSE_VALUE)?.map(Cow::Borrowed);
        Ok(ExtendedResponse { result, name, value })
    }

    /// The response past the input it was decoded from.
    pub fn into_owned(self) -> ExtendedResponse<'static> {
        ExtendedResponse {
            result: self.result.into_owned(),
            name: self.name.map(owned),
            value: self.value.map(owned_bytes),
        }
    }
}

/// An `IntermediateResponse` (§4.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntermediateResponse<'a> {
    /// The `responseName`, an OID.
    pub name: Option<Str<'a>>,
    /// The `responseValue`.
    pub value: Option<Bytes<'a>>,
}

const INTERMEDIATE_NAME: u8 = tag::context(0, false);
const INTERMEDIATE_VALUE: u8 = tag::context(1, false);

impl<'a> IntermediateResponse<'a> {
    fn components(&self) -> Vec<Node<'_>> {
        let mut parts = Vec::new();
        if let Some(name) = &self.name {
            parts.push(str_node(INTERMEDIATE_NAME, name));
        }
        if let Some(value) = &self.value {
            parts.push(Node::octets(INTERMEDIATE_VALUE, value));
        }
        parts
    }

    fn decode(r: &mut Reader<'a>) -> Result<IntermediateResponse<'a>> {
        let name = match r.optional(INTERMEDIATE_NAME)? {
            Some(name) => Some(utf8(name, "an intermediate response name")?),
            None => None,
        };
        let value = r.optional(INTERMEDIATE_VALUE)?.map(Cow::Borrowed);
        Ok(IntermediateResponse { name, value })
    }

    /// The response past the input it was decoded from.
    pub fn into_owned(self) -> IntermediateResponse<'static> {
        IntermediateResponse {
            name: self.name.map(owned),
            value: self.value.map(owned_bytes),
        }
    }
}

pub(crate) fn utf8<'a>(bytes: &'a [u8], what: &'static str) -> Result<Str<'a>> {
    std::str::from_utf8(bytes)
        .map(Cow::Borrowed)
        .map_err(|_| Error::Malformed(what))
}

pub(crate) fn str_node<'a>(tag: u8, s: &'a str) -> Node<'a> {
    Node::octets(tag, s.as_bytes())
}

pub(crate) fn owned(s: Str<'_>) -> Str<'static> {
    Cow::Owned(s.into_owned())
}

pub(crate) fn owned_bytes(b: Bytes<'_>) -> Bytes<'static> {
    Cow::Owned(b.into_owned())
}

pub(crate) fn skip_rest(mut r: Reader<'_>) -> Result<()> {
    while !r.is_empty() {
        r.element()?;
    }
    Ok(())
}

fn uris<'a>(contents: &'a [u8], what: &'static str) -> Result<Vec<Str<'a>>> {
    let mut r = Reader::new(contents);
    let mut uris = Vec::new();
    while !r.is_empty() {
        uris.push(utf8(r.expect(tag::OCTET_STRING, what)?, what)?);
    }
    Ok(uris)
}

fn uri_list<'a>(contents: &'a [u8], what: &'static str) -> Result<Vec<Str<'a>>> {
    let uris = uris(contents, what)?;
    if uris.is_empty() {
        return Err(Error::Malformed("a list of URIs that is empty"));
    }
    Ok(uris)
}

fn limit(value: i64, what: &'static str) -> Result<i32> {
    i32::try_from(value)
        .ok()
        .filter(|v| *v >= 0)
        .ok_or(Error::Malformed(what))
}
