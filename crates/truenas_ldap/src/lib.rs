// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! LDAP's client protocol of RFC 4511, without I/O.
//!
//! [`message`] encodes and decodes every message of the protocol, in BER as RFC 4511 §5.1 restricts it
//! ([`ber`]). [`filter`] reads and writes search filters in the string form of RFC 4515, and [`dn`] DNs in
//! that of RFC 4514. [`extended`] holds paged results, StartTLS, "Who am I?" and Password Modify, and
//! [`controls`] sorting, virtual list views, dereferencing and content synchronization. [`sasl`]
//! runs EXTERNAL, GSSAPI and GSS-SPNEGO binds and their security layers.
//!
//! [`Query`], [`Entry`], [`Modification`] and the other owned values are what the client's operations take
//! and return. They carry no I/O, so code that builds requests and reads replies does not need the client.
//! [`syntax`] decodes an attribute's values by the syntax that a schema gives it, and [`schema`] reads the
//! root DSE and the descriptions of a server's subschema. [`ldif`] reads and writes entries and changes as
//! LDIF.
//!
//! [`Connection`] is one session. It numbers the requests, holds binds and StartTLS to the order RFC 4511 and
//! RFC 4513 give them, runs the steps of a SASL bind, and wraps and unwraps under a security layer. It reads
//! no socket. A transport sends what [`Connection::transmit`] hands out and passes each frame it receives,
//! delimited as [`Connection::framing`] says, to [`Connection::receive`].
//!
//! A buffer that held a secret is burned before it is released, whether an unsent request, a plaintext under
//! a security layer or a Password Modify value. The bytes a request hands out to send are the transport's to
//! burn after sending, and a [`Secret`] burns itself.
//!
//! With the `client` feature, on by default, [`client`] is that transport. It runs sessions over the io_uring
//! client of `truenas_ros`, which burns its buffers, with TLS through `truenas_ktls`.
#![forbid(unsafe_code)]

pub mod ber;
#[cfg(feature = "client")]
pub mod client;
mod conn;
pub mod controls;
pub mod dn;
mod error;
pub mod extended;
pub mod filter;
pub mod ldif;
pub mod message;
mod owned;
pub mod sasl;
pub mod schema;
pub mod syntax;

pub use conn::{ABANDONED_KEPT, Connection, Event, Framing, MESSAGE_MAX, Operation, Response};
pub use dn::Dn;
pub use error::{Error, Result};
pub use extended::{PagedResults, PasswordModify, Secret};
pub use filter::Filter;
pub use message::{
    AddRequest, Authentication, BindRequest, BindResponse, Change, CompareRequest, Control, DerefAliases,
    ExtendedRequest, ExtendedResponse, IntermediateResponse, LdapResult, Message, MessageId, ModifyDnRequest,
    ModifyOperation, ModifyRequest, Op, PartialAttribute, ResultCode, Scope, SearchRequest,
    SearchResultEntry,
};
pub use owned::{Attribute, Entry, Extended, Found, Modification, Query};
pub use sasl::{GssContext, GssInitiator, GssMechanism, Protection, SecurityLayer};
