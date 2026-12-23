// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! GSSAPI over the system `libgssapi_krb5`: names, credentials, and both
//! sides of the security-context loop, for SPNEGO and Kerberos.
//!
//! [`AcceptorCred`] holds the identity tokens are checked against, drawn
//! from a key table.
//! [`Acceptor`] runs the accept side one token at a time, and
//! [`OwningAcceptor`] does the same over a credential of its own, so that
//! it can move to another thread and wait for a second leg. [`Name`] carries
//! the authenticated initiator, and [`Acceptor::source_pac`] gives the PAC of
//! its Kerberos ticket once the crate has checked it against the service's own
//! keys.
//!
//! [`InitiatorCred`] holds the tickets of a credential cache, and
//! [`Initiator`] runs the initiating side toward a service, such as a
//! client's SASL bind to a directory, optionally bound to a TLS channel.
//!
//! [`Context`] is the established context taken out of either side once it
//! completes, which signs, checks, seals and opens the messages that follow.
//!
//! ```no_run
//! use truenas_gssapi::{AcceptorCred, Step};
//!
//! let cred = AcceptorCred::from_keytab("FILE:/etc/krb5.keytab", None)?;
//! let mut acceptor = truenas_gssapi::Acceptor::new(&cred);
//!
//! // `token` is the initiator's Negotiate blob (base64-decoded).
//! # let token = &b""[..];
//! match acceptor.step(token)? {
//!     Step::Continue { token } => { /* send as the next challenge */ }
//!     Step::Complete { .. } => {
//!         // A directory's user is the PAC's, and a ticket without one is refused.
//!         let Some(pac) = acceptor.source_pac()? else { return Ok(()) };
//!         let _ = pac;
//!     }
//! }
//! # Ok::<(), truenas_gssapi::Error>(())
//! ```
//!
//! # Identity comes from the mechanism, not a claim
//!
//! The authenticated name is whatever the initiator's ticket proves.
//! [`Name::localname`] maps it to a Unix account by the mechanism's own rules,
//! which for Kerberos are the `auth_to_local` rules in `krb5.conf`. A name that
//! does not map is an error and never a guess. Feeding that account to a name
//! service is the caller's step.
//!
//! A user of a directory is identified by the SIDs of its ticket's PAC, which
//! [`Acceptor::source_pac`] gives once its server checksum verifies under a key
//! of the acceptor's key table. A ticket of a directory's realm that has no
//! PAC identifies no one there. [`Name::localname`] gives the account that the
//! rules name, which for a directory user of the same name as a local account,
//! `root` among them, is that local account, so it is not how a directory's
//! users are mapped.
//!
//! # Handles are `Send`, not `Sync`
//!
//! Every handle wraps a library object used from one thread at a time.
//! [`AcceptorCred`], [`InitiatorCred`] and [`Name`] are `Send`;
//! [`Acceptor`] borrows a credential and is stepped in place, so one
//! exchange stays on one thread, while [`OwningAcceptor`] and
//! [`Initiator`] carry their credentials and are `Send`. [`Context`] is
//! `Send` and owns itself, so it may move to the thread that serves its
//! messages. Nothing shares a handle across threads.
//!
//! # Errors
//!
//! [`Error`] carries the raw major and minor status and the library's rendering
//! of both, captured at the failing call under the mechanism that produced the
//! minor status. The routine field classifies as [`RoutineError`], whose
//! variants keep the C bindings' `GSS_S_` names. A per message token that
//! replay or sequence detection flags is an error too, and [`Supplementary`]
//! says which status the detection gave it.
//!
//! # Requirements
//!
//! Building needs `libkrb5-dev`, and running needs `libgssapi-krb5-2`. The
//! crate is checked against MIT Kerberos 1.21.3. A live exchange needs
//! `/etc/krb5.conf`, and a key table with the acceptor's key or a credential
//! cache with the initiator's tickets.

mod accept;
mod buf;
mod context;
mod cred;
mod error;
mod ffi;
mod initiate;
mod name;
mod oid;
mod pac;
mod util;

pub use accept::{Acceptor, ContextFlags, OwningAcceptor, Step};
pub use context::{Context, Opened, Unwrapped, WrapLengths};
pub use cred::{AcceptorCred, InitiatorCred};
pub use error::{Error, Result, RoutineError, Supplementary};
pub use initiate::Initiator;
pub use name::{AttributeValue, Name};
pub use oid::Oid;
