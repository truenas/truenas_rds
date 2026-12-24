// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! LDAP connections on a [`Loop`], the callback loop of `truenas_ros`'s io_uring client.
//!
//! [`Ldap`] is one connection on a loop. Each operation takes a callback, which the loop runs on its thread
//! with the loop itself once the operation ends, so the callback can start the next operation. Operations on
//! one connection may overlap. A callback never runs before the call that started its operation returns, so a
//! failure found at once reaches it through the loop as any other failure does.
//!
//! [`Ldap::pages`] walks a search a page at a time with the paged results control of RFC 2696, and
//! [`Ldap::values`] reads every value of an attribute that a server gives in parts.
//!
//! [`Pool`] lends the connections to one directory to the requests that share them, at most a size of them at
//! once, and closes those that stay idle.
//!
//! A loop runs on one thread, which another loop may drive. Other threads reach it through its `LoopHandle`.
//! Work that blocks runs on the loop's pool and answers through a callback. That work is the TLS handshake
//! that installs kernel TLS and the first step of a GSS-API bind, which may ask the KDC for a ticket. A
//! connect looks a host's name up through the caller's `truenas_dns` resolver on the loop.

mod frame;
mod ldap;
pub mod pool;
mod range;
mod url;
mod walk;

pub use crate::owned::{Attribute, Entry, Extended, Found, Modification, Query};
pub use ldap::{Done, Ldap, Stream, Streamed};
pub use pool::{Lease, Pool};
pub use range::Range;
pub use truenas_dns::client::Resolver;
pub use truenas_ktls::Connector;
pub use truenas_rds_common::event_loop::{
    Framer, Frames, Loop, Options, config, frames, new_loop, new_loop_with,
};
pub use url::Url;
pub use walk::Next;

use crate::conn::MESSAGE_MAX;

const _: () = assert!(
    MESSAGE_MAX <= truenas_rds_common::event_loop::MESSAGE_MAX,
    "an LDAP message must fit a frame of the loop"
);
