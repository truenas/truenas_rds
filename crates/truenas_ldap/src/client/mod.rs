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
pub use ldap::{Done, Ldap};
pub use pool::{Lease, Pool};
pub use range::Range;
pub use truenas_dns::client::Resolver;
pub use truenas_ktls::Connector;
pub use url::Url;
pub use walk::Next;

use crate::conn::MESSAGE_MAX;
use crate::error::{Error, Result};
use std::io;
use std::time::Duration;
use truenas_ros::net::client::{ClientLoop, LoopOptions};
use truenas_ros::net::{ClientConfig, Framing};

/// How one connection of a [`Loop`] delimits the frames that it reads. Each connection brings its own, so one
/// loop carries connections of more than one protocol.
pub type Framer = Box<dyn FnMut(&[u8]) -> Framing>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub type Frames = fn(&[u8], &mut Framer) -> Framing;

/// A loop of `truenas_ros`'s io_uring client that runs directory connections.
pub type Loop = ClientLoop<Framer, Frames>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub fn frames(buf: &[u8], framer: &mut Framer) -> Framing {
    framer(buf)
}

/// How [`new_loop`] makes a loop.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Options {
    /// The most connections open at once.
    pub connections: u32,
    /// The bound on a connect, and on its TLS handshake. `None` leaves both to the kernel and the server.
    pub connect_timeout: Option<Duration>,
    /// Close a connection that receives nothing for this long, even with a response awaited.
    pub idle_timeout: Option<Duration>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            connections: 16,
            connect_timeout: Some(Duration::from_secs(30)),
            idle_timeout: None,
        }
    }
}

/// The configuration of the client under a loop that runs LDAP connections as `options` says, for a host
/// that makes the loop itself.
pub fn config(options: &Options) -> ClientConfig {
    ClientConfig {
        pool_size: options.connections,
        max_reply_bytes: MESSAGE_MAX,
        connect_timeout: options.connect_timeout,
        tls_handshake_timeout: options.connect_timeout,
        idle_timeout: options.idle_timeout,
        match_replies: false,
        scrub_buffers: true,
        ..ClientConfig::default()
    }
}

/// A loop for LDAP connections as `options` says, with a ring and a pool of its own. Where io_uring is
/// unavailable this fails with an [`Error::Io`] whose raw OS error is `ENOSYS`, `EPERM` or `EACCES`, or
/// `ENOMEM` where the ring cannot pin its memory.
pub fn new_loop(options: &Options) -> Result<Loop> {
    new_loop_with(options, LoopOptions::default())
}

/// A loop as [`new_loop`] makes one, on the ring and with the pool that `loop_options` gives.
pub fn new_loop_with(options: &Options, loop_options: LoopOptions) -> Result<Loop> {
    Loop::with_options(config(options), frames as Frames, loop_options).map_err(client_error)
}

fn client_error(err: truenas_ros::Error) -> Error {
    Error::Io(io::Error::from(err))
}
