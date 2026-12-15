// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! winbindd's client protocol.
//!
//! [`Request`] builds a request and [`Reply`] reads a response without I/O.
//! [`Client`] sends requests over the daemon's Unix socket. No request here
//! changes what the daemon serves, except that mapping a SID may allocate it an
//! id.
//!
//! ```
//! use truenas_ds_client::winbind::{REQUEST_LEN, Reply, Request};
//!
//! let mut request = Request::getpwnam("EXAMPLE\\alice")?;
//! request.identify(std::process::id(), "example");
//! let bytes = request.as_bytes(); // send these to winbindd
//! assert_eq!(bytes.len(), REQUEST_LEN);
//!
//! # let received: &[u8] = &[];
//! if let Ok(reply) = Reply::parse(received) {
//!     if reply.is_ok() {
//!         let entry = reply.passwd()?;
//!     }
//! }
//! # Ok::<(), truenas_ds_client::Error>(())
//! ```

mod client;
mod types;
mod wire;

pub use client::{Client, DEFAULT_DIR, Entries};
pub use types::{Dc, Domain, DomainInfo, Info, Name, SidType, TrustKind};
pub use wire::{REQUEST_LEN, RESPONSE_LEN, Reply, Request};
