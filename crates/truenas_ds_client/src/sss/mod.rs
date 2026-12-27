// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! sssd's client protocol.
//!
//! [`Request`] builds a request and [`Reply`] reads a reply without I/O.
//! [`Client`] sends requests over the socket of the NSS responder, and
//! [`Pam`] asks the PAM responder whether an account may be used. No
//! request here changes what sssd serves, though a lookup makes it fetch
//! and cache what it did not hold.
//!
//! ```
//! use truenas_ds_client::sss::{HEADER_LEN, Reply, Request};
//!
//! let request = Request::getpwnam("alice@example.test")?;
//! let bytes = request.as_bytes(); // send these to the responder
//! assert_eq!(bytes.len(), HEADER_LEN + "alice@example.test".len() + 1);
//!
//! # let received: &[u8] = &[];
//! if let Ok(reply) = Reply::parse(received) {
//!     if reply.errno().is_none() {
//!         let entry = reply.passwd()?;
//!     }
//! }
//! # Ok::<(), truenas_ds_client::Error>(())
//! ```

mod client;
mod pam;
mod types;
mod wire;

pub use client::{Client, DEFAULT_DIR, Entries};
pub use pam::Pam;
pub use types::{Account, PamStatus};
pub use wire::{HEADER_LEN, MAX_CERTIFICATE_REQUEST, MAX_REQUEST, Reply, Request};
