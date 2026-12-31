// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A client of `truenas_dsd`, the daemon that answers for the users and groups of a host's directories.
//!
//! A [`Client`] sends one request at a time over the daemon's Unix socket and waits for the answer, which
//! borrows its texts from the client until the next request. [`wire`] holds the messages that both ends of
//! the socket speak.
//!
//! ```no_run
//! use truenas_dsd_client::{Client, Key, Range};
//!
//! let mut client = Client::default();
//! if let Some(user) = client.user(Key::Name("alice"))? {
//!     println!("{} has the uid {}", user.name, user.uid);
//! }
//!
//! let mut after = String::new();
//! loop {
//!     let page = client.users(Range { after: &after, ..Range::default() })?;
//!     for user in &page.entries {
//!         println!("{}", user.name);
//!     }
//!     match page.next {
//!         Some(next) => after = next.to_owned(),
//!         None => break,
//!     }
//! }
//! # Ok::<(), truenas_dsd_client::Error>(())
//! ```

mod client;
mod error;
mod fork;
mod link;
pub mod wire;

pub use client::{Client, SOCKET, TIMEOUT};
pub use error::{Error, Result};
pub use wire::{Domain, Group, Key, Page, Range, Refusal, User};
