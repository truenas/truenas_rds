// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The client protocols of winbindd and sssd, for the local daemons:
//! passwd and group entries, a user's groups, SIDs and the ids they map
//! to, and winbindd's domains.
//!
//! Each daemon has a module, [`winbind`] and [`sss`]. In each, `Request`
//! builds a request and `Reply` reads a reply without I/O, and `Client`
//! sends requests over the daemon's Unix socket. [`Client`] here is one
//! handle over either, for the questions both answer.
//!
//! | | [`winbind::Client`] | [`sss::Client`] |
//! |---|---|---|
//! | A passwd entry | `getpwnam`, `getpwuid`, `getpwsid` | `getpwnam`, `getpwuid` |
//! | A group entry | `getgrnam`, `getgrgid` | `getgrnam`, `getgrgid` |
//! | A user's groups | `getgrouplist`, `user_sids` | `initgroups` |
//! | The SID of a name or an id | `lookup_name`, `ids_to_sids` | `sid_by_name`, `sid_by_uid`, `sid_by_gid` |
//! | The name or the id of a SID | `lookup_sid`, `sids_to_ids` | `name_by_sid`, `id_by_sid` |
//! | Every entry | `passwd_entries`, `group_entries` | `passwd_entries`, `group_entries` |
//! | Every name of a domain | `user_names`, `group_names` | |
//! | Domains, and whether each is reachable | `domains`, `domain_info`, `ping_dc`, `dcs` | |
//! | Attributes the daemon stored | | `user_attributes`, `group_attributes` |
//!
//! [`sss::Pam`] asks sssd one more thing, of its PAM responder: whether an
//! account may be used now, as the account phase of a login decides it.
//!
//! [`Client`] asks whichever daemon it was connected to: `user_by_name`,
//! `user_by_uid`, `group_by_name`, `group_by_gid`, `groups_of`,
//! `sids_to_ids`, `ids_to_sids`, `users` and `groups`. A user's groups
//! include its primary group from either daemon, and an id maps to no SID
//! where the daemon's entry has none. `domains` is winbindd's to answer
//! and `account` sssd's, and each is `None` from the other.
//!
//! ```no_run
//! use truenas_ds_client::{sss, winbind};
//!
//! let mut winbindd = winbind::Client::local()?;
//! if let Some(user) = winbindd.getpwnam("EXAMPLE\\alice")? {
//!     let groups = winbindd.getgrouplist(&user.name)?;
//!     println!("{} is uid {} in {groups:?}", user.name, user.uid);
//! }
//!
//! let mut sssd = sss::Client::local()?;
//! if let Some(user) = sssd.getpwnam("alice@example.test")? {
//!     let groups = sssd.initgroups(&user.name)?;
//!     println!("{} is uid {} in {groups:?}", user.name, user.uid);
//! }
//! # Ok::<(), truenas_ds_client::Error>(())
//! ```
//!
//! # No answer
//!
//! A lookup a daemon has no entry for is `Ok(None)`, and from neither is
//! that proof that an account is gone. winbindd reports a name it does not
//! know and a domain it could not ask the same way:
//! [`domains`](winbind::Client::domains) says whether a domain was
//! reachable. sssd answers from its cache while it cannot reach its
//! directory, so `None` may be an account it never cached.
//!
//! # Entries
//!
//! A name must be UTF-8 and not empty, since it goes back into lookups and
//! stands in authorization decisions. A reply that holds any other name is
//! [`Error::Malformed`]. GECOS, directory and shell decode lossily. The
//! password fields are not kept.
//!
//! # The socket
//!
//! A client connects only to a socket in a directory, both owned by the
//! user the daemon runs as, root unless told otherwise, and neither a
//! symbolic link. No other user may write to the directory unless it is
//! sticky. Anything else is [`Error::Untrusted`]. The directories above it
//! must be ones that only root can change, as the system's are.
//!
//! # Connections
//!
//! A client holds one connection and sends one request at a time. A
//! daemon closes connections that sit idle, so a call that finds its
//! connection closed opens another, once, and asks again. An enumeration
//! is not carried over: the daemon holds its place on the connection it
//! began on, and it ends with the error where that closes.
//!
//! # Versions
//!
//! winbindd's interface version 33, and of sssd's responders version 1
//! of the NSS protocol and version 3 of the PAM protocol. A daemon of
//! another version is [`Error::Version`] at connect, before any other
//! request is sent.
//!
//! # Wire formats
//!
//! Integers are in the host's byte order in both.
//!
//! A winbindd request is a fixed structure of 2136 bytes and a response
//! one of 4008, each followed by variable data whose length it carries. A
//! string field is 256 bytes and NUL-terminated, so an argument is at
//! most 255 bytes.
//!
//! An sssd request or reply is a header of four 32-bit integers followed by a
//! body that the command defines. The header holds the whole length, the
//! command, an errno with which a reply refuses the request, and a reserved
//! word. A responder reads at most 1024 bytes of request, so a name is at most
//! 1007 bytes.

#![forbid(unsafe_code)]

mod client;
mod error;
mod link;
pub mod sss;
mod types;
pub mod winbind;

pub use client::{Backend, Client, Entries};
pub use error::{Error, Result, Status};
pub use types::{Group, IdKind, Passwd, Sid, UnixId};
