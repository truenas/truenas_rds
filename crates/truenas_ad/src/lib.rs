// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! Active Directory's client side, written from Microsoft's Open
//! Specifications.
//!
//! The crate is split as `truenas_ldap` is. What needs no I/O is always
//! there:
//!
//! - [`ping`] encodes the LDAP ping of [MS-ADTS] 6.3.3 and decodes its
//!   reply, the NETLOGON_SAM_LOGON_RESPONSE_EX of 6.3.1.9, as messages of
//!   `truenas_ldap`'s codec.
//! - [`locate`] finds a domain controller as [MS-ADTS] 6.3.6 describes.
//!   [`locate::Search`] decides which SRV records to look up and whom to
//!   ping, and [`locate::Pings`] is one round of pings. A driver does the
//!   lookups, the sending and the waiting.
//! - [`Account`], [`Group`] and [`Trust`] give the filters and attributes
//!   that find and read them, and read them from the entries that come back.
//!   An account's lockout and the expiry of its password are what the DC
//!   works out as it answers, and a user's groups are the `tokenGroups` it
//!   expands through nested groups.
//! - [`computer`] is a computer's account: the entry that creates it, its
//!   password as `unicodePwd`, the changes to its password and its SPNs, and
//!   the salt of [MS-KILE] 3.1.1.2 that its keys are made with.
//! - [`schema`] is the table of the attributes read, each with the syntax
//!   that [MS-ADTS] 3.1.1.2.2.2 gives it, so a SID, a GUID, a FILETIME or a
//!   word of flags decodes as what it is.
//! - [`extended_dn`] is the control of [MS-ADTS] 3.1.1.3.4.1.5 and the
//!   extended DNs that it asks for, which carry the GUID of the object named.
//! - [`Sid`] reads and writes a SID in the forms of [MS-DTYP] 2.4.2.
//!
//! With the `client` feature, on by default, [`client`] holds the drivers, which run on a loop of
//! `truenas_rds_common` and answer through callbacks. [`client::Locator`] looks the records up through
//! `truenas_dns` on the loop and pings over the loop's UDP sockets. [`client::Directory`] reads, and joins
//! a computer, changes its account and leaves, through a connection on the loop to a DC.
//!
//! With the `cache` feature, on by default, [`cache::DcCache`] keeps the DCs that the locator found and that
//! clients used in a `truenas_dns` cache that the processes of a host share. A locator that is given one
//! tries those DCs before it looks up any SRV records.
//!
//! ```no_run
//! # #[cfg(feature = "client")] {
//! use truenas_ad::DcFlags;
//! use truenas_ad::client::Locator;
//! use truenas_dns::client::Resolver;
//! use truenas_ldap::client::{self, Options};
//!
//! let mut lp = client::new_loop(&Options::default())?;
//! let locator = Locator::new(Resolver::system()?);
//! let needs = DcFlags::KDC | DcFlags::WRITABLE;
//! locator.find(&mut lp, "example.test", None, needs, |lp, dc| {
//!     let dc = dc.expect("a domain controller");
//!     println!("{} in {}", dc.netlogon.host, dc.netlogon.dc_site);
//!     lp.stop();
//! });
//! lp.run()?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]

#[cfg(feature = "cache")]
pub mod cache;
#[cfg(feature = "client")]
pub mod client;
pub mod computer;
mod directory;
mod error;
pub mod extended_dn;
pub mod locate;
pub mod ping;
pub mod schema;

pub use directory::{
    Account, DIRSYNC, DirSync, ForestDomain, ForestMember, Group, NOTIFICATION,
    TRUST_ATTRIBUTE_FOREST_TRANSITIVE, TRUST_ATTRIBUTE_WITHIN_FOREST, TRUST_DIRECTION_INBOUND,
    TRUST_DIRECTION_OUTBOUND, TRUST_TYPE_UPLEVEL, Trust, control, current_time, dirsync, dirsync_flags,
    dns_name, domain_scope, escape, forest_domains, notification, token_groups,
};
pub use error::{Error, Result};
pub use locate::{DomainController, Wanted};
pub use ping::{DcFlags, Netlogon, Ping};
pub use truenas_rds_common::sid::Sid;
