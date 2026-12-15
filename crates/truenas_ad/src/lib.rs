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
//! - [`schema`] is the table of the attributes read, each with the syntax
//!   that [MS-ADTS] 3.1.1.2.2.2 gives it, so a SID, a GUID, a FILETIME or a
//!   word of flags decodes as what it is.
//! - [`Sid`] reads and writes a SID in the forms of [MS-DTYP] 2.4.2.
//!
//! With the `client` feature, on by default, [`client`] holds the drivers, which run on a loop of
//! `truenas_ldap`'s client and answer through callbacks. [`client::Locator`] looks the records up through
//! `truenas_dns` on the loop and pings over the loop's UDP sockets. [`client::Directory`] reads
//! through a connection on the loop to a DC.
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
mod directory;
mod error;
pub mod locate;
pub mod ping;
pub mod schema;
mod sid;

pub use directory::{
    Account, ForestDomain, ForestMember, Group, TRUST_ATTRIBUTE_FOREST_TRANSITIVE,
    TRUST_ATTRIBUTE_WITHIN_FOREST, TRUST_DIRECTION_INBOUND, TRUST_DIRECTION_OUTBOUND, TRUST_TYPE_UPLEVEL,
    Trust, control, escape, forest_domains, token_groups,
};
pub use error::{Error, Result};
pub use locate::DomainController;
pub use ping::{DcFlags, Netlogon, Ping};
pub use sid::Sid;
