// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The FreeIPA client side over LDAP, which covers a host's enrollment, keys
//! for the host and its services, the services themselves, the domain's CA
//! certificates and its SMB domain.
//!
//! The crate is split as `truenas_ldap` is. What needs no I/O is always
//! there. [`Domain`] gives the DNs, the entries and the changes that IPA's
//! own commands write, so the directory's plugins and access control treat
//! them the same way. [`Host`], [`Service`], [`SmbDomain`] and [`Keys`] read
//! what comes back, through the table of [`schema`], which gives each
//! attribute the syntax that FreeIPA's schema gives it. [`names`] checks a
//! name before it goes into a DN, a filter or a principal. Keys come from
//! IPA's keytab extended operation, whose request and reply [`getkeytab`]
//! encodes and decodes. The server makes the keys at random or from a
//! password and returns them, and [`Keys::add_to`] writes them into a key
//! table through `truenas_krb5`. The server sends keys only over a
//! connection with a Kerberos or TLS security layer.
//!
//! With the `client` feature, on by default, [`client::Ipa`] works through
//! one connection to one of the domain's servers on a loop of
//! `truenas_ldap`'s client, and each request takes a callback that the loop
//! runs once the request ends. The connection is bound as whoever acts,
//! which is an administrator to join a host and the host itself to add and
//! key its services. A refusal therefore comes from the domain, often as
//! `insufficientAccessRights`.
//!
//! [`api`] is FreeIPA's JSON API without I/O, which carries what LDAP does
//! not, such as a host's certificate. With the `client` feature,
//! [`client::Api`] calls it over HTTPS on the same loop, authenticated with
//! Negotiate, to have the domain's CA issue a host's certificate and to
//! revoke one.
//!
//! ```no_run
//! # #[cfg(feature = "client")] {
//! use truenas_ipa::client::Ipa;
//! use truenas_krb5::{EncType, Keytab, kinit_password};
//! use truenas_ldap::client::{self, Ldap, Options, Resolver, Url};
//!
//! kinit_password("admin", "the password", None)?;
//! let mut lp = client::new_loop(&Options::default())?;
//! let resolver = Resolver::system()?;
//! let url: Url = "ldap://server.ipa.example".parse()?;
//! Ldap::connect(&mut lp, &resolver, &url, None, |lp, ldap| {
//!     let ldap = ldap.expect("a connection");
//!     ldap.bind_gssapi(lp, None, move |lp, bound| {
//!         bound.expect("a Kerberos bind");
//!         let ipa = Ipa::new(ldap, "IPA.EXAMPLE", "dc=ipa,dc=example").expect("the domain");
//!         let keying = ipa.clone();
//!         ipa.join(lp, "nas.ipa.example", move |lp, host| {
//!             let host = host.expect("the host joined");
//!             let aes = [
//!                 EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
//!                 EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
//!             ];
//!             let principal = host.principal.as_deref().unwrap();
//!             keying.new_keys(lp, principal, &aes, None, |lp, keys| {
//!                 let keytab = Keytab::open("FILE:/etc/krb5.keytab").expect("the key table");
//!                 keys.and_then(|keys| keys.add_to(&keytab)).expect("the keys kept");
//!                 lp.stop();
//!             });
//!         });
//!     });
//! });
//! lp.run()?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # What IPA does that this does not
//!
//! IPA's commands do some of their work outside the directory. This crate
//! does not do that work. It does not check in DNS that a host name resolves,
//! which `host_add` does unless forced. It does not revoke certificates
//! through the CA, which `host_disable` and `service_del` do. A host that
//! leaves keeps its entry.
//!
//! # Requirements
//!
//! The crate needs `libkrb5-3` and `libgssapi-krb5-2` through `truenas_krb5`
//! and `truenas_ldap`, and io_uring for `truenas_ldap`'s client. TLS needs
//! the kernel's `tls` module. It has been checked against FreeIPA 4.13.

#![forbid(unsafe_code)]

pub mod api;
#[cfg(feature = "client")]
pub mod client;
mod domain;
mod error;
pub mod getkeytab;
pub mod names;
pub mod schema;

pub use domain::{
    CERTIFICATE_ATTRIBUTES, Domain, Host, Keys, Service, SmbDomain, ca_certificates, key_removal,
    nt_hash_regeneration,
};
pub use error::{Error, Result};
