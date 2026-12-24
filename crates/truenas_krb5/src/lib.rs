// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Bindings to the system MIT Kerberos library (`libkrb5`): principals,
//! key tables, credential caches, initial-credential acquisition, and
//! S4U2Self.
//!
//! [`Principal`] parses and renders principal names with the library's own
//! quoting rules. [`Keytab`] reads, writes and serializes key tables, among
//! them key tables held wholly in memory, so key material never has to touch a
//! filesystem path. [`Ccache`] reads credential caches, and [`kinit_keytab`]
//! and [`kinit_password`] acquire initial credentials into one, with the
//! lifetime that [`InitOptions`] asks for. [`kinit_certificate`] acquires
//! them with a certificate, and [`Ccache::renew`] renews a renewable ticket.
//! [`InitOptions`] may name a KDC proxy of [MS-KKDCP] in place of the KDCs
//! of `krb5.conf`, take the principal as an enterprise name of RFC 6806, such
//! as a user principal name, and armour the request with FAST, RFC 6113.
//! [`Ccache::s4u2self`] asks the KDC
//! for a ticket to a service in a user's name, which a KDC refuses for an
//! account it would issue no tickets to. [`service_ticket_at`] gets a ticket to a service with a cache's
//! ticket-granting ticket from a KDC that the caller names, and stores it in that cache. [`string_to_key`]
//! derives a key from a
//! password with a salt and an iteration count that the caller chooses.
//!
//! ```
//! use truenas_krb5::{EncType, KeySpec, Keytab};
//!
//! let kt = Keytab::from_bytes(&[])?;
//! kt.add_entry(
//!     "HTTP/nas.example.test@EXAMPLE.TEST",
//!     EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
//!     3,
//!     KeySpec::Password("correct horse"),
//! )?;
//!
//! let entry = kt.entries()?.next().unwrap()?;
//! assert_eq!(entry.principal.components, ["HTTP", "nas.example.test"]);
//! assert_eq!(entry.vno, 3);
//!
//! let bytes = kt.as_bytes()?; // a FILE-format keytab
//! assert_eq!(&bytes[..2], &[0x05, 0x02]);
//! # Ok::<(), truenas_krb5::Error>(())
//! ```
//!
//! # Handles own their context
//!
//! libkrb5 requires every handle to be used with the `krb5_context` that
//! produced it, from one thread at a time. Each [`Keytab`] and [`Ccache`]
//! therefore owns a context of its own, so the types are `Send` and not `Sync`,
//! and handles from different values never mix. An operation that needs several
//! handles, such as [`kinit_keytab`], takes names and resolves them in a
//! context of its own.
//!
//! # Identity is UTF-8
//!
//! Realm and principal components round-trip into lookups and stand in
//! authorization decisions, so a stray byte in one is refused
//! (`EINVAL`), never decoded lossily. Key bytes and addresses are not
//! identity and stay `Vec<u8>`.
//!
//! # Errors
//!
//! Every failure is an [`Error`] that carries the raw `krb5_error_code` and the
//! message that the library gave for it at the failing call. Codes of the krb5
//! com_err table classify as [`ErrCode`], whose variants keep the library's own
//! macro names. System `errno` values pass through raw, and this crate's own
//! refusals, such as an interior NUL or an identity that is not UTF-8, are
//! reported as `EINVAL`.
//!
//! # Requirements
//!
//! Building needs `libkrb5-dev`, and running needs `libkrb5-3` and
//! `libk5crypto3`. A certificate needs the library's PKINIT plugin
//! (`krb5-pkinit`), and a KDC proxy its TLS plugin (`krb5-k5tls`). The crate
//! is checked against MIT Kerberos 1.21.3. The host's Kerberos configuration,
//! `/etc/krb5.conf` or `KRB5_CONFIG`, is read only by the operations that need
//! a realm or a KDC.

mod ccache;
mod context;
mod error;
mod ffi;
mod init;
mod keytab;
mod password;
mod principal;
mod types;

pub use ccache::{Ccache, Credential, Credentials, service_ticket_at};
pub use error::{ErrCode, Error, Result};
pub use init::{
    Armor, Certificate, EtypeInfo, InitOptions, etype_info, kinit_certificate, kinit_keytab,
    kinit_keytab_with, kinit_password, kinit_password_with,
};
pub use keytab::{Entries, KeySpec, Keytab, KeytabEntry, string_to_key};
pub use password::{
    KRB5_KPASSWD_ACCESSDENIED, KRB5_KPASSWD_AUTHERROR, KRB5_KPASSWD_BAD_VERSION, KRB5_KPASSWD_HARDERROR,
    KRB5_KPASSWD_INITIAL_FLAG_NEEDED, KRB5_KPASSWD_MALFORMED, KRB5_KPASSWD_SOFTERROR, KRB5_KPASSWD_SUCCESS,
    PasswordError, change_password, change_password_at, change_password_keytab, change_password_keytab_at,
    change_password_with,
};
pub use principal::Principal;
pub use types::{Address, AuthData, EncType, KeyInfo, PrincipalType, TicketFlags, TicketTimes};
