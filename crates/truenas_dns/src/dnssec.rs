// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! DNSSEC, RFC 4033, RFC 4034 and RFC 4035: what a lookup asks of its nameservers, and the terms that a
//! validator works in. Validation itself is not implemented, and [`validate`] says so.
//!
//! A lookup that sets [`Dnssec::dnssec_ok`] asks for the records that DNSSEC adds, and its [`Answer`] keeps
//! them in its reply as bytes. A nameserver that validates says so with the AD
//! bit. A lookup believes the bit only where it sets [`Dnssec::trust_ad`], because the bit is worth no more
//! than the nameserver and the channel to it (RFC 4035 §4.9.3).

use crate::answer::Answer;
use crate::error::{Error, Result};

/// A delegation signer, RFC 4034 §5.
pub const TYPE_DS: u16 = 43;
/// A signature over the records of a name and type, RFC 4034 §3.
pub const TYPE_RRSIG: u16 = 46;
/// The next name of a zone, which proves the names between absent, RFC 4034 §4.
pub const TYPE_NSEC: u16 = 47;
/// A zone's public key, RFC 4034 §2.
pub const TYPE_DNSKEY: u16 = 48;
/// The next hashed name of a zone, RFC 5155 §3.
pub const TYPE_NSEC3: u16 = 50;
/// How a zone hashes its names, RFC 5155 §4.
pub const TYPE_NSEC3PARAM: u16 = 51;

/// What a lookup asks of its nameservers about DNSSEC. The default asks nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Dnssec {
    /// Ask for the records that DNSSEC adds to a reply, with the DO bit of RFC 3225 §3.
    pub dnssec_ok: bool,
    /// Ask whether the nameserver validated its answer, with the AD bit of RFC 6840 §5.7, and believe what it
    /// says. This is for a nameserver that is trusted and reached over a secure channel, as `options
    /// trust-ad` of resolv.conf(5) has it.
    pub trust_ad: bool,
    /// Ask the nameserver to answer without validating, with the CD bit of RFC 4035 §3.2.2, for a lookup that
    /// validates for itself.
    pub checking_disabled: bool,
}

/// What validation makes of an answer, RFC 4035 §4.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// A chain of signed DNSKEY and DS records leads to it from a trust anchor.
    Secure,
    /// No chain of signatures from a trust anchor can reach it, as in an unsigned zone.
    Insecure,
    /// A chain of signatures should reach it and does not, because signatures fail or records are missing.
    Bogus,
    /// The records that would say whether it should be signed cannot be had.
    Indeterminate,
}

/// Validate `answer`. Validation is not implemented, so this fails with [`Error::Unsupported`].
pub fn validate(answer: &Answer) -> Result<Security> {
    let _ = answer;
    Err(Error::Unsupported("DNSSEC validation"))
}
