// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The PAC of a Kerberos ticket, [MS-PAC], decoded with no I/O.
//!
//! A Windows domain's KDC puts a PAC in each ticket that it issues. [`Pac::decode`] reads the PAC's buffers
//! (section 2.4) and gives what these hold:
//! - [`Pac::sids`] gives the SIDs of the client's token, from the logon information (2.5), as the DC
//!   computed them when the ticket was issued, and [`Pac::logon_times`] gives when its session ends;
//! - [`Pac::upn_dns`] gives the client's UPN and DNS domain (2.10);
//! - [`Pac::client`] gives the client's name and time of authentication (2.7);
//! - [`Pac::delegation`] gives the services that a constrained delegation went through (2.9);
//! - [`Pac::device_sids`] gives the SIDs of the token of the client's device (2.12);
//! - [`Pac::client_claims`] and [`Pac::device_claims`] give the claims of the client and of its device (2.11
//!   and 2.13) in the claims set of [MS-ADTS] 2.2.18, compressed as [MS-XCA] says or not at all.
//!
//! The other buffers, the signatures among them, are passed by, as 2.4 says of a type that a reader does not
//! understand. A claims buffer is decoded when it is asked for, so one that does not decode leaves the rest
//! of the PAC usable.
//!
//! [`Signed::check`] holds a PAC to what a server checks before it verifies the server signature (2.8.4). It
//! requires one server signature, one KDC signature and one client information, signatures of the types and
//! lengths of 2.8, no two buffers that overlap, and a client information (2.7) that names the ticket's client
//! and time of authentication. It gives the bytes that the server signature covers. The Kerberos library
//! computes the keyed checksum over them under the server's own key.
//!
//! Decoding checks no signature, so a PAC is decoded only once it has been verified. A member grants nothing
//! on the SIDs until [`Pac::member_sids`] or [`Pac::member_device_sids`] has dropped those that [MS-PAC]
//! 4.1.2.2 filters at a member's boundary.
//!
//! ```
//! # fn sids(pac: &[u8], local: &truenas_pac::Sid) -> truenas_pac::Result<()> {
//! let pac = truenas_pac::Pac::decode(pac)?;
//! for token in pac.member_sids(local).unwrap_or_default() {
//!     println!("{} {:?} {:?}", token.sid, token.origin, token.attributes);
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod boundary;
mod claims;
mod client;
mod delegation;
mod device;
mod error;
mod logon;
mod ndr;
mod signed;
mod upn;
mod xca;

use std::time::SystemTime;

pub use boundary::member_keeps;
pub use client::ClientInfo;
pub use error::{Error, Result};
pub use signed::{SignatureType, Signed};
pub use truenas_rds_common::sid::Sid;
pub use upn::UpnDnsInfo;

const LOGON_INFO: u32 = 0x1;
const CLIENT_INFO: u32 = 0xA;
const DELEGATION_INFO: u32 = 0xB;
const UPN_DNS_INFO: u32 = 0xC;
const CLIENT_CLAIMS_INFO: u32 = 0xD;
const DEVICE_INFO: u32 = 0xE;
const DEVICE_CLAIMS_INFO: u32 = 0xF;

const FILETIME_OF_1970: u64 = 116_444_736_000_000_000;

bitflags::bitflags! {
    /// The attributes of a group in a token, [MS-PAC] 2.2.1. Bits that it does not name are dropped, as
    /// 2.2.1 says that a reader ignores them.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct GroupAttributes: u32 {
        /// The group is mandatory, and cannot be disabled.
        const MANDATORY = 0x0000_0001;
        /// The group is enabled by default.
        const ENABLED_BY_DEFAULT = 0x0000_0002;
        /// The group is enabled.
        const ENABLED = 0x0000_0004;
        /// The group may own a resource.
        const OWNER = 0x0000_0008;
        /// The group is a domain-local or resource group.
        const RESOURCE = 0x2000_0000;
    }
}

/// The field of the logon information, [MS-PAC] 2.5, or of the device information (2.12) that a SID of a
/// token comes from. The domain is `LogonDomainId` in the one and `AccountDomainId` in the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The domain and `UserId`, or the first of the extra SIDs where `UserId` is 0.
    User,
    /// The domain and `PrimaryGroupId`.
    PrimaryGroup,
    /// The domain and one of `GroupIds`, or of `AccountGroupIds` in the device information.
    Group,
    /// One of `ExtraSids`.
    ExtraSid,
    /// `ResourceGroupDomainSid` and one of `ResourceGroupIds`.
    ResourceGroup,
    /// The `DomainId` and one of the `GroupIds` of a `DOMAIN_GROUP_MEMBERSHIP` (2.2.3) of the device
    /// information.
    DomainGroup,
}

/// A SID of the client's token, with its attributes and the field that it comes from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TokenSid {
    /// The whole SID, as [`Origin`] says where its parts come from.
    pub sid: Sid,
    /// Its attributes as a group, which are empty for the user and the primary group.
    pub attributes: GroupAttributes,
    /// The field of the logon information that it comes from.
    pub origin: Origin,
}

/// When the client's logon session ends, from the logon information, [MS-PAC] 2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogonTimes {
    /// `LogoffTime`, when the session expires, or `None` where the field holds 0x7FFFFFFFFFFFFFFF because it
    /// does not.
    pub logoff: Option<SystemTime>,
    /// `KickOffTime`, when the client is to be disconnected, or `None` where the field holds
    /// 0x7FFFFFFFFFFFFFFF because it is not.
    pub kick_off: Option<SystemTime>,
}

/// The constrained delegation that a ticket went through, [MS-PAC] 2.9.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Delegation {
    /// `S4U2proxyTarget`, the service to which the ticket may be forwarded.
    pub proxy_target: String,
    /// `S4UTransitedServices`, the services that the client was delegated through, in order.
    pub transited: Vec<String>,
}

/// The source of the claims of a [`ClaimsArray`], [MS-ADTS] 2.2.18.3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimsSource {
    /// `CLAIMS_SOURCE_TYPE_AD`.
    Ad,
    /// `CLAIMS_SOURCE_TYPE_CERTIFICATE`.
    Certificate,
    /// A value that 2.2.18.3 does not define.
    Other(u16),
}

/// The values of a claim, [MS-ADTS] 2.2.18.5, by the type of 2.2.18.2.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ClaimValues {
    /// `CLAIM_TYPE_INT64`.
    Int64(Vec<i64>),
    /// `CLAIM_TYPE_UINT64`.
    Uint64(Vec<u64>),
    /// `CLAIM_TYPE_STRING`.
    String(Vec<String>),
    /// `CLAIM_TYPE_BOOLEAN`.
    Boolean(Vec<bool>),
    /// A type that 2.2.18.2 does not define, whose arm of the union holds no values.
    Other(u16),
}

/// A claim, [MS-ADTS] 2.2.18.5.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Claim {
    /// The `CLAIM_ID` of [MS-ADTS] 2.2.18.1, which names the claim, without the NUL that ends it. A claims
    /// set in which an identifier is null, is not UTF-16 or holds another NUL does not decode.
    pub id: String,
    /// The values, by the claim's type. A claim whose type 2.2.18.2 defines has from 1 to 10 * 1024 * 1024
    /// values, as 2.2.18.5 ranges them, and a boolean is 0 or 1. A claims set with another count, another
    /// boolean, a null array of values or a null string among them does not decode.
    pub values: ClaimValues,
}

/// The claims of one source, [MS-ADTS] 2.2.18.6.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimsArray {
    /// Where the claims come from.
    pub source: ClaimsSource,
    /// The claims in the order of `ClaimEntries`, or none where it is null. A claims set in which it is null
    /// with a count other than 0 does not decode.
    pub claims: Vec<Claim>,
}

/// What a PAC holds that this crate reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pac {
    logon: Option<logon::Logon>,
    upn_dns: Option<UpnDnsInfo>,
    client: Option<ClientInfo>,
    delegation: Option<Delegation>,
    device_sids: Option<Vec<TokenSid>>,
    client_claims: Option<Encoded>,
    device_claims: Option<Encoded>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Encoded {
    bytes: Vec<u8>,
    base: usize,
}

impl Encoded {
    fn claims(&self) -> Result<Option<Vec<ClaimsArray>>> {
        claims::decode(&self.bytes, self.base)
    }
}

impl Pac {
    /// Decode the PAC `bytes`, [MS-PAC] 2.3: a count of buffers and a version of 0, then for each buffer its
    /// type, size and offset, all little-endian. Each offset is a multiple of eight that lies past the array,
    /// and each buffer lies within the PAC. A buffer of a type that this crate reads may appear once.
    pub fn decode(bytes: &[u8]) -> Result<Pac> {
        let mut pac = Pac {
            logon: None,
            upn_dns: None,
            client: None,
            delegation: None,
            device_sids: None,
            client_claims: None,
            device_claims: None,
        };
        for buffer in buffers(bytes)? {
            let span = buffer.span(bytes);
            let encoded = || {
                Some(Encoded {
                    bytes: span.to_vec(),
                    base: buffer.start,
                })
            };
            match buffer.kind {
                LOGON_INFO if pac.logon.is_some() => {
                    return Err(Error::new("a second logon information", buffer.at));
                }
                LOGON_INFO => pac.logon = Some(logon::decode(span, buffer.start)?),
                DELEGATION_INFO if pac.delegation.is_some() => {
                    return Err(Error::new("a second delegation information", buffer.at));
                }
                DELEGATION_INFO => pac.delegation = Some(delegation::decode(span, buffer.start)?),
                DEVICE_INFO if pac.device_sids.is_some() => {
                    return Err(Error::new("a second device information", buffer.at));
                }
                DEVICE_INFO => pac.device_sids = Some(device::decode(span, buffer.start)?),
                CLIENT_CLAIMS_INFO if pac.client_claims.is_some() => {
                    return Err(Error::new("a second client claims information", buffer.at));
                }
                CLIENT_CLAIMS_INFO => pac.client_claims = encoded(),
                DEVICE_CLAIMS_INFO if pac.device_claims.is_some() => {
                    return Err(Error::new("a second device claims information", buffer.at));
                }
                DEVICE_CLAIMS_INFO => pac.device_claims = encoded(),
                CLIENT_INFO if pac.client.is_some() => {
                    return Err(Error::new("a second client information", buffer.at));
                }
                CLIENT_INFO => pac.client = Some(client::decode(span, buffer.start)?),
                UPN_DNS_INFO if pac.upn_dns.is_some() => {
                    return Err(Error::new("a second UPN and DNS information", buffer.at));
                }
                UPN_DNS_INFO => pac.upn_dns = Some(upn::decode(span, buffer.start)?),
                _ => {}
            }
        }
        Ok(pac)
    }

    /// The SIDs of the client's token as the DC gave them, from the logon information, or `None` where the
    /// PAC holds none, as in a PAC that an MIT Kerberos KDC issues. A member takes [`Pac::member_sids`] in
    /// their place before it grants anything on them. They come in this order: 1. the user; 2. the primary
    /// group; 3. the groups of `GroupIds`, which usually hold the primary group again; 4. the extra SIDs; 5.
    /// the resource groups.
    pub fn sids(&self) -> Option<&[TokenSid]> {
        self.logon.as_ref().map(|logon| logon.sids.as_slice())
    }

    /// The SIDs of [`Pac::sids`] that the member boundary of [MS-PAC] 4.1.2.2 keeps in the token of the
    /// member whose own account domain is `local`, in the same order, as [`member_keeps`] decides.
    pub fn member_sids(&self, local: &Sid) -> Option<Vec<TokenSid>> {
        self.logon.as_ref().map(|logon| kept(&logon.sids, local))
    }

    /// When the client's logon session ends, from the logon information, or `None` where the PAC holds none.
    pub fn logon_times(&self) -> Option<LogonTimes> {
        self.logon.as_ref().map(|logon| logon.times)
    }

    /// The S4U2proxy target and the services that the client was delegated through, where the PAC gives them.
    pub fn delegation(&self) -> Option<&Delegation> {
        self.delegation.as_ref()
    }

    /// The SIDs of the token of the client's device, from the device information, or `None` where the PAC
    /// holds none. A member takes [`Pac::member_device_sids`] in their place before it grants anything on
    /// them. They come in this order:
    /// 1. the device;
    /// 2. its primary group;
    /// 3. the groups of `AccountGroupIds`;
    /// 4. the extra SIDs;
    /// 5. the groups of each `DOMAIN_GROUP_MEMBERSHIP`, domain by domain.
    pub fn device_sids(&self) -> Option<&[TokenSid]> {
        self.device_sids.as_deref()
    }

    /// The SIDs of [`Pac::device_sids`] that the member boundary keeps, as [`Pac::member_sids`] keeps the
    /// client's.
    pub fn member_device_sids(&self, local: &Sid) -> Option<Vec<TokenSid>> {
        self.device_sids.as_deref().map(|sids| kept(sids, local))
    }

    /// The client's claims, an array for each source, or `None` where the PAC holds no claims. An empty
    /// claims buffer and a null `CLAIMS_SET_METADATA` or `ClaimsSet` each hold none. An error inside a
    /// compressed claims set is reported at the offset of the compressed bytes.
    ///
    /// A compressed claims set must declare an uncompressed size of at most 16 MiB, and a larger one is
    /// refused before anything is decompressed. [MS-ADTS] 2.2.18.8 sets no bound on that size.
    pub fn client_claims(&self) -> Result<Option<Vec<ClaimsArray>>> {
        self.client_claims.as_ref().map_or(Ok(None), Encoded::claims)
    }

    /// The claims of the client's device, as [`Pac::client_claims`] gives the client's.
    pub fn device_claims(&self) -> Result<Option<Vec<ClaimsArray>>> {
        self.device_claims.as_ref().map_or(Ok(None), Encoded::claims)
    }

    /// The client's UPN and DNS domain, where the PAC gives them.
    pub fn upn_dns(&self) -> Option<&UpnDnsInfo> {
        self.upn_dns.as_ref()
    }

    /// The client's name and time of authentication, where the PAC gives them.
    pub fn client(&self) -> Option<&ClientInfo> {
        self.client.as_ref()
    }
}

fn kept(sids: &[TokenSid], local: &Sid) -> Vec<TokenSid> {
    sids.iter()
        .filter(|token| member_keeps(&token.sid, local))
        .cloned()
        .collect()
}

struct Buffer {
    kind: u32,
    at: usize,
    start: usize,
    size: usize,
}

impl Buffer {
    fn span<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.start..self.start + self.size]
    }
}

fn buffers(bytes: &[u8]) -> Result<Vec<Buffer>> {
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
    if bytes.len() < 8 {
        return Err(Error::new("a PAC shorter than its header", 0));
    }
    if word(4) != 0 {
        return Err(Error::new("a PAC whose version is not 0", 4));
    }
    let count = word(0) as usize;
    let end = count
        .checked_mul(16)
        .and_then(|size| size.checked_add(8))
        .filter(|end| *end <= bytes.len())
        .ok_or_else(|| Error::new("a PAC whose buffers overrun it", 0))?;
    (8..end)
        .step_by(16)
        .map(|at| {
            let size = u64::from(word(at + 4));
            let offset = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().expect("eight bytes"));
            if offset % 8 != 0 {
                return Err(Error::new(
                    "a buffer whose offset is not a multiple of eight",
                    at + 8,
                ));
            }
            if offset < end as u64 {
                return Err(Error::new("a buffer that lies within the PAC's header", at + 8));
            }
            usize::try_from(offset)
                .ok()
                .zip(usize::try_from(size).ok())
                .filter(|(start, size)| start.checked_add(*size).is_some_and(|end| end <= bytes.len()))
                .map(|(start, size)| Buffer {
                    kind: word(at),
                    at,
                    start,
                    size,
                })
                .ok_or_else(|| Error::new("a buffer that overruns the PAC", at + 8))
        })
        .collect()
}

fn utf16(bytes: &[u8]) -> Option<String> {
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit));
    char::decode_utf16(units)
        .collect::<std::result::Result<String, _>>()
        .ok()
}
