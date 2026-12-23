// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The PAC of a Kerberos ticket, [MS-PAC], decoded with no I/O.
//!
//! A Windows domain's KDC puts a PAC in each ticket that it issues. [`Pac::decode`] reads the PAC's buffers
//! (section 2.4) and gives what three of them hold:
//! - [`Pac::sids`] gives the SIDs of the client's token, from the logon information (2.5), as the DC
//!   computed them when the ticket was issued;
//! - [`Pac::upn_dns`] gives the client's UPN and DNS domain (2.10);
//! - [`Pac::client`] gives the client's name and time of authentication (2.7).
//!
//! The other buffers, the signatures and claims among them, are passed by, as 2.4 says of a type that a
//! reader does not understand.
//!
//! [`Signed::check`] holds a PAC to what a server checks before it verifies the server signature (2.8.4). It
//! requires one server signature, one KDC signature and one client information, signatures of the types and
//! lengths of 2.8, no two buffers that overlap, and a client information (2.7) that names the ticket's client
//! and time of authentication. It gives the bytes that the server signature covers. The keyed checksum itself
//! is the Kerberos library's, under the server's own key, as `truenas_gssapi`'s `source_pac` computes it.
//!
//! Decoding checks no signature, so a PAC is decoded only once it has been verified. A member grants nothing on
//! the SIDs until [`Pac::member_sids`] has dropped those that [MS-PAC] 4.1.2.2 filters at a member's boundary.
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
mod client;
mod error;
mod logon;
mod ndr;
mod signed;
mod upn;

pub use boundary::member_keeps;
pub use client::ClientInfo;
pub use error::{Error, Result};
pub use signed::{SignatureType, Signed};
pub use truenas_rds_common::sid::Sid;
pub use upn::UpnDnsInfo;

const LOGON_INFO: u32 = 0x1;
const CLIENT_INFO: u32 = 0xA;
const UPN_DNS_INFO: u32 = 0xC;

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

/// The field of the logon information that a SID of the token comes from, [MS-PAC] 2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Origin {
    /// `LogonDomainId` and `UserId`, or the first of the extra SIDs where `UserId` is 0.
    User,
    /// `LogonDomainId` and `PrimaryGroupId`.
    PrimaryGroup,
    /// `LogonDomainId` and one of `GroupIds`.
    Group,
    /// One of `ExtraSids`.
    ExtraSid,
    /// `ResourceGroupDomainSid` and one of `ResourceGroupIds`.
    ResourceGroup,
}

/// A SID of the client's token, with its attributes and the field that it comes from.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TokenSid {
    /// The SID.
    pub sid: Sid,
    /// Its attributes as a group, which are empty for the user and the primary group.
    pub attributes: GroupAttributes,
    /// The field of the logon information that it comes from.
    pub origin: Origin,
}

/// What a PAC holds that this crate reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pac {
    sids: Option<Vec<TokenSid>>,
    upn_dns: Option<UpnDnsInfo>,
    client: Option<ClientInfo>,
}

impl Pac {
    /// Decode the PAC `bytes`, [MS-PAC] 2.3: a count of buffers and a version of 0, then for each buffer its
    /// type, size and offset, all little-endian. Each offset is a multiple of eight that lies past the array,
    /// and each buffer lies within the PAC. A buffer of a type that this crate reads may appear once.
    pub fn decode(bytes: &[u8]) -> Result<Pac> {
        let mut pac = Pac {
            sids: None,
            upn_dns: None,
            client: None,
        };
        for buffer in buffers(bytes)? {
            let span = buffer.span(bytes);
            match buffer.kind {
                LOGON_INFO if pac.sids.is_some() => {
                    return Err(Error::new("a second logon information", buffer.at));
                }
                LOGON_INFO => pac.sids = Some(logon::decode(span, buffer.start)?),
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

    /// The SIDs of the client's token as the DC gave them, from the logon information, or `None` where the PAC
    /// holds none, as in a PAC that an MIT Kerberos KDC issues. A member takes [`Pac::member_sids`] in their
    /// place before it grants anything on them. They come in this order:
    /// 1. the user;
    /// 2. the primary group;
    /// 3. the groups of `GroupIds`, which usually hold the primary group again;
    /// 4. the extra SIDs;
    /// 5. the resource groups.
    pub fn sids(&self) -> Option<&[TokenSid]> {
        self.sids.as_deref()
    }

    /// The SIDs of [`Pac::sids`] that the member boundary of [MS-PAC] 4.1.2.2 keeps in the token of the member
    /// whose own account domain is `local`, in the same order, as [`member_keeps`] decides.
    pub fn member_sids(&self, local: &Sid) -> Option<Vec<TokenSid>> {
        let sids = self.sids.as_deref()?;
        Some(
            sids.iter()
                .filter(|token| member_keeps(&token.sid, local))
                .cloned()
                .collect(),
        )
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
