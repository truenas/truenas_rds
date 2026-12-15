// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::error::{Error, Result};
use crate::sid::Sid;
use crate::utf16;

const CONSTRUCTED: u32 = 0x1;
const SAM_NAME_AND_SID: u32 = 0x2;

/// The client's UPN and DNS domain, and with the S flag its SAM name and SID, [MS-PAC] 2.10.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpnDnsInfo {
    /// The user principal name.
    pub upn: String,
    /// The DNS name of the account's domain.
    pub dns_domain: String,
    /// Whether the account has no `userPrincipalName`, so that the UPN was made from its name and the DNS
    /// domain.
    pub constructed: bool,
    /// The account's SAM name, where the S flag gives it.
    pub sam_name: Option<String>,
    /// The account's SID, where the S flag gives it.
    pub sid: Option<Sid>,
}

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<UpnDnsInfo> {
    let field = |at: usize| -> Result<u16> {
        bytes
            .get(at..at + 2)
            .map(|two| u16::from_le_bytes(two.try_into().expect("two bytes")))
            .ok_or_else(|| Error::new("a UPN and DNS information shorter than its fields", base + at))
    };
    let flags = bytes
        .get(8..12)
        .map(|four| u32::from_le_bytes(four.try_into().expect("four bytes")))
        .ok_or_else(|| Error::new("a UPN and DNS information shorter than its fields", base + 8))?;
    let text = |length: u16, offset: u16, at: usize| -> Result<String> {
        let start = usize::from(offset);
        let span = bytes
            .get(start..start + usize::from(length))
            .ok_or_else(|| Error::new("a name that lies outside its structure", base + at))?;
        utf16(span).ok_or_else(|| Error::new("a name that is not UTF-16", base + start))
    };
    let upn = text(field(0)?, field(2)?, 0)?;
    let dns_domain = text(field(4)?, field(6)?, 4)?;
    let (sam_name, sid) = if flags & SAM_NAME_AND_SID != 0 {
        let sam_name = text(field(12)?, field(14)?, 12)?;
        let (length, offset) = (usize::from(field(16)?), usize::from(field(18)?));
        let span = bytes
            .get(offset..offset + length)
            .ok_or_else(|| Error::new("a SID that lies outside its structure", base + 16))?;
        let sid = Sid::from_bytes(span)
            .map_err(|error| Error::new(error.what(), base + offset + error.offset()))?;
        (Some(sam_name), Some(sid))
    } else {
        (None, None)
    };
    Ok(UpnDnsInfo {
        upn,
        dns_domain,
        constructed: flags & CONSTRUCTED != 0,
        sam_name,
        sid,
    })
}
