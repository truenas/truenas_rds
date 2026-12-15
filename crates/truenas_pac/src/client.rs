// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::error::{Error, Result};
use crate::utf16;

/// The client's name and the time of its initial authentication, [MS-PAC] 2.7.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInfo {
    /// The time of the initial authentication that the client's ticket-granting ticket came from, as a
    /// `FILETIME`: the count of 100-nanosecond intervals since 1601-01-01 UTC.
    pub auth_time: u64,
    /// The client's account name.
    pub name: String,
}

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<ClientInfo> {
    if bytes.len() < 10 {
        return Err(Error::new("a client information shorter than its fields", base));
    }
    let auth_time = u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes"));
    let length = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    let name = bytes
        .get(10..10 + length)
        .ok_or_else(|| Error::new("a client name longer than its buffer", base + 8))?;
    let name = utf16(name).ok_or_else(|| Error::new("a client name that is not UTF-16", base + 10))?;
    Ok(ClientInfo { auth_time, name })
}
