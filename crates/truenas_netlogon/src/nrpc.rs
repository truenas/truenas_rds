// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The stubs of the Netlogon calls that the secure channel and the PAC check make (MS-NRPC 3.5.4), and the
//! tokens and messages that they carry, in the NDR of their IDL.

use crate::ndr::{Malformed, Reader, Writer};

/// NetrServerReqChallenge (MS-NRPC 3.5.4.4.1).
pub const REQ_CHALLENGE: u16 = 4;
/// NetrServerAuthenticate3 (MS-NRPC 3.5.4.4.2).
pub const AUTHENTICATE3: u16 = 26;
/// NetrLogonSamLogonEx (MS-NRPC 3.5.4.5.1).
pub const SAM_LOGON_EX: u16 = 39;

/// WorkstationSecureChannel, a member's channel (MS-NRPC 2.2.1.3.13).
pub const WORKSTATION: u16 = 2;

/// Option K of MS-NRPC 3.1.4.2, generic pass-through.
pub const GENERIC_PASSTHROUGH: u32 = 0x0000_0400;
/// Option W of MS-NRPC 3.1.4.2, AES and SHA2.
pub const SUPPORTS_AES: u32 = 0x0100_0000;
/// Option Y of MS-NRPC 3.1.4.2, secure RPC.
pub const AUTHENTICATED_RPC: u32 = 0x4000_0000;
/// The options that a member asks for and that the server must take, which are AES, secure RPC and generic
/// pass-through.
pub const MEMBER_FLAGS: u32 = SUPPORTS_AES | AUTHENTICATED_RPC | GENERIC_PASSTHROUGH;

/// NetlogonGenericInformation (MS-NRPC 2.2.1.4.16).
pub const GENERIC_INFORMATION: u16 = 4;
/// NetlogonValidationGenericInfo2 (MS-NRPC 2.2.1.4.17).
pub const VALIDATION_GENERIC_INFO2: u16 = 5;

/// Whether a client may send `challenge` to NetrServerReqChallenge. A server refuses a challenge none of
/// whose first five bytes is unique among them (MS-NRPC 3.1.4.1, step 7).
pub fn usable_challenge(challenge: &[u8; 8]) -> bool {
    let first = &challenge[..5];
    first
        .iter()
        .any(|byte| first.iter().filter(|other| *other == byte).count() == 1)
}

/// The NDR of a NetrServerReqChallenge from `computer` to `server`, the DC's name with its leading
/// backslashes, with the client's challenge.
pub fn req_challenge(server: &str, computer: &str, challenge: &[u8; 8]) -> Vec<u8> {
    let mut stub = Writer::new();
    stub.referent();
    stub.string(server);
    stub.string(computer);
    stub.bytes(challenge);
    stub.into_bytes()
}

/// The server's challenge and the status of a NetrServerReqChallenge's answer.
pub fn req_challenge_answer(stub: &[u8]) -> Result<([u8; 8], u32), Malformed> {
    let mut reader = Reader::new(stub);
    let challenge = reader.eight()?;
    let status = reader.u32()?;
    reader.finish()?;
    Ok((challenge, status))
}

/// The NDR of a NetrServerAuthenticate3 of the machine account `account` from `computer`, with its
/// credential and the flags it asks for.
pub fn authenticate3(
    server: &str,
    account: &str,
    computer: &str,
    credential: &[u8; 8],
    flags: u32,
) -> Vec<u8> {
    let mut stub = Writer::new();
    stub.referent();
    stub.string(server);
    stub.string(account);
    stub.u16(WORKSTATION);
    stub.string(computer);
    stub.bytes(credential);
    stub.u32(flags);
    stub.into_bytes()
}

/// What a NetrServerAuthenticate3 answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authenticated {
    /// The server's credential.
    pub credential: [u8; 8],
    /// The flags that the server took.
    pub flags: u32,
    /// The account's RID.
    pub rid: u32,
    /// The NTSTATUS that the call returned, which is 0 on success (MS-NRPC 3.5.4.4.2).
    pub status: u32,
}

/// The answer of a NetrServerAuthenticate3.
pub fn authenticate3_answer(stub: &[u8]) -> Result<Authenticated, Malformed> {
    let mut reader = Reader::new(stub);
    let credential = reader.eight()?;
    let flags = reader.u32()?;
    let rid = reader.u32()?;
    let status = reader.u32()?;
    reader.finish()?;
    Ok(Authenticated {
        credential,
        flags,
        rid,
        status,
    })
}

/// The NDR of a NetrLogonSamLogonEx at the generic level (MS-NRPC 2.2.1.4.2), from `computer` to `server`, of
/// `package`'s `data` for the domain `domain`, which asks for NETLOGON_VALIDATION_GENERIC_INFO2. `data` is as
/// the wire carries it, which MS-NRPC 3.4.5.3.2 has encrypted under the session key.
pub fn sam_logon_generic(server: &str, computer: &str, domain: &str, package: &str, data: &[u8]) -> Vec<u8> {
    let mut stub = Writer::new();
    stub.referent();
    stub.string(server);
    stub.referent();
    stub.string(computer);
    stub.u16(GENERIC_INFORMATION);
    stub.u16(GENERIC_INFORMATION);
    stub.referent();
    stub.unicode_string(domain);
    stub.u32(0);
    stub.u32(0);
    stub.u32(0);
    stub.unicode_string("");
    stub.unicode_string("");
    stub.unicode_string(package);
    stub.u32(data.len() as u32);
    stub.referent();
    stub.buffer(domain);
    stub.buffer(package);
    stub.conformant(data);
    stub.u16(VALIDATION_GENERIC_INFO2);
    stub.u32(0);
    stub.into_bytes()
}

/// What a NetrLogonSamLogonEx at the generic level answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validated {
    /// The validation data of the package.
    pub data: Vec<u8>,
    /// Whether the server's answer is the domain's last word.
    pub authoritative: bool,
    /// The NTSTATUS that the call returned, which is 0 on success (MS-NRPC 3.5.4.5.1).
    pub status: u32,
}

/// The answer of a NetrLogonSamLogonEx at the generic level.
pub fn sam_logon_generic_answer(stub: &[u8]) -> Result<Validated, Malformed> {
    let mut reader = Reader::new(stub);
    if reader.u16()? != VALIDATION_GENERIC_INFO2 {
        return Err(Malformed("a validation of another level"));
    }
    let mut data = Vec::new();
    if reader.u32()? != 0 {
        let length = reader.u32()? as usize;
        if reader.u32()? != 0 {
            let found = reader.conformant()?;
            if found.len() != length {
                return Err(Malformed("validation data of another length than it gives"));
            }
            data = found.to_vec();
        }
    }
    let authoritative = reader.u8()? != 0;
    let _extra = reader.u32()?;
    let status = reader.u32()?;
    reader.finish()?;
    Ok(Validated {
        data,
        authoritative,
        status,
    })
}

/// The NL_AUTH_MESSAGE of a negotiate request (MS-NRPC 2.2.1.3.1) for the bind of Netlogon's provider, which
/// names the domain and the computer by their NetBIOS names, each with its NUL.
pub fn negotiate(domain: &str, computer: &str) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&0u32.to_le_bytes());
    message.extend_from_slice(&3u32.to_le_bytes());
    message.extend_from_slice(domain.as_bytes());
    message.push(0);
    message.extend_from_slice(computer.as_bytes());
    message.push(0);
    message
}

/// Whether `token` is the NL_AUTH_MESSAGE of a negotiate response (MS-NRPC 2.2.1.3.1), which must be at
/// least 12 bytes long with a MessageType of 1 (3.3.4.1.4).
pub fn negotiated(token: &[u8]) -> bool {
    token.len() >= 12 && token[..4] == 1u32.to_le_bytes()
}

/// The KERB_VERIFY_PAC_REQUEST of MS-APDS 2.2.4.1, of a PAC's server signature and its KDC signature with its
/// type.
pub fn verify_pac(server_signature: &[u8], kdc_type: u32, kdc_signature: &[u8]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&3u32.to_le_bytes());
    message.extend_from_slice(&(server_signature.len() as u32).to_le_bytes());
    message.extend_from_slice(&kdc_type.to_le_bytes());
    message.extend_from_slice(&(kdc_signature.len() as u32).to_le_bytes());
    message.extend_from_slice(server_signature);
    message.extend_from_slice(kdc_signature);
    message
}
