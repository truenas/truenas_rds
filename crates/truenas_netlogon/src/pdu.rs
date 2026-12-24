// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The connection-oriented PDUs of C706 §12.6, with the extensions of MS-RPCE 2.2.2.
//!
//! Every PDU begins with the common header of §12.6.3.1 in little-endian NDR. A PDU that carries
//! authentication ends with the sec_trailer of MS-RPCE 2.2.2.11 and its token, `auth_length` bytes long, and
//! its stub is padded so that the sec_trailer begins 16 bytes into the body. A client sends each call in one
//! fragment, and a response must come in one fragment as well. A PDU longer than the fragment that its peer
//! takes is refused before any of it is built.

use crate::schannel::{self, Header, Sealer, TOKEN_LEN};

/// The `rpc_vers` of C706 §12.6.3.2.
pub const VERSION: u8 = 5;
/// The type of a request (C706 §12.6.4.9).
pub const REQUEST: u8 = 0;
/// The type of a response (C706 §12.6.4.10).
pub const RESPONSE: u8 = 2;
/// The type of a fault (C706 §12.6.4.7).
pub const FAULT: u8 = 3;
/// The type of a bind (C706 §12.6.4.3).
pub const BIND: u8 = 11;
/// The type of a bind_ack (C706 §12.6.4.4).
pub const BIND_ACK: u8 = 12;
/// The type of a bind_nak (C706 §12.6.4.5).
pub const BIND_NAK: u8 = 13;
/// The type of an alter_context (C706 §12.6.4.1).
pub const ALTER_CONTEXT: u8 = 14;
/// The type of an alter_context_resp (C706 §12.6.4.2).
pub const ALTER_CONTEXT_RESP: u8 = 15;
/// `PFC_FIRST_FRAG` and `PFC_LAST_FRAG`, which every PDU of one fragment carries.
pub const WHOLE: u8 = 0x03;
/// `PFC_SUPPORT_HEADER_SIGN` (MS-RPCE 2.2.2.3), in a bind and its answer.
pub const SUPPORT_HEADER_SIGN: u8 = 0x04;
/// The data representation of little-endian integers, ASCII and IEEE floating point (C706 §14.1).
pub const DREP: [u8; 4] = [0x10, 0, 0, 0];
/// The largest fragment that the client sends or takes, which it offers in each bind.
pub const MAX_FRAG: u16 = 5840;
/// RPC_C_AUTHN_NETLOGON, Netlogon as its own security provider (MS-NRPC 3.3).
pub const AUTH_NETLOGON: u8 = 0x44;
/// RPC_C_AUTHN_LEVEL_PKT_PRIVACY, which seals every PDU.
pub const PRIVACY: u8 = 6;
/// The length of the common header.
pub const HEADER_LEN: usize = 16;

/// An interface or a transfer syntax, its UUID as NDR writes it and its version, the major version in the low
/// 16 bits and the minor in the high.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syntax {
    /// The UUID's 16 bytes as NDR writes it, its first three fields little-endian.
    pub uuid: [u8; 16],
    /// The `if_version` of C706 §12.6.3.1, which holds the major version in its 16 least significant bits and
    /// the minor version in its 16 most significant bits.
    pub version: u32,
}

const fn guid(time_low: u32, time_mid: u16, time_hi: u16, rest: [u8; 8]) -> [u8; 16] {
    let low = time_low.to_le_bytes();
    let mid = time_mid.to_le_bytes();
    let hi = time_hi.to_le_bytes();
    [
        low[0], low[1], low[2], low[3], mid[0], mid[1], hi[0], hi[1], rest[0], rest[1], rest[2], rest[3],
        rest[4], rest[5], rest[6], rest[7],
    ]
}

/// The Netlogon interface, 12345678-1234-ABCD-EF00-01234567CFFB version 1.0 (MS-NRPC 1.9).
pub const NETLOGON: Syntax = Syntax {
    uuid: guid(
        0x1234_5678,
        0x1234,
        0xabcd,
        [0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0xcf, 0xfb],
    ),
    version: 1,
};

/// The endpoint mapper, E1AF8308-5D1F-11C9-91A4-08002B14A0FA version 3.0 (C706 Appendix O).
pub const EPM: Syntax = Syntax {
    uuid: guid(
        0xe1af_8308,
        0x5d1f,
        0x11c9,
        [0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa],
    ),
    version: 3,
};

/// NDR's transfer syntax, 8A885D04-1CEB-11C9-9FE8-08002B104860 version 2.0 (C706 Appendix I).
pub const NDR: Syntax = Syntax {
    uuid: guid(
        0x8a88_5d04,
        0x1ceb,
        0x11c9,
        [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60],
    ),
    version: 2,
};

/// Why a PDU was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The bytes are no PDU that this client takes.
    Malformed(&'static str),
    /// The server answered with a fault, whose status is this.
    Fault(u32),
    /// The server refused the bind, for this reason.
    Refused(u16),
    /// The token of a sealed PDU did not hold.
    Seal(schannel::Error),
    /// The PDU would be this many bytes long, more than the fragment that its peer takes.
    TooLong(usize),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "a malformed RPC PDU: {what}"),
            Error::Fault(status) => write!(f, "an RPC fault of 0x{status:08x}"),
            Error::Refused(reason) => write!(f, "an RPC bind refused for reason {reason}"),
            Error::Seal(err) => write!(f, "{err}"),
            Error::TooLong(length) => {
                write!(f, "an RPC PDU of {length} bytes, longer than its fragment may be")
            }
        }
    }
}

impl std::error::Error for Error {}

/// What the encode or the decode of a PDU gives, which fails with why the PDU was refused.
pub type Result<T> = std::result::Result<T, Error>;

fn header(
    ptype: u8,
    flags: u8,
    frag_length: usize,
    auth_length: usize,
    call_id: u32,
    max_frag: u16,
) -> Result<Vec<u8>> {
    let frag = u16::try_from(frag_length)
        .ok()
        .filter(|&frag| frag <= max_frag)
        .ok_or(Error::TooLong(frag_length))?;
    let auth = u16::try_from(auth_length).map_err(|_| Error::TooLong(frag_length))?;
    let mut out = vec![VERSION, 0, ptype, flags];
    out.extend_from_slice(&DREP);
    out.extend_from_slice(&frag.to_le_bytes());
    out.extend_from_slice(&auth.to_le_bytes());
    out.extend_from_slice(&call_id.to_le_bytes());
    Ok(out)
}

fn trailer(pad: usize, context_id: u32) -> [u8; 8] {
    let id = context_id.to_le_bytes();
    [AUTH_NETLOGON, PRIVACY, pad as u8, 0, id[0], id[1], id[2], id[3]]
}

/// A bind (`ptype` [`BIND`]) or an alter_context ([`ALTER_CONTEXT`]) of one presentation context, `context`,
/// for `abstract_syntax` under NDR. `auth` is the sec_trailer's context id and the token, an
/// `NL_AUTH_MESSAGE` for Netlogon's provider. Header signing is offered where `auth` is given. A bind longer
/// than [`MAX_FRAG`] is refused.
pub fn bind(
    ptype: u8,
    call_id: u32,
    context: u16,
    abstract_syntax: Syntax,
    auth: Option<(u32, &[u8])>,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&MAX_FRAG.to_le_bytes());
    body.extend_from_slice(&MAX_FRAG.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&[1, 0, 0, 0]);
    body.extend_from_slice(&context.to_le_bytes());
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&abstract_syntax.uuid);
    body.extend_from_slice(&abstract_syntax.version.to_le_bytes());
    body.extend_from_slice(&NDR.uuid);
    body.extend_from_slice(&NDR.version.to_le_bytes());
    let (flags, auth_length) = match auth {
        Some((context_id, token)) => {
            body.extend_from_slice(&trailer(0, context_id));
            body.extend_from_slice(token);
            (WHOLE | SUPPORT_HEADER_SIGN, token.len())
        }
        None => (WHOLE, 0),
    };
    let mut out = header(
        ptype,
        flags,
        HEADER_LEN + body.len(),
        auth_length,
        call_id,
        MAX_FRAG,
    )?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// A call of a request: its id, its presentation context, its operation and its stub in the clear.
#[derive(Clone, Copy, Debug)]
pub struct Call<'a> {
    /// The call's id, which its answer carries.
    pub call_id: u32,
    /// The presentation context that the bind accepted.
    pub context: u16,
    /// The operation's number.
    pub opnum: u16,
    /// The NDR of the operation's input parameters, in the clear and unpadded. [`sealed_request`] pads it to
    /// a multiple of 16 bytes and seals it.
    pub stub: &'a [u8],
}

fn request_header(call: &Call<'_>, body: usize, auth: usize, max_frag: u16) -> Result<Vec<u8>> {
    let trailer = if auth == 0 { 0 } else { 8 + auth };
    let mut out = header(
        REQUEST,
        WHOLE,
        HEADER_LEN + 8 + body + trailer,
        auth,
        call.call_id,
        max_frag,
    )?;
    let alloc_hint = u32::try_from(call.stub.len()).map_err(|_| Error::TooLong(call.stub.len()))?;
    out.extend_from_slice(&alloc_hint.to_le_bytes());
    out.extend_from_slice(&call.context.to_le_bytes());
    out.extend_from_slice(&call.opnum.to_le_bytes());
    Ok(out)
}

/// A request of `call` with its stub in the clear. A request longer than [`MAX_FRAG`] is refused.
pub fn request(call: Call<'_>) -> Result<Vec<u8>> {
    let mut out = request_header(&call, call.stub.len(), 0, MAX_FRAG)?;
    out.extend_from_slice(call.stub);
    Ok(out)
}

/// A request of `call` with its stub padded and sealed by `sealer` with `confounder`, under the sec_trailer's
/// `context_id`, and signed with its header where `header_signed`. A request longer than `max_frag`, the
/// fragment that the server takes, is refused before `sealer` seals anything.
pub fn sealed_request(
    call: Call<'_>,
    sealer: &mut Sealer,
    confounder: [u8; 8],
    context_id: u32,
    header_signed: bool,
    max_frag: u16,
) -> Result<Vec<u8>> {
    let pad = (16 - call.stub.len() % 16) % 16;
    let mut body = call.stub.to_vec();
    body.resize(call.stub.len() + pad, 0);
    let mut pdu = request_header(&call, body.len(), TOKEN_LEN, max_frag)?;
    let trailer = trailer(pad, context_id);
    let signed = header_signed.then_some(Header {
        pdu: &pdu,
        trailer: &trailer,
    });
    let token = sealer.seal(confounder, &mut body, signed).map_err(Error::Seal)?;
    pdu.extend_from_slice(&body);
    pdu.extend_from_slice(&trailer);
    pdu.extend_from_slice(&token);
    Ok(pdu)
}

/// The length of the PDU that `received` begins with, once its common header has come.
pub fn frame(received: &[u8]) -> Option<usize> {
    let length = u16::from_le_bytes([*received.get(8)?, *received.get(9)?]);
    Some(usize::from(length))
}

/// A PDU of one fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pdu<'a> {
    /// The PDU's type.
    pub ptype: u8,
    /// The header's flags.
    pub flags: u8,
    /// The call it belongs to.
    pub call_id: u32,
    /// The header that the type's own fields follow, for a signature that covers it.
    pub header: &'a [u8],
    /// What follows the common header, without padding, sec_trailer or token.
    pub body: &'a [u8],
    /// The sec_trailer, with its padding's length, and the token, where the PDU carries authentication.
    pub auth: Option<(&'a [u8], usize, &'a [u8])>,
}

impl<'a> Pdu<'a> {
    /// The PDU that `bytes` holds whole, in the data representation of [`DREP`].
    pub fn decode(bytes: &'a [u8]) -> Result<Pdu<'a>> {
        if bytes.len() < HEADER_LEN || bytes[0] != VERSION || bytes[1] != 0 {
            return Err(Error::Malformed("not a PDU of version 5.0"));
        }
        if bytes[4] != DREP[0] {
            return Err(Error::Malformed(
                "a data representation other than little-endian ASCII",
            ));
        }
        if bytes[3] & WHOLE != WHOLE {
            return Err(Error::Malformed("a PDU of more than one fragment"));
        }
        let frag_length = usize::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        let auth_length = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
        if frag_length != bytes.len() {
            return Err(Error::Malformed("a frag_length other than the PDU's"));
        }
        let call_id = u32::from_le_bytes(bytes[12..16].try_into().expect("4 bytes"));
        let (body, auth) = if auth_length == 0 {
            (&bytes[HEADER_LEN..], None)
        } else {
            let trailer_at = frag_length
                .checked_sub(auth_length + 8)
                .filter(|&at| at >= HEADER_LEN)
                .ok_or(Error::Malformed("an auth_length past the PDU"))?;
            let trailer = &bytes[trailer_at..trailer_at + 8];
            let pad = usize::from(trailer[2]);
            let body_end = trailer_at
                .checked_sub(pad)
                .filter(|&end| end >= HEADER_LEN)
                .ok_or(Error::Malformed("auth padding past the body"))?;
            (
                &bytes[HEADER_LEN..body_end],
                Some((trailer, pad, &bytes[trailer_at + 8..])),
            )
        };
        Ok(Pdu {
            ptype: bytes[2],
            flags: bytes[3],
            call_id,
            header: &bytes[..HEADER_LEN],
            body,
            auth,
        })
    }
}

/// The stub of a response to `call_id`, which a fault ends with its status.
pub fn response(bytes: &[u8], call_id: u32) -> Result<Vec<u8>> {
    let pdu = Pdu::decode(bytes)?;
    answer(&pdu, call_id)?;
    pdu.body
        .get(8..)
        .map(<[u8]>::to_vec)
        .ok_or(Error::Malformed("a response shorter than its header"))
}

fn answer(pdu: &Pdu<'_>, call_id: u32) -> Result<()> {
    if pdu.call_id != call_id {
        return Err(Error::Malformed("a PDU of another call"));
    }
    match pdu.ptype {
        RESPONSE => Ok(()),
        FAULT => {
            let status = pdu
                .body
                .get(8..12)
                .ok_or(Error::Malformed("a fault without its status"))?;
            Err(Error::Fault(u32::from_le_bytes(
                status.try_into().expect("4 bytes"),
            )))
        }
        _ => Err(Error::Malformed("a PDU that is not the call's response")),
    }
}

/// The stub of a sealed response to `call_id`, unsealed by `sealer`, which checks its token with its header
/// where `header_signed`.
pub fn sealed_response(
    bytes: &[u8],
    call_id: u32,
    sealer: &mut Sealer,
    header_signed: bool,
) -> Result<Vec<u8>> {
    let pdu = Pdu::decode(bytes)?;
    answer(&pdu, call_id)?;
    let Some((trailer, pad, token)) = pdu.auth else {
        return Err(Error::Malformed("a response without the token of its seal"));
    };
    if trailer[0] != AUTH_NETLOGON || trailer[1] != PRIVACY {
        return Err(Error::Malformed("a response under another provider or level"));
    }
    let fields = pdu
        .body
        .get(..8)
        .ok_or(Error::Malformed("a response shorter than its header"))?;
    let mut sealed = bytes[HEADER_LEN + 8..HEADER_LEN + pdu.body.len() + pad].to_vec();
    let mut signed_header = pdu.header.to_vec();
    signed_header.extend_from_slice(fields);
    let header = header_signed.then_some(Header {
        pdu: &signed_header,
        trailer,
    });
    sealer.unseal(token, &mut sealed, header).map_err(Error::Seal)?;
    sealed.truncate(pdu.body.len() - 8);
    Ok(sealed)
}

/// The sec_trailer of an answer (MS-RPCE 2.2.2.11) and the token that follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Auth<'a> {
    /// The security provider, `auth_type`.
    pub auth_type: u8,
    /// The level of protection, `auth_level`.
    pub auth_level: u8,
    /// The security context, `auth_context_id`.
    pub context_id: u32,
    /// The `auth_length` bytes after the sec_trailer, which under Netlogon's provider are the NL_AUTH_MESSAGE
    /// of a negotiate response (MS-NRPC 2.2.1.3.1).
    pub token: &'a [u8],
}

/// What a bind_ack or an alter_context_resp said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted<'a> {
    /// The association group, which the server chose.
    pub assoc_group: u32,
    /// The largest fragment that the server takes, its `max_recv_frag` (C706 §12.6.4.4).
    pub max_recv_frag: u16,
    /// Whether the server signs headers as well (MS-RPCE 2.2.2.3).
    pub header_signing: bool,
    /// The answer's sec_trailer and token, where it has them.
    pub auth: Option<Auth<'a>>,
}

/// The answer to the bind or alter_context of `call_id`, which must accept its one presentation context.
pub fn accepted(bytes: &[u8], call_id: u32) -> Result<Accepted<'_>> {
    let pdu = Pdu::decode(bytes)?;
    if pdu.call_id != call_id {
        return Err(Error::Malformed("a PDU of another call"));
    }
    if pdu.ptype == BIND_NAK {
        let reason = pdu
            .body
            .get(..2)
            .ok_or(Error::Malformed("a bind_nak without its reason"))?;
        return Err(Error::Refused(u16::from_le_bytes(
            reason.try_into().expect("2 bytes"),
        )));
    }
    if pdu.ptype != BIND_ACK && pdu.ptype != ALTER_CONTEXT_RESP {
        return Err(Error::Malformed("a PDU that is not the bind's answer"));
    }
    let body = pdu.body;
    let group = body
        .get(4..8)
        .ok_or(Error::Malformed("a bind_ack shorter than its fields"))?;
    let address = usize::from(u16::from_le_bytes(
        body.get(8..10)
            .ok_or(Error::Malformed("a bind_ack without its address"))?
            .try_into()
            .expect("2 bytes"),
    ));
    let mut at = 10 + address;
    at += (4 - (HEADER_LEN + at) % 4) % 4;
    let results = body
        .get(at..at + 4)
        .ok_or(Error::Malformed("a bind_ack without its results"))?;
    if results[0] != 1 {
        return Err(Error::Malformed("a bind_ack of other than one result"));
    }
    let result = body
        .get(at + 4..at + 8)
        .ok_or(Error::Malformed("a bind_ack without its result"))?;
    let (code, reason) = (
        u16::from_le_bytes([result[0], result[1]]),
        u16::from_le_bytes([result[2], result[3]]),
    );
    if code != 0 {
        return Err(Error::Refused(reason));
    }
    Ok(Accepted {
        assoc_group: u32::from_le_bytes(group.try_into().expect("4 bytes")),
        max_recv_frag: u16::from_le_bytes([body[2], body[3]]),
        header_signing: pdu.flags & SUPPORT_HEADER_SIGN != 0,
        auth: pdu.auth.map(|(trailer, _, token)| Auth {
            auth_type: trailer[0],
            auth_level: trailer[1],
            context_id: u32::from_le_bytes(trailer[4..8].try_into().expect("4 bytes")),
            token,
        }),
    })
}
