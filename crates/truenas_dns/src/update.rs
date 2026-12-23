// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Dynamic updates of RFC 2136, signed with the TSIG of RFC 8945 under a key that TKEY of RFC 2930 sets up
//! through GSS-API, as RFC 3645 does it, without I/O.
//!
//! [`message()`] builds an update of a zone. [`tkey_query`] carries a GSS-API token to the server, and
//! [`Tkey::decode`] reads the token that comes back. [`signed`] appends a TSIG record whose MAC covers what
//! [`mac_input`] gives, and [`answer`] reads an answer and takes its TSIG record off, with the message as the
//! server signed it.

use crate::error::{Error, Result};
use crate::message::{self, CLASS_IN, Data, TYPE_SOA};

/// The opcode of an update, RFC 2136 §1.3.
pub const OPCODE_UPDATE: u8 = 5;
/// The class of a deletion and of a prerequisite that something exists, RFC 2136 §2.4 and §2.5.
pub const CLASS_ANY: u16 = 255;
/// The class of a deletion of one record and of a prerequisite that something does not exist, RFC 2136
/// §2.4 and §2.5.
pub const CLASS_NONE: u16 = 254;
/// The type that stands for every type of a name, RFC 2136 §2.4 and §2.5.
pub const TYPE_ANY: u16 = 255;
/// The type of a TKEY record, RFC 2930 §2.
pub const TYPE_TKEY: u16 = 249;
/// The type of a TSIG record, RFC 8945 §4.2.
pub const TYPE_TSIG: u16 = 250;
/// The TKEY mode of a GSS-API negotiation, RFC 2930 §2.5.
pub const TKEY_MODE_GSSAPI: u16 = 3;
/// The algorithm name of GSS-TSIG, RFC 3645 §8.
pub const GSS_TSIG: &str = "gss-tsig";
/// The seconds of clock difference that a signature allows, as RFC 8945 §10 recommends.
pub const FUDGE: u16 = 300;

/// A name that should not exist exists, RFC 2136 §2.2.
pub const RCODE_YXDOMAIN: u8 = 6;
/// An RRset that should not exist exists, RFC 2136 §2.2.
pub const RCODE_YXRRSET: u8 = 7;
/// An RRset that should exist does not, RFC 2136 §2.2.
pub const RCODE_NXRRSET: u8 = 8;
/// The server is not authoritative for the zone, RFC 2136 §2.2.
pub const RCODE_NOTAUTH: u8 = 9;
/// A name is not within the zone, RFC 2136 §2.2.
pub const RCODE_NOTZONE: u8 = 10;
/// A signature that does not verify, RFC 8945 §3.
pub const TSIG_BADSIG: u16 = 16;
/// A key that the server does not know, RFC 8945 §3.
pub const TSIG_BADKEY: u16 = 17;
/// A time signed outside the fudge, RFC 8945 §3.
pub const TSIG_BADTIME: u16 = 18;

const HEADER_LEN: usize = 12;
const ID_LEN: usize = 2;
const ARCOUNT_AT: usize = 10;
const OPCODE_SHIFT: u16 = 11;
const QR: u16 = 0x8000;
const SECTION_COUNTS: usize = 4;
const OPCODE_MASK: u16 = 0x000f;
const RCODE_MASK: u16 = 0x000f;

/// What must hold for an update to apply, RFC 2136 §2.4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prerequisite {
    /// An RRset of `rtype` exists at `name`, whatever its records, §2.4.1.
    RrsetExists {
        /// The RRset's name.
        name: String,
        /// The RRset's type.
        rtype: u16,
    },
    /// No RRset of `rtype` exists at `name`, §2.4.3.
    RrsetDoesNotExist {
        /// The RRset's name.
        name: String,
        /// The RRset's type.
        rtype: u16,
    },
    /// `name` holds at least one record, §2.4.4.
    NameInUse(String),
    /// `name` holds no record, §2.4.5.
    NameNotInUse(String),
}

/// A change to a zone, RFC 2136 §2.5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Add a record to its RRset, §2.5.1.
    Add {
        /// The record's name.
        name: String,
        /// Seconds the record may be kept.
        ttl: u32,
        /// The record's data.
        data: Data,
    },
    /// Delete the RRset of `rtype` at `name`, §2.5.2.
    DeleteRrset {
        /// The RRset's name.
        name: String,
        /// The RRset's type.
        rtype: u16,
    },
    /// Delete every RRset at `name`, §2.5.3.
    DeleteName(String),
    /// Delete the one record of `data` at `name`, §2.5.4.
    Delete {
        /// The record's name.
        name: String,
        /// The record's data.
        data: Data,
    },
}

/// An update of `zone` with the id `id`, RFC 2136 §2: a zone section of the zone's SOA in class IN, then
/// `prerequisites` and `changes`. A trailing dot on a name is allowed, and no name is compressed.
pub fn message(id: u16, zone: &str, prerequisites: &[Prerequisite], changes: &[Change]) -> Result<Vec<u8>> {
    let count =
        |items: usize| u16::try_from(items).map_err(|_| Error::Name("more than 65535 records in a section"));
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(u16::from(OPCODE_UPDATE) << OPCODE_SHIFT).to_be_bytes());
    for value in [1, count(prerequisites.len())?, count(changes.len())?, 0] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    message::encode_name(&mut out, zone)?;
    out.extend_from_slice(&TYPE_SOA.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    for prerequisite in prerequisites {
        let (name, rtype, class) = match prerequisite {
            Prerequisite::RrsetExists { name, rtype } => (name, *rtype, CLASS_ANY),
            Prerequisite::RrsetDoesNotExist { name, rtype } => (name, *rtype, CLASS_NONE),
            Prerequisite::NameInUse(name) => (name, TYPE_ANY, CLASS_ANY),
            Prerequisite::NameNotInUse(name) => (name, TYPE_ANY, CLASS_NONE),
        };
        empty_record(&mut out, name, rtype, class)?;
    }
    for change in changes {
        match change {
            Change::Add { name, ttl, data } => record(&mut out, name, CLASS_IN, *ttl, data)?,
            Change::DeleteRrset { name, rtype } => empty_record(&mut out, name, *rtype, CLASS_ANY)?,
            Change::DeleteName(name) => empty_record(&mut out, name, TYPE_ANY, CLASS_ANY)?,
            Change::Delete { name, data } => record(&mut out, name, CLASS_NONE, 0, data)?,
        }
    }
    Ok(out)
}

fn empty_record(out: &mut Vec<u8>, name: &str, rtype: u16, class: u16) -> Result<()> {
    message::encode_name(out, name)?;
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    Ok(())
}

fn record(out: &mut Vec<u8>, name: &str, class: u16, ttl: u32, data: &Data) -> Result<()> {
    message::encode_name(out, name)?;
    out.extend_from_slice(&data.rtype().to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    message::encode_data(out, data)
}

/// The data of a TKEY record, RFC 2930 §2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tkey {
    /// The algorithm the key is for, [`GSS_TSIG`] here.
    pub algorithm: String,
    /// When the key starts to be valid, in seconds of the epoch.
    pub inception: u32,
    /// When the key stops being valid, in seconds of the epoch.
    pub expiration: u32,
    /// How the key is set up, [`TKEY_MODE_GSSAPI`] here.
    pub mode: u16,
    /// The server's error, 0 where there is none, RFC 2930 §2.6.
    pub error: u16,
    /// The key exchange's data, a GSS-API token here.
    pub key: Vec<u8>,
    /// Data for later extensions.
    pub other: Vec<u8>,
}

impl Tkey {
    /// Decode the data of a TKEY record. Its algorithm name must not be compressed.
    pub fn decode(bytes: &[u8]) -> Result<Tkey> {
        let (algorithm, at) = message::read_name(bytes, 0)?;
        let mut fields = Fields { bytes, at };
        let inception = fields.u32()?;
        let expiration = fields.u32()?;
        let mode = fields.u16()?;
        let error = fields.u16()?;
        let key = fields.sized()?;
        let other = fields.sized()?;
        fields.end()?;
        Ok(Tkey {
            algorithm,
            inception,
            expiration,
            mode,
            error,
            key,
            other,
        })
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        message::encode_name(out, &self.algorithm)?;
        out.extend_from_slice(&self.inception.to_be_bytes());
        out.extend_from_slice(&self.expiration.to_be_bytes());
        out.extend_from_slice(&self.mode.to_be_bytes());
        out.extend_from_slice(&self.error.to_be_bytes());
        sized(out, &self.key)?;
        sized(out, &self.other)
    }
}

/// A query that carries `tkey` under the key name `key_name`, RFC 3645 §3.1.2: a question of the key name,
/// of type TKEY and class ANY, and the TKEY record in the additional section. Recursion is not asked for.
pub fn tkey_query(id: u16, key_name: &str, tkey: &Tkey) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    for value in [1_u16, 0, 0, 1] {
        out.extend_from_slice(&value.to_be_bytes());
    }
    message::encode_name(&mut out, key_name)?;
    out.extend_from_slice(&TYPE_TKEY.to_be_bytes());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    message::encode_name(&mut out, key_name)?;
    out.extend_from_slice(&TYPE_TKEY.to_be_bytes());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    let start = out.len();
    out.extend_from_slice(&0_u16.to_be_bytes());
    tkey.encode(&mut out)?;
    let size = rdata_size(&out, start)?;
    out[start..start + 2].copy_from_slice(&size.to_be_bytes());
    Ok(out)
}

/// The data of a TSIG record, RFC 8945 §4.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tsig {
    /// The MAC's algorithm, [`GSS_TSIG`] here.
    pub algorithm: String,
    /// When the message was signed, in seconds of the epoch, of which 48 bits are sent.
    pub time_signed: u64,
    /// Seconds of clock difference allowed, [`FUDGE`] here.
    pub fudge: u16,
    /// The MAC, a GSS-API MIC here.
    pub mac: Vec<u8>,
    /// The id that the message had when it was signed.
    pub original_id: u16,
    /// The signer's error, 0 where there is none, RFC 8945 §3.
    pub error: u16,
    /// Data for an error of time, RFC 8945 §5.2.3.
    pub other: Vec<u8>,
}

impl Tsig {
    /// Decode the data of a TSIG record. Its algorithm name must not be compressed.
    pub fn decode(bytes: &[u8]) -> Result<Tsig> {
        let (algorithm, at) = message::read_name(bytes, 0)?;
        let mut fields = Fields { bytes, at };
        let high = u64::from(fields.u16()?);
        let time_signed = high << 32 | u64::from(fields.u32()?);
        let fudge = fields.u16()?;
        let mac = fields.sized()?;
        let original_id = fields.u16()?;
        let error = fields.u16()?;
        let other = fields.sized()?;
        fields.end()?;
        Ok(Tsig {
            algorithm,
            time_signed,
            fudge,
            mac,
            original_id,
            error,
            other,
        })
    }

    /// Whether `now`, in seconds of the epoch, lies within the fudge of the time signed, RFC 8945 §5.2.3.
    pub fn signed_near(&self, now: u64) -> bool {
        self.time_signed.abs_diff(now) <= u64::from(self.fudge)
    }

    fn time_bytes(&self) -> Result<[u8; 6]> {
        if self.time_signed >> 48 != 0 {
            return Err(Error::Name("a time signed of more than 48 bits"));
        }
        let all = self.time_signed.to_be_bytes();
        Ok(all[2..].try_into().expect("six bytes"))
    }
}

/// What the MAC of a TSIG covers, RFC 8945 §4.3: the request's MAC after its size where `request_mac` is
/// given for a response, §4.3.1, then `message` without its TSIG record, §4.3.2, then the TSIG variables of
/// §4.3.3 under the key name `key_name`. Names are in the canonical form of RFC 4034 §6.2, lower case and
/// uncompressed.
pub fn mac_input(message: &[u8], key_name: &str, tsig: &Tsig, request_mac: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(mac) = request_mac {
        sized(&mut out, mac)?;
    }
    out.extend_from_slice(message);
    message::encode_name(&mut out, &key_name.to_ascii_lowercase())?;
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    message::encode_name(&mut out, &tsig.algorithm.to_ascii_lowercase())?;
    out.extend_from_slice(&tsig.time_bytes()?);
    out.extend_from_slice(&tsig.fudge.to_be_bytes());
    out.extend_from_slice(&tsig.error.to_be_bytes());
    sized(&mut out, &tsig.other)?;
    Ok(out)
}

/// `message` with the TSIG record of `tsig` under `key_name` appended to its additional section, RFC 8945
/// §4.2. The record's class is ANY and its TTL 0.
pub fn signed(message: &[u8], key_name: &str, tsig: &Tsig) -> Result<Vec<u8>> {
    if message.len() < HEADER_LEN {
        return Err(Error::Malformed("a message cut short"));
    }
    let mut out = message.to_vec();
    let additional = u16::from_be_bytes([out[ARCOUNT_AT], out[ARCOUNT_AT + 1]]);
    let additional = additional
        .checked_add(1)
        .ok_or(Error::Malformed("a message of 65535 additional records"))?;
    out[ARCOUNT_AT..ARCOUNT_AT + 2].copy_from_slice(&additional.to_be_bytes());
    message::encode_name(&mut out, &key_name.to_ascii_lowercase())?;
    out.extend_from_slice(&TYPE_TSIG.to_be_bytes());
    out.extend_from_slice(&CLASS_ANY.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    let start = out.len();
    out.extend_from_slice(&0_u16.to_be_bytes());
    message::encode_name(&mut out, &tsig.algorithm.to_ascii_lowercase())?;
    out.extend_from_slice(&tsig.time_bytes()?);
    out.extend_from_slice(&tsig.fudge.to_be_bytes());
    sized(&mut out, &tsig.mac)?;
    out.extend_from_slice(&tsig.original_id.to_be_bytes());
    out.extend_from_slice(&tsig.error.to_be_bytes());
    sized(&mut out, &tsig.other)?;
    let size = rdata_size(&out, start)?;
    out[start..start + 2].copy_from_slice(&size.to_be_bytes());
    Ok(out)
}

/// A message's TSIG record and the message as it was signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The name of the key that signed it.
    pub key_name: String,
    /// The TSIG record's data.
    pub tsig: Tsig,
    /// The message without its TSIG record, with the additional records counted without it and the id
    /// that it had when it was signed, RFC 8945 §4.3.2.
    pub message: Vec<u8>,
}

/// What an answer to an update or to a TKEY query says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The id of the message that it answers.
    pub id: u16,
    /// The opcode of the message that it answers.
    pub opcode: u8,
    /// The response code.
    pub rcode: u8,
    /// Its TSIG record and the message as it was signed, or `None` where it has no TSIG record.
    pub signed: Option<Signed>,
}

/// Read the answer `bytes` without decoding the data of its records, so that an answer that copies an
/// update's sections, as RFC 2136 §3.8 allows, is read whole. A TSIG record must be the last record of the
/// additional section, RFC 8945 §5.2 and §5.4, and an answer is refused otherwise.
pub fn answer(bytes: &[u8]) -> Result<Answer> {
    if bytes.len() < HEADER_LEN {
        return Err(Error::Malformed("a message cut short"));
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & QR == 0 {
        return Err(Error::Malformed("a query, not a response"));
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]));
    let counts: Vec<usize> = (0..SECTION_COUNTS)
        .map(|section| count(4 + 2 * section))
        .collect();
    let mut at = HEADER_LEN;
    for _ in 0..counts[0] {
        at = message::read_name(bytes, at)?.1 + 4;
    }
    let records = counts[1] + counts[2] + counts[3];
    let mut last = None;
    for index in 0..records {
        let start = at;
        let (name, after) = message::read_name(bytes, at)?;
        let fields = bytes
            .get(after..after + 10)
            .ok_or(Error::Malformed("a record cut short"))?;
        let rtype = u16::from_be_bytes([fields[0], fields[1]]);
        let size = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
        let data = after + 10;
        let end = data + size;
        if end > bytes.len() {
            return Err(Error::Malformed("a record cut short"));
        }
        if rtype == TYPE_TSIG {
            if index + 1 != records || counts[3] == 0 {
                return Err(Error::Malformed("a TSIG record that is not the last record"));
            }
            last = Some((start, name, data, end));
        }
        at = end;
    }
    if at != bytes.len() {
        return Err(Error::Malformed("bytes after the last record"));
    }
    let signed = match last {
        None => None,
        Some((start, key_name, data, end)) => {
            let tsig = Tsig::decode(&bytes[data..end])?;
            let mut message = bytes[..start].to_vec();
            message[..ID_LEN].copy_from_slice(&tsig.original_id.to_be_bytes());
            let additional = u16::try_from(counts[3] - 1).expect("a count of 16 bits");
            message[ARCOUNT_AT..ARCOUNT_AT + 2].copy_from_slice(&additional.to_be_bytes());
            Some(Signed {
                key_name,
                tsig,
                message,
            })
        }
    };
    Ok(Answer {
        id: u16::from_be_bytes([bytes[0], bytes[1]]),
        opcode: (flags >> OPCODE_SHIFT & OPCODE_MASK) as u8,
        rcode: (flags & RCODE_MASK) as u8,
        signed,
    })
}

fn sized(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let size = u16::try_from(bytes.len()).map_err(|_| Error::Name("a field of more than 65535 bytes"))?;
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn rdata_size(out: &[u8], start: usize) -> Result<u16> {
    u16::try_from(out.len() - start - 2).map_err(|_| Error::Name("record data of more than 65535 bytes"))
}

struct Fields<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Fields<'_> {
    fn take(&mut self, count: usize) -> Result<&[u8]> {
        let bytes = self
            .bytes
            .get(self.at..self.at + count)
            .ok_or(Error::Malformed("record data cut short"))?;
        self.at += count;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn sized(&mut self) -> Result<Vec<u8>> {
        let size = usize::from(self.u16()?);
        Ok(self.take(size)?.to_vec())
    }

    fn end(&self) -> Result<()> {
        if self.at != self.bytes.len() {
            return Err(Error::Malformed("record data of the wrong length"));
        }
        Ok(())
    }
}
