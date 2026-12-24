// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! DNS messages as RFC 1035 §4 lays them out, encoded and decoded without
//! I/O.
//!
//! A name is printable ASCII labels joined by dots. A label that holds a
//! dot or any other byte is refused, both in a query and in a reply, so a
//! name read back means what its text says.
//!
//! The mailbox of an SOA record is the one name whose labels may hold any byte, since RFC 1035 §8 puts the
//! local part of an address, dots and all, in its first label. Its text writes a dot or a backslash within a
//! label after a backslash and any other byte that is not printable ASCII as a backslash and three decimal
//! digits, as RFC 1035 §5.1 does. An SOA record is encoded from the same text.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dnssec::Dnssec;
use crate::error::{Error, Result};

/// An address record of RFC 1035 §3.4.1.
pub const TYPE_A: u16 = 1;
/// An alias of RFC 1035 §3.3.1.
pub const TYPE_CNAME: u16 = 5;
/// The record type of a zone's start of authority, RFC 1035 §3.3.13.
pub const TYPE_SOA: u16 = 6;
/// The record type of a pointer to a name, RFC 1035 §3.3.12.
pub const TYPE_PTR: u16 = 12;
/// An IPv6 address record of RFC 3596 §2.1.
pub const TYPE_AAAA: u16 = 28;
/// A service record of RFC 2782.
pub const TYPE_SRV: u16 = 33;
/// The pseudo-record of EDNS(0), RFC 6891 §6.1.1.
pub const TYPE_OPT: u16 = 41;

/// The UDP payload that a query offers to take. With the headers of IPv6 and UDP it fills the 1280 bytes
/// that every IPv6 link carries (RFC 8200 §5), so a reply needs no fragments, as RFC 6891 §6.2.3 asks.
pub const EDNS_PAYLOAD: u16 = 1232;

/// The port of DNS, RFC 1035 §4.2.
pub const PORT: u16 = 53;

/// The opcode of a standard query, RFC 1035 §4.1.1.
pub const OPCODE_QUERY: u8 = 0;

/// The Internet class of RFC 1035 §3.2.4.
pub const CLASS_IN: u16 = 1;

/// No error, RFC 1035 §4.1.1.
pub const RCODE_NOERROR: u8 = 0;
/// The name does not exist, RFC 1035 §4.1.1.
pub const RCODE_NXDOMAIN: u8 = 3;

/// The server could not read the query, RFC 1035 §4.1.1.
pub const RCODE_FORMERR: u8 = 1;
/// The server failed, RFC 1035 §4.1.1.
pub const RCODE_SERVFAIL: u8 = 2;
/// The server does not implement the query's kind, RFC 1035 §4.1.1.
pub const RCODE_NOTIMP: u8 = 4;
/// The server refused, RFC 1035 §4.1.1.
pub const RCODE_REFUSED: u8 = 5;

const QR: u16 = 0x8000;
const TC: u16 = 0x0200;
const RD: u16 = 0x0100;
const RCODE: u16 = 0x000f;

const AD: u16 = 0x0020;
const CD: u16 = 0x0010;

const DO: u32 = 0x0000_8000;

const OPCODE_SHIFT: u16 = 11;
const OPCODE: u16 = 0x000f;

const HEADER_LEN: usize = 12;

const QUESTION_FIELDS_LEN: usize = 4;

const OPT_LEN: usize = 11;

const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;

const KIND: u8 = 0xc0;
const LABEL: u8 = 0x00;
const POINTER: u8 = 0xc0;
const POINTER_LEN: usize = 2;

const SRV_FIELDS_LEN: usize = 6;

pub(crate) const ROOT: &str = ".";

const LONG_NAME: &str = "a name of more than 255 bytes";

/// The first question of a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Question {
    /// The name asked about.
    pub name: String,
    /// The record type asked for.
    pub qtype: u16,
    /// The class asked for.
    pub qclass: u16,
}

/// A record of a reply's answer or additional section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The name the record belongs to.
    pub name: String,
    /// The record's class.
    pub class: u16,
    /// Seconds the record may be kept.
    pub ttl: u32,
    /// The record's data.
    pub data: Data,
}

/// What a record holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    /// An IPv4 address.
    A(Ipv4Addr),
    /// An IPv6 address.
    Aaaa(Ipv6Addr),
    /// The name this one is an alias of.
    Cname(String),
    /// A service's location.
    Srv(Srv),
    /// The name that an address's reverse name points to.
    Ptr(String),
    /// A zone's start of authority.
    Soa(Soa),
    /// A record of another type, as its bytes.
    Other {
        /// The record's type.
        rtype: u16,
        /// The record's data.
        bytes: Vec<u8>,
    },
}

impl Data {
    /// The type of the record that holds this data.
    pub fn rtype(&self) -> u16 {
        match self {
            Data::A(_) => TYPE_A,
            Data::Aaaa(_) => TYPE_AAAA,
            Data::Cname(_) => TYPE_CNAME,
            Data::Srv(_) => TYPE_SRV,
            Data::Ptr(_) => TYPE_PTR,
            Data::Soa(_) => TYPE_SOA,
            Data::Other { rtype, .. } => *rtype,
        }
    }
}

/// An SRV record of RFC 2782.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Srv {
    /// Lower is tried first.
    pub priority: u16,
    /// The share of a priority's lookups, relative to the other records of
    /// the same priority.
    pub weight: u16,
    /// The service's port.
    pub port: u16,
    /// The host that offers the service. `.` says that no host does.
    pub target: String,
}

/// The SOA record of RFC 1035 §3.3.13.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    /// The zone's primary nameserver, which takes its updates, RFC 2136 §4.
    pub mname: String,
    /// The mailbox of the zone's owner, as a name whose first label is the local part of the address, RFC
    /// 1035 §8. A dot or a backslash within a label is written after a backslash and any other byte that is
    /// not printable ASCII as a backslash and three decimal digits, RFC 1035 §5.1.
    pub rname: String,
    /// The zone's version.
    pub serial: u32,
    /// Seconds between a secondary's checks of the serial.
    pub refresh: u32,
    /// Seconds before a failed check is tried again.
    pub retry: u32,
    /// Seconds after which a secondary that cannot check stops answering.
    pub expire: u32,
    /// The TTL of an answer that a name or a record does not exist, RFC 2308 §4.
    pub minimum: u32,
}

/// A decoded reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The id of the query it answers.
    pub id: u16,
    /// Whether the reply was cut short to fit a datagram. Such a reply holds
    /// its question alone here, and is asked again over TCP.
    pub truncated: bool,
    /// The kind of query that it answers.
    pub opcode: u8,
    /// Whether the nameserver says that it validated the answer, with the AD bit of RFC 4035 §3.2.3.
    pub authentic_data: bool,
    /// Whether the query asked for no validation, with the CD bit of RFC 4035 §3.2.2.
    pub checking_disabled: bool,
    /// The response code.
    pub rcode: u8,
    /// The question, which a reply that reports an error may leave out.
    pub question: Option<Question>,
    /// The answer section.
    pub answers: Vec<Record>,
    /// The additional section.
    pub additional: Vec<Record>,
}

/// A query for the records of type `qtype` of `name`, in class IN, with recursion asked for and no DNSSEC.
/// A trailing dot on the name is allowed. An OPT record offers a UDP payload of [`EDNS_PAYLOAD`] bytes, RFC
/// 6891 §6.1.2.
pub fn query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    query_with(id, name, qtype, Dnssec::default())
}

/// A query as [`query`] makes it, which asks of DNSSEC what `dnssec` says. The AD and CD bits go in the
/// header, and the DO bit goes in the OPT record.
pub fn query_with(id: u16, name: &str, qtype: u16, dnssec: Dnssec) -> Result<Vec<u8>> {
    encode_query(id, name, qtype, dnssec, true)
}

/// A query as [`query_with`] makes it, without the OPT record, for a nameserver that does not take one, RFC
/// 6891 §6.2.2. Without it the DO bit cannot be set, and a reply over UDP holds 512 bytes.
pub fn query_plain(id: u16, name: &str, qtype: u16, dnssec: Dnssec) -> Result<Vec<u8>> {
    encode_query(id, name, qtype, dnssec, false)
}

fn encode_query(id: u16, name: &str, qtype: u16, dnssec: Dnssec, edns: bool) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(HEADER_LEN + MAX_NAME + QUESTION_FIELDS_LEN + OPT_LEN);
    let mut flags = RD;
    if dnssec.trust_ad {
        flags |= AD;
    }
    if dnssec.checking_disabled {
        flags |= CD;
    }
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    for count in [1_u16, 0, 0, u16::from(edns)] {
        out.extend_from_slice(&count.to_be_bytes());
    }
    encode_name(&mut out, name)?;
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    if !edns {
        return Ok(out);
    }
    let ttl = if dnssec.dnssec_ok { DO } else { 0 };
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_PAYLOAD.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    Ok(out)
}

pub(crate) fn encode_data(out: &mut Vec<u8>, data: &Data) -> Result<()> {
    let start = out.len();
    out.extend_from_slice(&0_u16.to_be_bytes());
    match data {
        Data::A(address) => out.extend_from_slice(&address.octets()),
        Data::Aaaa(address) => out.extend_from_slice(&address.octets()),
        Data::Cname(name) | Data::Ptr(name) => encode_name(out, name)?,
        Data::Srv(srv) => {
            out.extend_from_slice(&srv.priority.to_be_bytes());
            out.extend_from_slice(&srv.weight.to_be_bytes());
            out.extend_from_slice(&srv.port.to_be_bytes());
            encode_name(out, &srv.target)?;
        }
        Data::Soa(soa) => {
            encode_name(out, &soa.mname)?;
            encode_mailbox(out, &soa.rname)?;
            for value in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
        Data::Other { bytes, .. } => out.extend_from_slice(bytes),
    }
    let size = u16::try_from(out.len() - start - size_of::<u16>())
        .map_err(|_| Error::Name("record data of more than 65535 bytes"))?;
    out[start..start + size_of::<u16>()].copy_from_slice(&size.to_be_bytes());
    Ok(())
}

pub(crate) fn same_name(a: &str, b: &str) -> bool {
    let trim = |name: &str| name.strip_suffix('.').unwrap_or(name).to_owned();
    trim(a).eq_ignore_ascii_case(&trim(b))
}

/// Decode a reply. A message that is not a response is refused.
pub fn parse(bytes: &[u8]) -> Result<Response> {
    let mut reader = Reader { bytes, at: 0 };
    let id = reader.u16()?;
    let flags = reader.u16()?;
    if flags & QR == 0 {
        return Err(Error::Malformed("a query, not a response"));
    }
    let questions = reader.u16()?;
    if questions > 1 {
        return Err(Error::Malformed("a reply of more than one question"));
    }
    let answers = reader.u16()?;
    let authority = reader.u16()?;
    let additional = reader.u16()?;
    let mut response = Response {
        id,
        truncated: flags & TC != 0,
        opcode: (flags >> OPCODE_SHIFT & OPCODE) as u8,
        authentic_data: flags & AD != 0,
        checking_disabled: flags & CD != 0,
        rcode: (flags & RCODE) as u8,
        question: None,
        answers: Vec::new(),
        additional: Vec::new(),
    };
    for _ in 0..questions {
        let name = reader.name()?;
        let qtype = reader.u16()?;
        let qclass = reader.u16()?;
        response.question = Some(Question { name, qtype, qclass });
    }
    if response.truncated {
        return Ok(response);
    }
    for _ in 0..answers {
        response.answers.push(reader.record()?);
    }
    for _ in 0..authority {
        reader.record()?;
    }
    for _ in 0..additional {
        response.additional.push(reader.record()?);
    }
    Ok(response)
}

pub(crate) fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() {
        return Err(Error::Name("an empty name"));
    }
    let start = out.len();
    for label in name.split('.') {
        put_label(out, label.as_bytes())?;
        if !label.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Error::Name("a label that is not printable ASCII"));
        }
    }
    end_name(out, start)
}

fn encode_mailbox(out: &mut Vec<u8>, name: &str) -> Result<()> {
    let mut labels = Vec::new();
    let mut label = Vec::new();
    let mut bytes = name.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'.' => labels.push(std::mem::take(&mut label)),
            b'\\' => label.push(unescape(&mut bytes)?),
            byte if byte.is_ascii_graphic() => label.push(byte),
            _ => return Err(Error::Name("a label that is not printable ASCII")),
        }
    }
    if !label.is_empty() || labels.is_empty() {
        labels.push(label);
    }
    if matches!(&labels[..], [only] if only.is_empty()) {
        return Err(Error::Name("an empty name"));
    }
    let start = out.len();
    for label in &labels {
        put_label(out, label)?;
    }
    end_name(out, start)
}

fn unescape(bytes: &mut impl Iterator<Item = u8>) -> Result<u8> {
    match bytes.next() {
        Some(digit) if digit.is_ascii_digit() => {
            let mut value = u32::from(digit - b'0');
            for _ in 0..2 {
                let digit = bytes
                    .next()
                    .filter(u8::is_ascii_digit)
                    .ok_or(Error::Name("an escape of fewer than three digits"))?;
                value = value * 10 + u32::from(digit - b'0');
            }
            u8::try_from(value).map_err(|_| Error::Name("an escape of more than 255"))
        }
        Some(quoted) if quoted.is_ascii_graphic() => Ok(quoted),
        _ => Err(Error::Name("a backslash that quotes nothing")),
    }
}

fn put_label(out: &mut Vec<u8>, label: &[u8]) -> Result<()> {
    if label.is_empty() {
        return Err(Error::Name("an empty label"));
    }
    if label.len() > MAX_LABEL {
        return Err(Error::Name("a label of more than 63 bytes"));
    }
    out.push(label.len() as u8);
    out.extend_from_slice(label);
    Ok(())
}

fn end_name(out: &mut Vec<u8>, start: usize) -> Result<()> {
    out.push(0);
    if out.len() - start > MAX_NAME {
        return Err(Error::Name(LONG_NAME));
    }
    Ok(())
}

pub(crate) fn read_name(bytes: &[u8], start: usize) -> Result<(String, usize)> {
    read_labels(bytes, start, |label, name| {
        if !label.iter().all(|byte| byte.is_ascii_graphic() && *byte != b'.') {
            return Err(Error::Malformed("a label not of printable ASCII"));
        }
        name.extend(label.iter().map(|byte| char::from(*byte)));
        Ok(())
    })
}

fn read_mailbox(bytes: &[u8], start: usize) -> Result<(String, usize)> {
    read_labels(bytes, start, |label, name| {
        for &byte in label {
            match byte {
                b'.' | b'\\' => {
                    name.push('\\');
                    name.push(char::from(byte));
                }
                byte if byte.is_ascii_graphic() => name.push(char::from(byte)),
                byte => name.push_str(&format!("\\{byte:03}")),
            }
        }
        Ok(())
    })
}

fn read_labels(
    bytes: &[u8],
    start: usize,
    mut put: impl FnMut(&[u8], &mut String) -> Result<()>,
) -> Result<(String, usize)> {
    let mut name = String::new();
    let mut length = 0;
    let mut at = start;
    let mut end = None;
    loop {
        let size = *bytes.get(at).ok_or(Error::Malformed("a name cut short"))?;
        match size & KIND {
            LABEL if size == 0 => {
                if length + 1 > MAX_NAME {
                    return Err(Error::Malformed(LONG_NAME));
                }
                break;
            }
            LABEL => {
                let size = usize::from(size);
                let label = bytes
                    .get(at + 1..at + 1 + size)
                    .ok_or(Error::Malformed("a label cut short"))?;
                if !name.is_empty() {
                    name.push('.');
                }
                put(label, &mut name)?;
                length += 1 + size;
                if length > MAX_NAME {
                    return Err(Error::Malformed(LONG_NAME));
                }
                at += 1 + size;
            }
            POINTER => {
                let low = *bytes.get(at + 1).ok_or(Error::Malformed("a pointer cut short"))?;
                let target = usize::from(u16::from_be_bytes([size & !KIND, low]));
                if target >= at {
                    return Err(Error::Malformed("a pointer that does not point back"));
                }
                end.get_or_insert(at + POINTER_LEN);
                at = target;
            }
            _ => return Err(Error::Malformed("a label of an unknown type")),
        }
    }
    if name.is_empty() {
        name.push_str(ROOT);
    }
    Ok((name, end.unwrap_or(at + 1)))
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let bytes = self
            .bytes
            .get(self.at..self.at + count)
            .ok_or(Error::Malformed("a message cut short"))?;
        self.at += count;
        Ok(bytes)
    }

    fn u16(&mut self) -> Result<u16> {
        let bytes = self.take(size_of::<u16>())?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(size_of::<u32>())?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn name(&mut self) -> Result<String> {
        let (name, end) = read_name(self.bytes, self.at)?;
        self.at = end;
        Ok(name)
    }

    fn record(&mut self) -> Result<Record> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let size = usize::from(self.u16()?);
        let start = self.at;
        let bytes = self.take(size)?;
        let end = start + size;
        let name_in_data = |from: usize| -> Result<String> {
            let (name, after) = read_name(self.bytes, from)?;
            if after != end {
                return Err(Error::Malformed("record data of the wrong length"));
            }
            Ok(name)
        };
        let data = match rtype {
            TYPE_A => Data::A(Ipv4Addr::from(
                <[u8; 4]>::try_from(bytes).map_err(|_| Error::Malformed("an A record not of 4 bytes"))?,
            )),
            TYPE_AAAA => Data::Aaaa(Ipv6Addr::from(
                <[u8; 16]>::try_from(bytes)
                    .map_err(|_| Error::Malformed("an AAAA record not of 16 bytes"))?,
            )),
            TYPE_CNAME => Data::Cname(name_in_data(start)?),
            TYPE_PTR => Data::Ptr(name_in_data(start)?),
            TYPE_SOA => {
                let (mname, after) = read_name(self.bytes, start)?;
                let (rname, after) = read_mailbox(self.bytes, after)?;
                let fields = self
                    .bytes
                    .get(after..end)
                    .filter(|fields| fields.len() == 5 * size_of::<u32>())
                    .ok_or(Error::Malformed("an SOA record of the wrong length"))?;
                let value = |at: usize| {
                    u32::from_be_bytes(fields[at * 4..at * 4 + 4].try_into().expect("four bytes"))
                };
                Data::Soa(Soa {
                    mname,
                    rname,
                    serial: value(0),
                    refresh: value(1),
                    retry: value(2),
                    expire: value(3),
                    minimum: value(4),
                })
            }
            TYPE_SRV => {
                let [p0, p1, w0, w1, n0, n1, _, ..] = *bytes else {
                    return Err(Error::Malformed("an SRV record cut short"));
                };
                Data::Srv(Srv {
                    priority: u16::from_be_bytes([p0, p1]),
                    weight: u16::from_be_bytes([w0, w1]),
                    port: u16::from_be_bytes([n0, n1]),
                    target: name_in_data(start + SRV_FIELDS_LEN)?,
                })
            }
            rtype => Data::Other {
                rtype,
                bytes: bytes.to_vec(),
            },
        };
        Ok(Record {
            name,
            class,
            ttl,
            data,
        })
    }
}
