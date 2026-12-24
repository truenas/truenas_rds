// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The endpoint mapper's `ept_map` (MS-RPCE 2.2.1.2.5, C706 Appendix O), which gives the TCP port where an
//! interface listens, and the tower of C706 Appendix L that names an interface over TCP and IPv4.

use crate::ndr::{Malformed, Reader, Writer};
use crate::pdu::{NDR, Syntax};

/// ept_map, the endpoint mapper's operation 3.
pub const EPT_MAP: u16 = 3;

/// The port of the endpoint mapper over TCP.
pub const PORT: u16 = 135;

const MAX_TOWERS: u32 = 4;

fn floor(tower: &mut Vec<u8>, lhs: &[u8], rhs: &[u8]) {
    tower.extend_from_slice(&(lhs.len() as u16).to_le_bytes());
    tower.extend_from_slice(lhs);
    tower.extend_from_slice(&(rhs.len() as u16).to_le_bytes());
    tower.extend_from_slice(rhs);
}

fn interface(syntax: &Syntax) -> (Vec<u8>, [u8; 2]) {
    let mut lhs = vec![0x0d];
    lhs.extend_from_slice(&syntax.uuid);
    lhs.extend_from_slice(&((syntax.version & 0xffff) as u16).to_le_bytes());
    (lhs, ((syntax.version >> 16) as u16).to_le_bytes())
}

/// The tower of `syntax` under NDR over the connection-oriented protocol, TCP at `port` and IPv4 at
/// `address`, five floors each of a left and a right side behind its length. The interface's and the transfer
/// syntax's floors hold the UUID and the major version on the left and the minor version on the right, and
/// the port and the address are in network order.
pub fn tower(syntax: &Syntax, port: u16, address: [u8; 4]) -> Vec<u8> {
    let mut tower = 5u16.to_le_bytes().to_vec();
    let (lhs, rhs) = interface(syntax);
    floor(&mut tower, &lhs, &rhs);
    let (lhs, rhs) = interface(&NDR);
    floor(&mut tower, &lhs, &rhs);
    floor(&mut tower, &[0x0b], &[0, 0]);
    floor(&mut tower, &[0x07], &port.to_be_bytes());
    floor(&mut tower, &[0x09], &address);
    tower
}

/// The NDR of an ept_map of `syntax` over TCP, with no object UUID and a lookup handle of zeros, whose
/// attributes and UUID are those of a context handle (C706 Appendix N).
pub fn map(syntax: &Syntax) -> Vec<u8> {
    let tower = tower(syntax, 0, [0; 4]);
    let mut stub = Writer::new();
    stub.null();
    stub.referent();
    stub.u32(tower.len() as u32);
    stub.u32(tower.len() as u32);
    stub.bytes(&tower);
    stub.u32(0);
    stub.bytes(&[0; 16]);
    stub.u32(MAX_TOWERS);
    stub.into_bytes()
}

/// The TCP port of the first tower in an ept_map's answer, which must report success.
pub fn port(stub: &[u8]) -> Result<u16, Malformed> {
    let mut reader = Reader::new(stub);
    reader.take(20)?;
    let towers = reader.u32()?;
    let _max = reader.u32()?;
    let _offset = reader.u32()?;
    let count = reader.u32()?;
    if count != towers || count == 0 {
        return Err(Malformed("an answer without a tower"));
    }
    let mut referents = Vec::new();
    for _ in 0..count {
        referents.push(reader.u32()?);
    }
    let mut first = None;
    for referent in referents {
        if referent == 0 {
            continue;
        }
        let _conformance = reader.u32()?;
        let length = reader.u32()? as usize;
        let tower = reader.take(length)?;
        reader.align(4)?;
        if first.is_none() {
            first = Some(tcp_port(tower)?);
        }
    }
    let status = reader.u32()?;
    reader.finish()?;
    if status != 0 {
        return Err(Malformed("an ept_map that did not find the interface"));
    }
    first.ok_or(Malformed("an answer whose towers are null"))
}

fn tcp_port(tower: &[u8]) -> Result<u16, Malformed> {
    let mut reader = Reader::new(tower);
    let floors = u16::from_le_bytes(reader.take(2)?.try_into().expect("2 bytes"));
    for _ in 0..floors {
        let lhs = u16::from_le_bytes(reader.take(2)?.try_into().expect("2 bytes")) as usize;
        let lhs = reader.take(lhs)?;
        let rhs = u16::from_le_bytes(reader.take(2)?.try_into().expect("2 bytes")) as usize;
        let rhs = reader.take(rhs)?;
        if lhs == [0x07] {
            let port: [u8; 2] = rhs
                .try_into()
                .map_err(|_| Malformed("a TCP floor whose port is not 2 bytes"))?;
            return Ok(u16::from_be_bytes(port));
        }
    }
    Err(Malformed("a tower without a TCP floor"))
}
