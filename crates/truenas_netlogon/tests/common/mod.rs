// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

use truenas_netlogon::schannel::{Header, Sealer};
use truenas_testkit::hex;

/// C706 §12.6.4.10, MS-RPCE 2.2.2.11 and MS-NRPC 3.3.4.2.3.
pub fn sealed_response(
    call_id: u32,
    stub: &[u8],
    server: &mut Sealer,
    confounder: [u8; 8],
    signed: bool,
) -> Vec<u8> {
    let pad = (16 - stub.len() % 16) % 16;
    let mut body = stub.to_vec();
    body.resize(stub.len() + pad, 0);
    let mut pdu = vec![5, 0, 2, 3, 0x10, 0, 0, 0];
    pdu.extend(((24 + body.len() + 8 + 56) as u16).to_le_bytes());
    pdu.extend(56u16.to_le_bytes());
    pdu.extend(call_id.to_le_bytes());
    pdu.extend((stub.len() as u32).to_le_bytes());
    pdu.extend([0, 0, 0, 0]);
    let trailer = [0x44, 6, pad as u8, 0, 1, 0, 0, 0];
    let head = pdu.clone();
    let header = signed.then_some(Header {
        pdu: &head,
        trailer: &trailer,
    });
    let token = server.seal(confounder, &mut body, header).unwrap();
    pdu.extend(body);
    pdu.extend(trailer);
    pdu.extend(token);
    pdu
}

/// MS-RPCE 2.2.1.2.5.
pub fn ept_map_answer(tower: &[u8], status: [u8; 4]) -> Vec<u8> {
    let mut answer = vec![0; 20];
    answer.extend(hex("01 00 00 00 04 00 00 00 00 00 00 00 01 00 00 00 03 00 00 00"));
    answer.extend((tower.len() as u32).to_le_bytes());
    answer.extend((tower.len() as u32).to_le_bytes());
    answer.extend(tower);
    answer.resize(answer.len().next_multiple_of(4), 0);
    answer.extend(status);
    answer
}
