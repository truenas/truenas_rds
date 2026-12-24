// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The connection-oriented PDUs of C706 §12.6 with the sec_trailer of MS-RPCE 2.2.2.11, written out by hand.

mod common;

use truenas_netlogon::pdu::{self, Accepted, Auth, Call, Error, NETLOGON, Pdu};
use truenas_netlogon::schannel::{self, Header, Role, Sealer};
use truenas_testkit::hex;

const KEY: [u8; 16] = [
    0x0c, 0xb6, 0x94, 0x88, 0x05, 0xf7, 0x97, 0xbf, 0x2a, 0x82, 0x80, 0x79, 0x73, 0xb8, 0x95, 0x37,
];

const SYNTAXES: &str = "
    78 56 34 12 34 12 cd ab ef 00 01 23 45 67 cf fb 01 00 00 00
    04 5d 88 8a eb 1c c9 11 9f e8 08 00 2b 10 48 60 02 00 00 00";

const ACK_BODY: &str = "
    d0 16 d0 16 78 56 34 12
    05 00 31 30 32 35 00 00
    01 00 00 00
    00 00 00 00 04 5d 88 8a eb 1c c9 11 9f e8 08 00 2b 10 48 60 02 00 00 00";

/// C706 §12.6.3.1 and §12.6.4.3: a bind's common header, its fragment sizes, a new association group and one
/// presentation context of the Netlogon interface 1.0 (MS-NRPC 1.9) under NDR 2.0, each syntax's UUID with
/// its first three fields little-endian.
#[test]
fn c706_12_6_4_3_bind() {
    let mut expected = hex("
        05 00 0b 03 10 00 00 00 48 00 00 00 01 00 00 00
        d0 16 d0 16 00 00 00 00
        01 00 00 00
        00 00 01 00");
    expected.extend(hex(SYNTAXES));
    assert_eq!(pdu::bind(pdu::BIND, 1, 0, NETLOGON, None), Ok(expected));
}

/// MS-RPCE 2.2.2.3 and 2.2.2.11 and MS-NRPC 3.3.4.1: an alter_context that carries Netlogon's NL_AUTH_MESSAGE
/// behind a sec_trailer of RPC_C_AUTHN_NETLOGON at RPC_C_AUTHN_LEVEL_PKT_PRIVACY, which offers header signing
/// and gives the token's length as auth_length.
#[test]
fn rpce_2_2_2_11_a_bind_with_its_token() {
    let token = hex("00 00 00 00 03 00 00 00 45 58 00 4d 00");
    let mut expected = hex("
        05 00 0e 07 10 00 00 00 5d 00 0d 00 07 00 00 00
        d0 16 d0 16 00 00 00 00
        01 00 00 00
        00 00 01 00");
    expected.extend(hex(SYNTAXES));
    expected.extend(hex("44 06 00 00 01 00 00 00"));
    expected.extend(&token);
    assert_eq!(
        pdu::bind(pdu::ALTER_CONTEXT, 7, 0, NETLOGON, Some((1, &token))),
        Ok(expected)
    );
}

/// C706 §12.6.4.9: a request's alloc_hint, presentation context and opnum, and then its stub.
#[test]
fn c706_12_6_4_9_request() {
    let request = pdu::request(Call {
        call_id: 2,
        context: 0,
        opnum: 4,
        stub: &[1, 2, 3],
    });
    assert_eq!(
        request,
        Ok(hex(
            "05 00 00 03 10 00 00 00 1b 00 00 00 02 00 00 00 03 00 00 00 00 00 04 00 01 02 03"
        ))
    );
}

/// MS-RPCE 2.2.2.11 and MS-NRPC 3.3.4.2.1: a sealed request pads its stub to a multiple of 16 bytes, gives
/// the padding's length in the sec_trailer and the token's length as auth_length, and seals the stub with its
/// padding. With header signing the checksum covers the request's header and its sec_trailer as well.
#[test]
fn rpce_2_2_2_11_a_sealed_request() {
    for signed in [false, true] {
        let mut client = Sealer::new(KEY, Role::Client);
        let call = Call {
            call_id: 3,
            context: 0,
            opnum: 39,
            stub: &[1, 2, 3, 4, 5],
        };
        let request = pdu::sealed_request(call, &mut client, [9; 8], 1, signed, pdu::MAX_FRAG).unwrap();
        assert_eq!(request.len(), 104);
        assert_eq!(
            request[..24],
            hex("05 00 00 03 10 00 00 00 68 00 38 00 03 00 00 00 05 00 00 00 00 00 27 00")[..]
        );
        assert_eq!(request[40..48], hex("44 06 0b 00 01 00 00 00")[..]);
        let header = Header {
            pdu: &request[..24],
            trailer: &request[40..48],
        };
        let mut body = request[24..40].to_vec();
        let mut server = Sealer::new(KEY, Role::Server);
        server
            .unseal(&request[48..], &mut body, signed.then_some(header))
            .unwrap();
        assert_eq!(body, [1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let unchecked = if signed { None } else { Some(header) };
        let mut body = request[24..40].to_vec();
        let mut server = Sealer::new(KEY, Role::Server);
        assert_eq!(
            server.unseal(&request[48..], &mut body, unchecked),
            Err(schannel::Error::Checksum)
        );
    }
}

fn sealed(call_id: u32, stub: &[u8], signed: bool) -> Vec<u8> {
    common::sealed_response(call_id, stub, &mut Sealer::new(KEY, Role::Server), [7; 8], signed)
}

/// C706 §12.6.4.10, MS-RPCE 2.2.2.11 and MS-NRPC 3.3.4.2.2: a sealed response is checked and unsealed, and
/// its stub is what comes before the padding that the sec_trailer gives. With header signing the checksum
/// covers the response's header, so one whose cancel_count changed is refused. A response of another call,
/// one under another security provider and one in the clear are refused as well.
#[test]
fn a_sealed_response() {
    for signed in [false, true] {
        let mut client = Sealer::new(KEY, Role::Client);
        let bytes = sealed(4, &[1, 2, 3, 4, 5], signed);
        assert_eq!(
            pdu::sealed_response(&bytes, 4, &mut client, signed),
            Ok(vec![1, 2, 3, 4, 5])
        );
    }
    let mut bytes = sealed(4, &[1, 2, 3, 4, 5], true);
    bytes[22] = 1;
    let mut client = Sealer::new(KEY, Role::Client);
    assert_eq!(
        pdu::sealed_response(&bytes, 4, &mut client, true),
        Err(Error::Seal(schannel::Error::Checksum))
    );
    let bytes = sealed(4, &[1, 2, 3, 4, 5], false);
    let mut client = Sealer::new(KEY, Role::Client);
    assert_eq!(
        pdu::sealed_response(&bytes, 5, &mut client, false),
        Err(Error::Malformed("a PDU of another call"))
    );
    let mut other = sealed(4, &[1, 2, 3, 4, 5], false);
    let trailer_at = other.len() - 56 - 8;
    other[trailer_at] = 0x0a;
    assert_eq!(
        pdu::sealed_response(&other, 4, &mut client, false),
        Err(Error::Malformed("a response under another provider or level"))
    );
    let clear = hex("05 00 02 03 10 00 00 00 1b 00 00 00 04 00 00 00 03 00 00 00 00 00 00 00 01 02 03");
    assert_eq!(pdu::response(&clear, 4), Ok(vec![1, 2, 3]));
    assert_eq!(
        pdu::sealed_response(&clear, 4, &mut client, false),
        Err(Error::Malformed("a response without the token of its seal"))
    );
}

/// C706 §12.6.4.7: a fault ends the call with its status, sealed or not.
#[test]
fn c706_12_6_4_7_fault() {
    let fault = hex("
        05 00 03 03 10 00 00 00 20 00 00 00 04 00 00 00
        20 00 00 00 00 00 00 00 05 00 00 00 00 00 00 00");
    assert_eq!(pdu::response(&fault, 4), Err(Error::Fault(5)));
    let mut client = Sealer::new(KEY, Role::Client);
    assert_eq!(
        pdu::sealed_response(&fault, 4, &mut client, true),
        Err(Error::Fault(5))
    );
}

/// C706 §12.6.4.4 and MS-RPCE 2.2.2.3: a bind_ack's association group, its secondary address, which the
/// result list follows on a 4-byte boundary of the PDU, and the acceptance of the one context. It echoes
/// header signing where the server signs headers too, and it carries the server's token where the bind had
/// one.
#[test]
fn c706_12_6_4_4_bind_ack() {
    let mut ack = hex("05 00 0c 03 10 00 00 00 3c 00 00 00 01 00 00 00");
    ack.extend(hex(ACK_BODY));
    assert_eq!(
        pdu::accepted(&ack, 1),
        Ok(Accepted {
            assoc_group: 0x1234_5678,
            max_recv_frag: 5840,
            header_signing: false,
            auth: None,
        })
    );
    assert_eq!(
        pdu::accepted(&ack, 2),
        Err(Error::Malformed("a PDU of another call"))
    );

    let token = hex("01 00 00 00 00 00 00 00 00 00 6c 00");
    let mut signed = hex("05 00 0c 07 10 00 00 00 50 00 0c 00 01 00 00 00");
    signed.extend(hex(ACK_BODY));
    signed.extend(hex("44 06 00 00 01 00 00 00"));
    signed.extend(&token);
    assert_eq!(
        pdu::accepted(&signed, 1),
        Ok(Accepted {
            assoc_group: 0x1234_5678,
            max_recv_frag: 5840,
            header_signing: true,
            auth: Some(Auth {
                auth_type: 0x44,
                auth_level: 6,
                context_id: 1,
                token: &token,
            }),
        })
    );

    let mut smaller = ack.clone();
    smaller[18..20].copy_from_slice(&[0x98, 0x05]);
    assert_eq!(
        pdu::accepted(&smaller, 1).map(|accepted| accepted.max_recv_frag),
        Ok(1432)
    );
}

/// C706 §12.6.4.4 and §12.6.4.5: a context that the server rejects with provider_rejection, for
/// proposed_transfer_syntaxes_not_supported, and a bind_nak for protocol_version_not_supported.
#[test]
fn c706_12_6_4_5_refusals() {
    let mut rejected = hex("05 00 0c 03 10 00 00 00 3c 00 00 00 01 00 00 00");
    rejected.extend(hex(ACK_BODY));
    rejected[36..40].copy_from_slice(&[2, 0, 2, 0]);
    assert_eq!(pdu::accepted(&rejected, 1), Err(Error::Refused(2)));
    let nak = hex("05 00 0d 03 10 00 00 00 15 00 00 00 01 00 00 00 04 00 01 05 00");
    assert_eq!(pdu::accepted(&nak, 1), Err(Error::Refused(4)));
}

/// C706 §12.6.3.1: frag_length, at offset 8 of the common header, is the length of the PDU. A PDU that is not
/// of version 5.0, not little-endian, not one whole fragment or not of its frag_length is refused, and so is
/// one whose auth_length or padding reaches past it.
#[test]
fn c706_12_6_3_1_the_common_header() {
    let request = pdu::request(Call {
        call_id: 2,
        context: 0,
        opnum: 4,
        stub: &[1, 2, 3],
    })
    .unwrap();
    assert_eq!(pdu::frame(&request[..9]), None);
    assert_eq!(pdu::frame(&request[..10]), Some(27));
    let decoded = Pdu::decode(&request).unwrap();
    assert_eq!(
        (
            decoded.ptype,
            decoded.flags,
            decoded.call_id,
            decoded.body,
            decoded.auth
        ),
        (0, 3, 2, &request[16..], None)
    );
    for (at, value, what) in [
        (0, 4, "not a PDU of version 5.0"),
        (1, 1, "not a PDU of version 5.0"),
        (4, 0, "a data representation other than little-endian ASCII"),
        (3, 1, "a PDU of more than one fragment"),
        (8, 26, "a frag_length other than the PDU's"),
        (10, 4, "an auth_length past the PDU"),
    ] {
        let mut bytes = request.clone();
        bytes[at] = value;
        assert_eq!(Pdu::decode(&bytes), Err(Error::Malformed(what)), "{at}");
    }
    let mut client = Sealer::new(KEY, Role::Client);
    let call = Call {
        call_id: 3,
        context: 0,
        opnum: 39,
        stub: &[1, 2, 3, 4, 5],
    };
    let mut sealed = pdu::sealed_request(call, &mut client, [9; 8], 1, false, pdu::MAX_FRAG).unwrap();
    sealed[42] = 32;
    assert_eq!(
        Pdu::decode(&sealed),
        Err(Error::Malformed("auth padding past the body"))
    );
}

/// C706 §12.6.2: a party transmits no fragment longer than was negotiated, and the bind_ack's max_recv_frag
/// is what the client may send. A sealed request of a stub of 1344 bytes is 16 + 8 + 1344 + 8 + 56 = 1432
/// bytes, and one of 1345 bytes pads to 1360 and is 1448. A refused request leaves the sealer's sequence
/// number where it was. A request or a bind longer than MAX_FRAG, 5840, is refused as well.
#[test]
fn c706_12_6_2_the_fragment_that_the_peer_takes() {
    fn call(stub: &[u8]) -> Call<'_> {
        Call {
            call_id: 2,
            context: 0,
            opnum: 39,
            stub,
        }
    }
    let mut client = Sealer::new(KEY, Role::Client);
    let fits = pdu::sealed_request(call(&[1; 1344]), &mut client, [9; 8], 1, false, 1432).unwrap();
    assert_eq!(fits[8..10], [0x98, 0x05]);
    let mut client = Sealer::new(KEY, Role::Client);
    assert_eq!(
        pdu::sealed_request(call(&[1; 1345]), &mut client, [9; 8], 1, false, 1432),
        Err(Error::TooLong(1448))
    );
    let after = pdu::sealed_request(call(&[1; 1344]), &mut client, [9; 8], 1, false, 1432).unwrap();
    assert_eq!(after, fits);

    assert_eq!(
        pdu::request(call(&[1; 5816])).map(|request| request.len()),
        Ok(5840)
    );
    assert_eq!(pdu::request(call(&[1; 5817])), Err(Error::TooLong(5841)));
    let bind = |token: &[u8]| pdu::bind(pdu::BIND, 1, 0, NETLOGON, Some((1, token)));
    assert_eq!(bind(&[0; 5760]).map(|bind| bind.len()), Ok(5840));
    assert_eq!(bind(&[0; 5761]), Err(Error::TooLong(5841)));
}
