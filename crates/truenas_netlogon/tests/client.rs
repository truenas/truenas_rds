// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The channel against a scripted DC over loopback. The DC answers the endpoint mapper, negotiates the
//! session key of the machine's NT hash and checks every byte that the client sends, as MS-NRPC 3.5.4.4 and
//! 3.3.4.2 have a DC do. The padding of a sealed stub is the one exception, since MS-RPCE 2.2.2.11 gives it
//! no value. The loop needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure.

mod common;
mod provider;

use std::cell::RefCell;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::panic::resume_unwind;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use truenas_dns::client::Resolver;
use truenas_netlogon::client::{Channel, Dc, Error, Machine};
use truenas_netlogon::pdu::{self, Call, NETLOGON, Pdu, Syntax};
use truenas_netlogon::schannel::{self, Header, Role, Sealer};
use truenas_netlogon::{epm, nrpc};
use truenas_pac::Signed;
use truenas_rds_common::event_loop::{Loop, Options};
use truenas_testkit::event_loop::{held_loop, new_loop, new_loop_with, turn_for, turn_until, wait};
use truenas_testkit::hex;

use common::{ept_map_answer, sealed_response};

const NT_HASH: [u8; 16] = [0x31; 16];
const SERVER_CHALLENGE: [u8; 8] = [0x55; 8];
const STATUS_LOGON_FAILURE: u32 = 0xc000_006d;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const AUTH_TIME: u32 = 1_700_000_000;
const MAX_RECV: u16 = 5840;
/// MS-RPCE 2.2.2.11: auth_type Netlogon, auth_level privacy, auth_pad_length, auth_reserved and
/// auth_context_id 1.
const TRAILER: [u8; 8] = [0x44, 6, 0, 0, 1, 0, 0, 0];
/// MS-NRPC 3.5.4: NetrServerReqChallenge's opnum.
const REQ_CHALLENGE: u16 = 4;
/// MS-NRPC 3.5.4: NetrServerAuthenticate3's opnum.
const AUTHENTICATE3: u16 = 26;
/// MS-NRPC 3.5.4: NetrLogonSamLogonEx's opnum.
const SAM_LOGON_EX: u16 = 39;
/// MS-RPCE 2.2.1.2.5 and C706 Appendix O: ept_map's opnum.
const EPT_MAP: u16 = 3;
/// C706 Appendix O: the endpoint mapper's interface E1AF8308-5D1F-11C9-91A4-08002B14A0FA version 3.0, with
/// the first three fields of its UUID little-endian.
const EPM: Syntax = Syntax {
    uuid: [
        0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11, 0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa,
    ],
    version: 3,
};

#[derive(Clone, Copy)]
struct Script {
    wrong_credential: bool,
    takes: u32,
    authenticated: u32,
    no_negotiate: bool,
    header_signing: bool,
    max_recv: u16,
    trailer: [u8; 8],
    timeout: Duration,
}

impl Default for Script {
    fn default() -> Script {
        Script {
            wrong_credential: false,
            takes: u32::MAX,
            authenticated: 0,
            no_negotiate: false,
            header_signing: true,
            max_recv: MAX_RECV,
            trailer: TRAILER,
            timeout: Duration::from_secs(30),
        }
    }
}

enum Check {
    Status(u32),
    NotAuthoritative(u32),
    Tampered,
    Close,
    Silent,
}

fn pac() -> Signed {
    let mut kdc = 16u32.to_le_bytes().to_vec();
    kdc.extend([0x22; 12]);
    pac_with(kdc)
}

/// [MS-PAC] 2.3, 2.4, 2.7 and 2.8, with the KDC signature's buffer `kdc`.
fn pac_with(kdc: Vec<u8>) -> Signed {
    let name: Vec<u8> = "alice".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut client = ((u64::from(AUTH_TIME) + 11_644_473_600) * 10_000_000)
        .to_le_bytes()
        .to_vec();
    client.extend((name.len() as u16).to_le_bytes());
    client.extend(name);
    let mut server = 16u32.to_le_bytes().to_vec();
    server.extend([0x11; 12]);
    let buffers = [(0xa_u32, client), (6, server), (7, kdc)];
    let mut bytes = (buffers.len() as u32).to_le_bytes().to_vec();
    bytes.extend(0u32.to_le_bytes());
    let mut at = 8 + 16 * buffers.len();
    let mut offsets = Vec::new();
    for (kind, buffer) in &buffers {
        at = at.next_multiple_of(8);
        offsets.push(at);
        bytes.extend(kind.to_le_bytes());
        bytes.extend((buffer.len() as u32).to_le_bytes());
        bytes.extend((at as u64).to_le_bytes());
        at += buffer.len();
    }
    for ((_, buffer), offset) in buffers.iter().zip(offsets) {
        bytes.resize(offset, 0);
        bytes.extend(buffer);
    }
    Signed::check(&bytes, "alice", AUTH_TIME).unwrap()
}

fn accept(listener: &TcpListener) -> TcpStream {
    let (stream, _) = listener.accept().unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    stream
}

/// C706 §12.6.3.1.
fn read(stream: &mut TcpStream) -> Vec<u8> {
    let mut pdu = vec![0; 16];
    stream.read_exact(&mut pdu).unwrap();
    let length = usize::from(u16::from_le_bytes([pdu[8], pdu[9]]));
    pdu.resize(length, 0);
    stream.read_exact(&mut pdu[16..]).unwrap();
    pdu
}

/// C706 §12.6.4.4 and MS-RPCE 2.2.2.11: max_xmit_frag, max_recv_frag, assoc_group_id, the secondary
/// address and the result list, and the sec_trailer and token where the bind had them.
fn bind_ack(flags: u8, max_recv: u16, auth: Option<([u8; 8], &[u8])>) -> Vec<u8> {
    let mut body = hex("d0 16");
    body.extend(max_recv.to_le_bytes());
    body.extend(hex("
        78 56 34 12 05 00 31 30 32 35 00 00 01 00 00 00
        00 00 00 00 04 5d 88 8a eb 1c c9 11 9f e8 08 00 2b 10 48 60 02 00 00 00"));
    if let Some((trailer, token)) = auth {
        body.extend(trailer);
        body.extend(token);
    }
    let mut out = vec![5, 0, pdu::BIND_ACK, flags, 0x10, 0, 0, 0];
    out.extend(((16 + body.len()) as u16).to_le_bytes());
    out.extend((auth.map_or(0, |(_, token)| token.len()) as u16).to_le_bytes());
    out.extend(1u32.to_le_bytes());
    out.extend(body);
    out
}

/// C706 §12.6.4.10.
fn response(call_id: u32, stub: &[u8]) -> Vec<u8> {
    let mut out = vec![5, 0, pdu::RESPONSE, 3, 0x10, 0, 0, 0];
    out.extend(((24 + stub.len()) as u16).to_le_bytes());
    out.extend([0, 0]);
    out.extend(call_id.to_le_bytes());
    out.extend((stub.len() as u32).to_le_bytes());
    out.extend([0, 0, 0, 0]);
    out.extend(stub);
    out
}

/// C706 §12.6.4.9: the request in full, whose stub the caller checks.
fn stub_of(request: &[u8], call_id: u32, opnum: u16) -> Vec<u8> {
    let stub = Pdu::decode(request).unwrap().body[8..].to_vec();
    let call = Call {
        call_id,
        context: 0,
        opnum,
        stub: &stub,
    };
    assert_eq!(request, pdu::request(call).unwrap());
    stub
}

/// C706 §12.6.4.9, MS-RPCE 2.2.2.11 and MS-NRPC 3.3.4.2.2.
fn unsealed(request: &[u8], call_id: u32, server: &mut Sealer, signed: bool) -> Vec<u8> {
    let decoded = Pdu::decode(request).unwrap();
    let (trailer, pad, token) = decoded.auth.expect("a sealed request");
    assert_eq!(trailer, [0x44, 6, pad as u8, 0, 1, 0, 0, 0]);
    let trailer_at = request.len() - token.len() - 8;
    let mut body = request[24..trailer_at].to_vec();
    assert_eq!(body.len() % 16, 0);
    let header = signed.then_some(Header {
        pdu: &request[..24],
        trailer,
    });
    server.unseal(token, &mut body, header).unwrap();
    body.truncate(body.len() - pad);
    // Version 5.0, a request of one fragment, little-endian ASCII, frag_length, the auth_length of an
    // NL_AUTH_SHA2_SIGNATURE (MS-NRPC 2.2.1.3.3), call_id, alloc_hint, p_cont_id 0 and the opnum.
    let mut expected = hex("05 00 00 03 10 00 00 00");
    expected.extend((request.len() as u16).to_le_bytes());
    expected.extend(56u16.to_le_bytes());
    expected.extend(call_id.to_le_bytes());
    expected.extend((body.len() as u32).to_le_bytes());
    expected.extend([0, 0]);
    expected.extend(SAM_LOGON_EX.to_le_bytes());
    assert_eq!(request[..24], expected[..]);
    body
}

/// MS-RPCE 2.2.1.2.5.
fn mapped(port: u16) -> Vec<u8> {
    ept_map_answer(&epm::tower(&NETLOGON, port, [127, 0, 0, 1]), [0; 4])
}

/// MS-NRPC 3.5.4.5.1: ValidationLevel 5 and its padding, a null ValidationInformation, `authoritative` and
/// its padding, ExtraFlags and `status`.
fn validation(status: u32, authoritative: u8) -> Vec<u8> {
    let mut stub = hex("05 00 00 00 00 00 00 00");
    stub.extend([authoritative, 0, 0, 0, 0, 0, 0, 0]);
    stub.extend(status.to_le_bytes());
    stub
}

fn dc(listener: TcpListener, script: Script, checks: Vec<Check>) -> JoinHandle<()> {
    thread::spawn(move || {
        let port = listener.local_addr().unwrap().port();
        let mut mapper = accept(&listener);
        assert_eq!(read(&mut mapper), pdu::bind(pdu::BIND, 1, 0, EPM, None).unwrap());
        mapper.write_all(&bind_ack(0x03, MAX_RECV, None)).unwrap();
        let map = pdu::request(Call {
            call_id: 2,
            context: 0,
            opnum: EPT_MAP,
            stub: &epm::map(&NETLOGON),
        })
        .unwrap();
        assert_eq!(read(&mut mapper), map);
        mapper.write_all(&response(2, &mapped(port))).unwrap();

        let mut netlogon = accept(&listener);
        assert_eq!(
            read(&mut netlogon),
            pdu::bind(pdu::BIND, 1, 0, NETLOGON, None).unwrap()
        );
        netlogon.write_all(&bind_ack(0x03, MAX_RECV, None)).unwrap();
        let stub = stub_of(&read(&mut netlogon), 2, REQ_CHALLENGE);
        let client: [u8; 8] = stub[stub.len() - 8..].try_into().unwrap();
        assert_eq!(stub, nrpc::req_challenge("\\\\DC1", "MEMBER", &client));
        let mut answer = SERVER_CHALLENGE.to_vec();
        answer.extend(0u32.to_le_bytes());
        netlogon.write_all(&response(2, &answer)).unwrap();
        let key = schannel::session_key(&NT_HASH, &client, &SERVER_CHALLENGE).unwrap();
        let stub = stub_of(&read(&mut netlogon), 3, AUTHENTICATE3);
        let credential = schannel::credential(&key, &client).unwrap();
        assert_eq!(
            stub,
            nrpc::authenticate3("\\\\DC1", "MEMBER$", "MEMBER", &credential, nrpc::MEMBER_FLAGS)
        );
        let mut proof = schannel::credential(&key, &SERVER_CHALLENGE).unwrap();
        if script.wrong_credential {
            proof[0] ^= 1;
        }
        let mut answer = proof.to_vec();
        answer.extend((nrpc::MEMBER_FLAGS & script.takes).to_le_bytes());
        answer.extend(1106u32.to_le_bytes());
        answer.extend(script.authenticated.to_le_bytes());
        netlogon.write_all(&response(3, &answer)).unwrap();
        if script.wrong_credential || script.takes != u32::MAX || script.authenticated != 0 {
            return;
        }

        let mut sealed = accept(&listener);
        let token = nrpc::negotiate("EXAMPLE", "MEMBER");
        assert_eq!(
            read(&mut sealed),
            pdu::bind(pdu::BIND, 1, 0, NETLOGON, Some((1, &token))).unwrap()
        );
        let flags = if script.header_signing { 0x07 } else { 0x03 };
        let reply = hex("01 00 00 00 00 00 00 00 00 00 6c 00");
        let auth = (!script.no_negotiate).then_some((script.trailer, &reply[..]));
        sealed.write_all(&bind_ack(flags, script.max_recv, auth)).unwrap();
        if script.no_negotiate || script.trailer != TRAILER {
            return;
        }
        let checked = pac();
        let mut server = Sealer::new(key, Role::Server);
        for (call_id, check) in (2..).zip(checks) {
            let stub = unsealed(&read(&mut sealed), call_id, &mut server, script.header_signing);
            let mut data = nrpc::verify_pac(
                checked.signature(),
                checked.kdc_signature_type(),
                checked.kdc_signature(),
            );
            server.encrypt(&mut data).unwrap();
            assert_eq!(
                stub,
                nrpc::sam_logon_generic("\\\\DC1", "MEMBER", "EXAMPLE", "Kerberos", &data)
            );
            let (status, authoritative, tampered) = match check {
                Check::Close => return,
                Check::Silent => break,
                Check::Status(status) => (status, 1, false),
                Check::NotAuthoritative(status) => (status, 0, false),
                Check::Tampered => (0, 1, true),
            };
            let mut answer = sealed_response(
                call_id,
                &validation(status, authoritative),
                &mut server,
                [0x77; 8],
                script.header_signing,
            );
            if tampered {
                answer[24] ^= 1;
            }
            sealed.write_all(&answer).unwrap();
        }
        let mut rest = Vec::new();
        sealed.read_to_end(&mut rest).unwrap();
        assert_eq!(rest, []);
    })
}

fn machine() -> Machine {
    Machine {
        domain: "EXAMPLE".to_owned(),
        computer: "MEMBER".to_owned(),
        nt_hash: NT_HASH,
    }
}

fn opened(script: Script, checks: Vec<Check>) -> Option<(Loop, JoinHandle<()>, Result<Channel, Error>)> {
    let lp = new_loop()?;
    Some(open_on(
        lp,
        &Resolver::new(Vec::new()),
        "127.0.0.1",
        script,
        checks,
    ))
}

fn open_on(
    mut lp: Loop,
    resolver: &Resolver,
    host: &str,
    script: Script,
    checks: Vec<Check>,
) -> (Loop, JoinHandle<()>, Result<Channel, Error>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = dc(listener, script, checks);
    let channel = open(&mut lp, resolver, host, port, script.timeout);
    (lp, server, channel)
}

fn open(
    lp: &mut Loop,
    resolver: &Resolver,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Channel, Error> {
    let dc = Dc {
        port,
        timeout,
        ..Dc::new(host, "DC1")
    };
    wait(lp, |lp, done| Channel::open(lp, resolver, dc, machine(), done))
}

fn nothing_more(stream: &mut TcpStream) {
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut more = [0; 1];
    let read = stream.read(&mut more);
    assert!(
        matches!(read, Ok(0))
            || read
                .as_ref()
                .is_err_and(|err| err.kind() == ErrorKind::ConnectionReset),
        "{read:?} {more:?}"
    );
}

fn finish(mut lp: Loop, server: JoinHandle<()>, channel: Option<Channel>) {
    if let Some(channel) = channel {
        channel.close(&mut lp);
    }
    turn_until(&mut lp, Duration::from_secs(60), || server.is_finished());
    if let Err(panic) = server.join() {
        resume_unwind(panic);
    }
}

fn verify(lp: &mut Loop, channel: &Channel) -> Result<bool, Error> {
    let checked = pac();
    wait(lp, |lp, done| channel.verify_pac(lp, &checked, done))
}

/// MS-NRPC 3.1.4, 3.3.4.1 and 3.3.4.2, and MS-APDS 3.2.5.5 and 3.2.5.6: the client maps Netlogon's port,
/// proves the session key of the machine's NT hash and binds Netlogon's provider with header signing. It
/// seals each check, whose data it encrypts under the session key. The DC's STATUS_SUCCESS holds the PAC, its
/// STATUS_LOGON_FAILURE does not, and any other status is an error. Three calls in a row hold each end's
/// sequence number.
#[test]
fn the_pac_check_over_a_sealed_channel() {
    let checks = vec![
        Check::Status(0),
        Check::Status(STATUS_LOGON_FAILURE),
        Check::Status(STATUS_INVALID_PARAMETER),
    ];
    let Some((mut lp, server, channel)) = opened(Script::default(), checks) else {
        return;
    };
    let channel = channel.unwrap();
    let held = verify(&mut lp, &channel);
    let refused = verify(&mut lp, &channel);
    let failed = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(held, Ok(true)), "{held:?}");
    assert!(matches!(refused, Ok(false)), "{refused:?}");
    assert!(
        matches!(failed, Err(Error::Status(STATUS_INVALID_PARAMETER))),
        "{failed:?}"
    );
}

/// MS-NRPC 3.4.5.3.2: an answer whose Authoritative is FALSE is not final, so its STATUS_SUCCESS does not
/// hold the PAC and its STATUS_LOGON_FAILURE does not refuse it. The channel takes the call after them.
#[test]
fn an_answer_that_is_not_authoritative() {
    let checks = vec![
        Check::NotAuthoritative(0),
        Check::NotAuthoritative(STATUS_LOGON_FAILURE),
        Check::Status(0),
    ];
    let Some((mut lp, server, channel)) = opened(Script::default(), checks) else {
        return;
    };
    let channel = channel.unwrap();
    let success = verify(&mut lp, &channel);
    let failure = verify(&mut lp, &channel);
    let held = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(success, Err(Error::NotAuthoritative(0))), "{success:?}");
    assert!(
        matches!(failure, Err(Error::NotAuthoritative(STATUS_LOGON_FAILURE))),
        "{failure:?}"
    );
    assert!(matches!(held, Ok(true)), "{held:?}");
}

/// MS-RPCE 2.2.2.3: a bind_ack without PFC_SUPPORT_HEADER_SIGN leaves the header out of every checksum.
#[test]
fn a_dc_that_does_not_sign_headers() {
    let script = Script {
        header_signing: false,
        ..Script::default()
    };
    let Some((mut lp, server, channel)) = opened(script, vec![Check::Status(0)]) else {
        return;
    };
    let channel = channel.unwrap();
    let held = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(held, Ok(true)), "{held:?}");
}

/// MS-NRPC 3.4.5.2.2: a server whose credential does not prove the session key fails the negotiation.
#[test]
fn a_dc_whose_credential_does_not_prove_the_key() {
    let script = Script {
        wrong_credential: true,
        ..Script::default()
    };
    let Some((lp, server, channel)) = opened(script, Vec::new()) else {
        return;
    };
    finish(lp, server, None);
    assert!(
        matches!(channel, Err(Error::Refused(why)) if why.contains("credential")),
        "{channel:?}"
    );
}

/// MS-NRPC 3.1.4.2: a server that does not take generic pass-through, which the PAC check needs, is refused.
#[test]
fn a_dc_that_does_not_take_every_option() {
    let script = Script {
        takes: !nrpc::GENERIC_PASSTHROUGH,
        ..Script::default()
    };
    let Some((lp, server, channel)) = opened(script, Vec::new()) else {
        return;
    };
    finish(lp, server, None);
    assert!(
        matches!(channel, Err(Error::Refused(why)) if why.contains("pass-through")),
        "{channel:?}"
    );
}

/// MS-NRPC 3.5.4.4.2: NetrServerAuthenticate3's status ends the negotiation.
#[test]
fn a_dc_that_refuses_the_account() {
    let script = Script {
        authenticated: STATUS_ACCESS_DENIED,
        ..Script::default()
    };
    let Some((lp, server, channel)) = opened(script, Vec::new()) else {
        return;
    };
    finish(lp, server, None);
    assert!(
        matches!(channel, Err(Error::Status(STATUS_ACCESS_DENIED))),
        "{channel:?}"
    );
}

/// MS-NRPC 3.3.4.1.3 and 3.3.4.1.4: a bind_ack without the negotiate response of Netlogon's provider is
/// refused.
#[test]
fn a_bind_without_the_negotiate_response() {
    let script = Script {
        no_negotiate: true,
        ..Script::default()
    };
    let Some((lp, server, channel)) = opened(script, Vec::new()) else {
        return;
    };
    finish(lp, server, None);
    assert!(
        matches!(channel, Err(Error::Refused(why)) if why.contains("negotiate")),
        "{channel:?}"
    );
}

#[test]
fn a_dc_that_closes_mid_call() {
    let Some((mut lp, server, channel)) = opened(Script::default(), vec![Check::Close]) else {
        return;
    };
    let channel = channel.unwrap();
    let closed = verify(&mut lp, &channel);
    let after = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(closed, Err(Error::Closed(_))), "{closed:?}");
    assert!(matches!(after, Err(Error::Ended)), "{after:?}");
}

/// MS-NRPC 3.3.4.2.4: an answer whose sealed stub changed fails its checksum, and its verdict is never read.
/// The two ends' sequence numbers no longer agree, so the channel takes no more calls.
#[test]
fn an_answer_whose_seal_does_not_check() {
    let Some((mut lp, server, channel)) = opened(Script::default(), vec![Check::Tampered]) else {
        return;
    };
    let channel = channel.unwrap();
    let tampered = verify(&mut lp, &channel);
    let after = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(after, Err(Error::Ended)), "{after:?}");
    assert!(
        matches!(
            tampered,
            Err(Error::Pdu(pdu::Error::Seal(schannel::Error::Checksum)))
        ),
        "{tampered:?}"
    );
}

#[test]
fn a_dc_that_does_not_answer() {
    let script = Script {
        timeout: Duration::from_secs(15),
        ..Script::default()
    };
    let Some((mut lp, server, channel)) = opened(script, vec![Check::Silent]) else {
        return;
    };
    let channel = channel.unwrap();
    let silent = verify(&mut lp, &channel);
    let after = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(silent, Err(Error::Timeout)), "{silent:?}");
    assert!(matches!(after, Err(Error::Ended)), "{after:?}");
}

#[test]
fn one_call_at_a_time() {
    let Some((mut lp, server, channel)) = opened(Script::default(), vec![Check::Status(0)]) else {
        return;
    };
    let channel = channel.unwrap();
    let checked = pac();
    let first: Rc<RefCell<Option<Result<bool, Error>>>> = Rc::default();
    let second: Rc<RefCell<Option<Result<bool, Error>>>> = Rc::default();
    let (put_first, put_second) = (Rc::clone(&first), Rc::clone(&second));
    channel.verify_pac(&mut lp, &checked, move |_, held| {
        *put_first.borrow_mut() = Some(held)
    });
    channel.verify_pac(&mut lp, &checked, move |_, held| {
        *put_second.borrow_mut() = Some(held)
    });
    turn_until(&mut lp, Duration::from_secs(60), || {
        first.borrow().is_some() && second.borrow().is_some()
    });
    finish(lp, server, Some(channel));
    let (first, second) = (first.take(), second.take());
    assert!(matches!(second, Some(Err(Error::Busy))), "{second:?}");
    assert!(matches!(first, Some(Ok(true))), "{first:?}");
}

/// The module doc of `client`: an opening that its timeout ends closes the connection that it was using and
/// sends nothing more on it.
#[test]
fn an_opening_that_times_out_closes_its_connection() {
    let Some(mut lp) = new_loop() else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ended, wait_for_end) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut mapper = accept(&listener);
        assert_eq!(read(&mut mapper), pdu::bind(pdu::BIND, 1, 0, EPM, None).unwrap());
        wait_for_end.recv().unwrap();
        nothing_more(&mut mapper);
    });
    let resolver = Resolver::new(Vec::new());
    let opened = open(&mut lp, &resolver, "127.0.0.1", port, Duration::from_secs(5));
    ended.send(()).unwrap();
    finish(lp, server, None);
    assert!(matches!(opened, Err(Error::Timeout)), "{opened:?}");
}

/// MS-NRPC 3.1.4.1: a DC whose answer to the bind comes after the opening's timeout gets no
/// NetrServerReqChallenge, and nothing else, on that connection.
#[test]
fn an_answer_after_the_opening_timed_out() {
    let Some(mut lp) = new_loop() else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ended, wait_for_end) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut mapper = accept(&listener);
        assert_eq!(read(&mut mapper), pdu::bind(pdu::BIND, 1, 0, EPM, None).unwrap());
        mapper.write_all(&bind_ack(0x03, MAX_RECV, None)).unwrap();
        read(&mut mapper);
        mapper.write_all(&response(2, &mapped(port))).unwrap();
        let mut netlogon = accept(&listener);
        assert_eq!(
            read(&mut netlogon),
            pdu::bind(pdu::BIND, 1, 0, NETLOGON, None).unwrap()
        );
        wait_for_end.recv().unwrap();
        let _late = netlogon.write_all(&bind_ack(0x03, MAX_RECV, None));
        nothing_more(&mut netlogon);
    });
    let resolver = Resolver::new(Vec::new());
    let opened = open(&mut lp, &resolver, "127.0.0.1", port, Duration::from_secs(5));
    ended.send(()).unwrap();
    finish(lp, server, None);
    assert!(matches!(opened, Err(Error::Timeout)), "{opened:?}");
}

/// [`Channel::open`]: the first connection goes to each address of the DC's name in its order until one takes
/// it, and the channel's other connections go to the address that took it. Nothing listens on 127.0.0.2.
#[test]
fn the_addresses_of_a_name_in_their_order() {
    let Some(lp) = new_loop() else {
        return;
    };
    let hosts = std::env::temp_dir().join(format!("truenas_netlogon-{}-hosts", std::process::id()));
    fs::write(&hosts, "127.0.0.2 dc1.example.test\n127.0.0.1 dc1.example.test\n").unwrap();
    let mut resolver = Resolver::new(Vec::new());
    resolver.set_hosts(Some(hosts.clone()));
    let opened = open_on(
        lp,
        &resolver,
        "dc1.example.test",
        Script::default(),
        vec![Check::Status(0)],
    );
    fs::remove_file(&hosts).unwrap();
    let (mut lp, server, channel) = opened;
    let channel = channel.unwrap();
    let held = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(held, Ok(true)), "{held:?}");
}

/// [`Dc::timeout`]: the DC's timeout covers the lookup of its name, so a nameserver that does not answer ends
/// the opening at the timeout and not at the lookup's own.
#[test]
fn a_lookup_that_outlasts_the_timeout() {
    let Some(mut lp) = new_loop() else {
        return;
    };
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut resolver = Resolver::new(vec![silent.local_addr().unwrap()]);
    resolver.set_timeout(Duration::from_secs(10));
    let opened = open(
        &mut lp,
        &resolver,
        "dc1.example.test",
        epm::PORT,
        Duration::from_millis(500),
    );
    drop(silent);
    assert!(matches!(opened, Err(Error::Timeout)), "{opened:?}");
}

/// [`Channel::open`]: a connection of the opening waits for one of the loop's to come free, so a loop of one
/// connection opens the channel, whose three connections each wait for the last to close.
#[test]
fn an_opening_on_a_loop_of_one_connection() {
    let mut options = Options::default();
    options.connections = 1;
    let Some(lp) = new_loop_with(&options) else {
        return;
    };
    let resolver = Resolver::new(Vec::new());
    let (mut lp, server, channel) = open_on(
        lp,
        &resolver,
        "127.0.0.1",
        Script::default(),
        vec![Check::Status(0)],
    );
    let channel = channel.unwrap();
    let held = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(matches!(held, Ok(true)), "{held:?}");
}

/// [`Channel::open`]: a connection of an opening that waits for one of the loop's to come free gives up at
/// the opening's timeout, and none is made once one frees.
#[test]
fn an_opening_that_waits_past_its_timeout() {
    let Some((mut lp, held, _holder)) = held_loop() else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let resolver = Resolver::new(Vec::new());
    let opened = open(&mut lp, &resolver, "127.0.0.1", port, Duration::from_millis(500));
    lp.close(held);
    turn_for(&mut lp, Duration::from_millis(500));
    assert!(matches!(opened, Err(Error::Timeout)), "{opened:?}");
    let dialed = listener.accept();
    assert!(
        dialed
            .as_ref()
            .is_err_and(|err| err.kind() == ErrorKind::WouldBlock),
        "{dialed:?}"
    );
}

/// C706 §12.6.2 and §12.6.4.4: the client sends no fragment longer than the max_recv_frag of the DC's
/// bind_ack. A check whose KDC signature makes it longer is refused before it is sealed, and the next check
/// follows in sequence.
#[test]
fn a_check_longer_than_the_fragment_that_the_dc_takes() {
    let script = Script {
        max_recv: 1432,
        ..Script::default()
    };
    let Some((mut lp, server, channel)) = opened(script, vec![Check::Status(0)]) else {
        return;
    };
    let channel = channel.unwrap();
    let mut kdc = 0x99_u32.to_le_bytes().to_vec();
    kdc.extend([0x33; 2000]);
    let long = pac_with(kdc);
    let refused = wait(&mut lp, |lp, done| channel.verify_pac(lp, &long, done));
    let held = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(
        matches!(refused, Err(Error::Pdu(pdu::Error::TooLong(length))) if (1433..=5840).contains(&length)),
        "{refused:?}"
    );
    assert!(matches!(held, Ok(true)), "{held:?}");
}

/// MS-RPCE 2.2.2.11 and 3.3.1.5.2.1: a bind_ack whose sec_trailer names another security provider, another
/// level or another security context than the bind's is refused.
#[test]
fn a_bind_ack_under_another_provider_level_or_context() {
    for trailer in [
        [0x09, 6, 0, 0, 1, 0, 0, 0],
        [0x44, 5, 0, 0, 1, 0, 0, 0],
        [0x44, 6, 0, 0, 2, 0, 0, 0],
    ] {
        let script = Script {
            trailer,
            ..Script::default()
        };
        let Some((lp, server, channel)) = opened(script, Vec::new()) else {
            return;
        };
        finish(lp, server, None);
        assert!(
            matches!(&channel, Err(Error::Refused(why)) if why.contains("another security provider")),
            "{trailer:?} {channel:?}"
        );
    }
}

/// [`Channel::verify_pac`]: a check whose request cannot be sealed closes the channel. The test runs again in
/// a child whose OpenSSL has the null provider alone, and which loads the default provider for the opening
/// and unloads it after.
#[test]
fn a_check_that_cannot_be_sealed() {
    if !provider::in_child("a_check_that_cannot_be_sealed") {
        return;
    }
    let default = openssl::provider::Provider::load(None, "default").unwrap();
    let Some((mut lp, server, channel)) = opened(Script::default(), Vec::new()) else {
        return;
    };
    let channel = channel.unwrap();
    drop(default);
    let failed = verify(&mut lp, &channel);
    let after = verify(&mut lp, &channel);
    finish(lp, server, Some(channel));
    assert!(
        matches!(failed, Err(Error::Seal(schannel::Error::Crypto(_)))),
        "{failed:?}"
    );
    assert!(matches!(after, Err(Error::Ended)), "{after:?}");
}
