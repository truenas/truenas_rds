// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4511.
#![cfg(feature = "client")]

use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixListener;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::OnceLock;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use truenas_ktls::Connector;
use truenas_ldap::client::{
    self, Attribute, Entry, Found, Ldap, Loop, Modification, Next, Query, Range, Resolver, Streamed, Url,
};
use truenas_ldap::sasl::{ContextFlags, GssContext, GssInitiator, GssMechanism, Protection, Step, Unwrapped};
use truenas_ldap::schema::{RootDse, Subschema};
use truenas_ldap::{Control, Error, MESSAGE_MAX, ResultCode, Scope};
use truenas_ros::net::CloseReason;
use truenas_testkit::event_loop::{new_loop, turn_until, wait};
use truenas_testkit::{hex, tls, tlv, under_memcheck};

fn expect(stream: &mut impl Read, expect: &str) {
    expect_bytes(stream, &hex(expect));
}

fn expect_bytes(stream: &mut impl Read, want: &[u8]) {
    let mut got = vec![0; want.len()];
    stream.read_exact(&mut got).unwrap();
    assert_eq!(got, want, "the request the server read");
}

fn send(stream: &mut impl Write, bytes: &str) {
    stream.write_all(&hex(bytes)).unwrap();
}

fn until_closed(stream: &mut impl Read) {
    let mut sink = [0u8; 64];
    while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
}

fn required(gate: &str) -> bool {
    std::env::var_os(gate).is_some_and(|v| v == "1")
}

fn finish(lp: &mut Loop, server: JoinHandle<()>) {
    turn_until(lp, SOON, || server.is_finished());
    server.join().unwrap();
}

fn connect(lp: &mut Loop, url: &Url, connector: Option<&Connector>) -> Ldap {
    let up: truenas_ldap::Result<Ldap> = wait(lp, |lp, done| {
        Ldap::connect(lp, &resolver(), url, connector, done);
    });
    up.unwrap()
}

fn dns(page: Found) -> Vec<String> {
    page.entries.into_iter().map(|entry| entry.dn).collect()
}

fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

fn url(addr: SocketAddr, scheme: &str) -> Url {
    format!("{scheme}://127.0.0.1:{}", addr.port()).parse().unwrap()
}

fn resolver() -> Resolver {
    Resolver::new(Vec::new())
}

fn serve(listener: TcpListener, server: impl FnOnce(TcpStream) + Send + 'static) -> JoinHandle<()> {
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        server(stream);
    })
}

const SOON: Duration = Duration::from_secs(10);

const BIND_1: &str = "30 1a 02 01 01 60 15 02 01 03 04 08 63 6e 3d 61 64 6d 69 6e 80 06 73 65 63 72 65 74";
const BIND_1_DONE: &str = "30 0c 02 01 01 61 07 0a 01 00 04 00 04 00";

fn delete(id: u8) -> String {
    format!("30 09 02 01 {id:02x} 4a 04 63 6e 3d 78")
}
fn delete_done(id: u8) -> String {
    format!("30 0c 02 01 {id:02x} 6b 07 0a 01 00 04 00 04 00")
}

/// RFC 4511 §4.3.
fn unbind(id: u8) -> String {
    format!("30 05 02 01 {id:02x} 42 00")
}

const SEARCH_4: &str = "30 25 02 01 04 63 20 04 00 0a 01 00 0a 01 00 02 01 00 02 01 00 01 01 00 \
                        87 0b 6f 62 6a 65 63 74 43 6c 61 73 73 30 00";
const ENTRY_4: &str = "30 18 02 01 04 64 13 04 04 63 6e 3d 61 30 0b 30 09 04 02 63 6e 31 03 04 01 61";
const SEARCH_4_DONE: &str = "30 0c 02 01 04 65 07 0a 01 00 04 00 04 00";

#[test]
fn operations_meet_their_own_responses() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, BIND_1);
        send(&mut s, BIND_1_DONE);
        expect(&mut s, &delete(2));
        expect(&mut s, &delete(3));
        send(&mut s, &delete_done(3));
        send(&mut s, &delete_done(2));
        expect(&mut s, SEARCH_4);
        send(&mut s, &format!("{ENTRY_4} {SEARCH_4_DONE}"));
        expect(&mut s, &unbind(5));
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let bound: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| {
        ldap.bind_simple(lp, "cn=admin", b"secret", done)
    });
    bound.unwrap();

    let order: Rc<RefCell<Vec<u8>>> = Rc::default();
    for id in [2u8, 3] {
        let order = Rc::clone(&order);
        ldap.delete(&mut lp, "cn=x", move |_, outcome| {
            outcome.unwrap();
            order.borrow_mut().push(id);
        });
    }
    turn_until(&mut lp, SOON, || order.borrow().len() == 2);
    assert_eq!(*order.borrow(), [3, 2]);

    let root = Query::new("", Scope::Base, "(objectClass=*)");
    let found: truenas_ldap::Result<_> = wait(&mut lp, |lp, done| ldap.search(lp, &root, done));
    let found = found.unwrap();
    assert_eq!(found.entries.len(), 1);
    assert_eq!(found.entries[0].dn, "cn=a");
    assert_eq!(found.entries[0].first("cn"), Some("a"));

    ldap.unbind(&mut lp);
    assert!(!ldap.is_open(&lp));
    let late: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    assert!(matches!(late, Err(Error::State(_))), "{late:?}");
    finish(&mut lp, server);
}

#[test]
fn an_operation_before_the_connection_is_up_fails() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, &delete(1));
        send(&mut s, &delete_done(1));
        until_closed(&mut s);
    });
    let up: Rc<RefCell<Option<truenas_ldap::Result<Ldap>>>> = Rc::default();
    let put = Rc::clone(&up);
    let ldap = Ldap::connect(
        &mut lp,
        &resolver(),
        &url(addr, "ldap"),
        None,
        move |_, outcome| {
            *put.borrow_mut() = Some(outcome);
        },
    );
    let early: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    assert!(matches!(early, Err(Error::State(_))), "{early:?}");
    turn_until(&mut lp, SOON, || up.borrow().is_some());
    assert_eq!(up.take().unwrap().unwrap(), ldap);
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.4.1.
#[test]
fn rfc4511_4_4_1_a_notice_of_disconnection_closes_the_connection() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, &delete(1));
        send(
            &mut s,
            "30 24 02 01 00 78 1f 0a 01 34 04 00 04 00 8a 16 \
             31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 36",
        );
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let err: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    let err = err.unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::UNAVAILABLE), "{err}");
    assert!(!ldap.is_open(&lp));
    finish(&mut lp, server);
}

/// RFC 4513 §5.1.1.
#[test]
fn ldapi_runs_over_a_unix_socket() {
    let Some(mut lp) = new_loop() else { return };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ldapi");
    let listener = UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        expect(&mut s, ANONYMOUS_1);
        send(&mut s, BIND_1_DONE);
        expect(&mut s, &delete(2));
        send(&mut s, &delete_done(2));
        until_closed(&mut s);
    });
    let encoded: String = path
        .to_str()
        .unwrap()
        .bytes()
        .map(|b| {
            if b == b'/' {
                "%2F".to_owned()
            } else {
                (b as char).to_string()
            }
        })
        .collect();
    let url: Url = format!("ldapi://{encoded}").parse().unwrap();
    let ldap = connect(&mut lp, &url, None);
    let gss: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.bind_gssapi(lp, None, done));
    assert!(matches!(gss, Err(Error::Refused(_))), "{gss:?}");
    let connector = Connector::builder().unwrap().build();
    let tls: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.start_tls(lp, &connector, done));
    assert!(matches!(tls, Err(Error::Refused(_))), "{tls:?}");
    let bound: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.bind_anonymous(lp, done));
    bound.unwrap();
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn a_refused_connect_is_reported() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    drop(listener);
    let up: truenas_ldap::Result<Ldap> = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &resolver(), &url(addr, "ldap"), None, done);
    });
    match up {
        Err(Error::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused),
        other => panic!("expected the refusal, got {other:?}"),
    }
}

struct Script {
    steps: VecDeque<(Vec<u8>, Step)>,
}

impl GssInitiator for Script {
    fn step(&mut self, token: &[u8]) -> truenas_ldap::Result<Step> {
        let (expect, step) = self.steps.pop_front().expect("a step the script holds");
        assert_eq!(token, expect, "the token given to the context");
        Ok(step)
    }

    fn flags(&self) -> ContextFlags {
        ContextFlags::INTEG | ContextFlags::MUTUAL
    }

    fn into_context(self: Box<Self>) -> truenas_ldap::Result<Box<dyn GssContext>> {
        Ok(Box::new(Marked))
    }
}

struct Marked;

impl GssContext for Marked {
    fn wrap(&mut self, confidential: bool, message: &[u8]) -> truenas_ldap::Result<(Vec<u8>, bool)> {
        let mut token = vec![u8::from(confidential)];
        token.extend_from_slice(message);
        Ok((token, confidential))
    }

    fn unwrap(&mut self, token: &[u8]) -> truenas_ldap::Result<Unwrapped> {
        Ok(Unwrapped {
            message: token[1..].to_vec(),
            confidential: token[0] == 1,
            qop: 0,
        })
    }

    fn wrap_size_limit(&self, _: bool, token: u32) -> truenas_ldap::Result<u32> {
        Ok(token - 1)
    }
}

fn layer_bind(lp: &mut Loop, ldap: Ldap) {
    let initiator = Box::new(Script {
        steps: VecDeque::from([
            (vec![], Step::Continue { token: vec![0xa0] }),
            (vec![0xa1], Step::Complete { token: vec![] }),
        ]),
    });
    let bound: truenas_ldap::Result<client::Done> = wait(lp, |lp, done| {
        ldap.run(
            lp,
            |c| c.bind_gss(GssMechanism::Spnego, initiator, Protection::Integrity, ""),
            done,
        );
    });
    assert_eq!(bound.unwrap().response.result().code, ResultCode::SUCCESS);
    assert_eq!(ldap.protection(lp), Protection::Integrity);
}

fn serve_layer_bind(s: &mut TcpStream) {
    expect(
        s,
        "30 1b 02 01 01 60 16 02 01 03 04 00 a3 0f 04 0a 47 53 53 2d 53 50 4e 45 47 4f 04 01 a0",
    );
    send(s, "30 0f 02 01 01 61 0a 0a 01 00 04 00 04 00 87 01 a1");
}

/// RFC 4422 §3.7.
#[test]
fn rfc4422_3_7_a_layer_frames_what_follows_the_bind() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        serve_layer_bind(&mut s);
        expect(&mut s, "00 00 00 0c 00 30 09 02 01 02 4a 04 63 6e 3d 78");
        send(
            &mut s,
            "00 00 00 09 00 30 0c 02 01 02 6b 07 0a 00 00 00 07 00 01 00 04 00 04 00",
        );
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    layer_bind(&mut lp, ldap);
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn a_panicking_callback_leaves_the_rest_to_run() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        serve_layer_bind(&mut s);
        expect(&mut s, "00 00 00 0c 00 30 09 02 01 02 4a 04 63 6e 3d 78");
        expect(&mut s, "00 00 00 0c 00 30 09 02 01 03 4a 04 63 6e 3d 78");
        send(
            &mut s,
            &format!("00 00 00 1d 00 {} {}", delete_done(2), delete_done(3)),
        );
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    layer_bind(&mut lp, ldap);
    ldap.delete(&mut lp, "cn=x", |_, _| panic!("the first callback"));
    let second: Rc<RefCell<Option<truenas_ldap::Result<()>>>> = Rc::default();
    let put = Rc::clone(&second);
    ldap.delete(&mut lp, "cn=x", move |_, outcome| {
        *put.borrow_mut() = Some(outcome)
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut panicked = false;
    while second.borrow().is_none() {
        assert!(Instant::now() < deadline, "the second delete did not answer");
        if catch_unwind(AssertUnwindSafe(|| lp.turn(Some(Duration::from_millis(50))))).is_err() {
            panicked = true;
        }
    }
    assert!(panicked, "the first callback's panic did not reach the host");
    second.take().unwrap().unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn a_failed_first_gss_step_sends_nothing() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, &delete(1));
        send(&mut s, &delete_done(1));
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let dir = tempfile::tempdir().unwrap();
    let ccache = format!("FILE:{}", dir.path().join("none").display());
    let bound: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.bind_gssapi(lp, Some(&ccache), done));
    assert!(matches!(bound, Err(Error::Gss(_))), "{bound:?}");
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.14.2.
#[test]
fn rfc4511_4_14_2_a_refused_start_tls_leaves_the_connection_as_it_was() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, START_TLS_1);
        send(&mut s, "30 0c 02 01 01 78 07 0a 01 34 04 00 04 00");
        expect(&mut s, &delete(2));
        send(&mut s, &delete_done(2));
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let connector = Connector::builder().unwrap().accept_any_certificate().build();
    let tls: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.start_tls(lp, &connector, done));
    let err = tls.unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::UNAVAILABLE), "{err}");
    assert!(!ldap.is_tls(&lp));
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.14.1.
const START_TLS_1: &str = "30 1d 02 01 01 77 18 80 16 \
                           31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 37";
const START_TLS_1_DONE: &str = "30 24 02 01 01 78 1f 0a 01 00 04 00 04 00 8a 16 \
                                31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 37";

struct Pki {
    ca: X509,
    ca_key: PKey<Private>,
    cert: X509,
    key: PKey<Private>,
}

fn pki() -> Pki {
    let (ca, ca_key) = tls::authority("authority");
    let (cert, key) = tls::issued(&ca, &ca_key, "server.example", &["127.0.0.1"], &[]);
    Pki {
        ca,
        ca_key,
        cert,
        key,
    }
}

impl Pki {
    fn server(&self) -> SslAcceptor {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        builder.set_certificate(&self.cert).unwrap();
        builder.set_private_key(&self.key).unwrap();
        builder.build()
    }

    fn server_requiring_clients(&self) -> SslAcceptor {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        builder.set_certificate(&self.cert).unwrap();
        builder.set_private_key(&self.key).unwrap();
        builder.cert_store_mut().add_cert(self.ca.clone()).unwrap();
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        builder.build()
    }

    fn client(&self) -> (X509, PKey<Private>) {
        tls::issued(&self.ca, &self.ca_key, "client.example", &[], &[])
    }

    fn ca_file(&self, dir: &Path) -> PathBuf {
        let ca_file = dir.join("authority.pem");
        std::fs::write(&ca_file, self.ca.to_pem().unwrap()).unwrap();
        ca_file
    }

    fn connector(&self, dir: &Path) -> Connector {
        Connector::builder()
            .unwrap()
            .ca_file(self.ca_file(dir))
            .unwrap()
            .build()
    }
}

fn ktls() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    let engaged = *PROBE.get_or_init(|| {
        let pki = pki();
        let acceptor = pki.server();
        let (listener, addr) = listen();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            if let Ok(mut tls) = acceptor.accept(stream) {
                until_closed(&mut tls);
            }
        });
        let stream = TcpStream::connect(addr).unwrap();
        let connector = Connector::builder().unwrap().accept_any_certificate().build();
        let result = connector.connect(std::os::fd::AsFd::as_fd(&stream), "127.0.0.1");
        drop(stream);
        server.join().unwrap();
        match result {
            Ok(_) => true,
            Err(truenas_ktls::Error::NotEngaged { .. }) => false,
            Err(err) => panic!("the kernel TLS probe: {err}"),
        }
    });
    if !engaged {
        assert!(
            !required("TRUENAS_LDAP_REQUIRE_KTLS"),
            "kernel TLS does not engage on this host"
        );
        truenas_testkit::skipped("kernel TLS does not engage on this host");
    }
    engaged
}

/// RFC 5929 §4.1.
#[test]
fn ldaps_connects_under_kernel_tls() {
    let Some(mut lp) = new_loop() else { return };
    if !ktls() {
        return;
    }
    let pki = pki();
    let dir = tempfile::tempdir().unwrap();
    let acceptor = pki.server();
    let (listener, addr) = listen();
    let server = serve(listener, move |s| {
        let mut tls = acceptor.accept(s).unwrap();
        expect(&mut tls, &delete(1));
        send(&mut tls, &delete_done(1));
        until_closed(&mut tls);
    });
    let ldap = connect(&mut lp, &url(addr, "ldaps"), Some(&pki.connector(dir.path())));
    assert!(ldap.is_tls(&lp));
    let mut binding = b"tls-server-end-point:".to_vec();
    binding.extend(openssl::sha::sha256(&pki.cert.to_der().unwrap()));
    assert_eq!(ldap.channel_binding(&lp), Some(binding));
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn ldaps_refuses_a_server_it_does_not_trust() {
    let Some(mut lp) = new_loop() else { return };
    if !ktls() {
        return;
    }
    let pki = pki();
    let acceptor = pki.server();
    let (listener, addr) = listen();
    let server = serve(listener, move |s| {
        if let Ok(mut tls) = acceptor.accept(s) {
            until_closed(&mut tls);
        }
    });
    let connector = Connector::builder().unwrap().build();
    let up: truenas_ldap::Result<Ldap> = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &resolver(), &url(addr, "ldaps"), Some(&connector), done);
    });
    match up {
        Err(Error::Tls(truenas_ktls::Error::Certificate(_))) => {}
        other => panic!("expected the certificate refused, got {other:?}"),
    }
    finish(&mut lp, server);
}

/// RFC 4511 §4.14 and RFC 4513 §3.1.
#[test]
fn rfc4513_3_1_start_tls_moves_the_connection_under_kernel_tls() {
    let Some(mut lp) = new_loop() else { return };
    if !ktls() {
        return;
    }
    let pki = pki();
    let dir = tempfile::tempdir().unwrap();
    let acceptor = pki.server();
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        expect(&mut s, START_TLS_1);
        send(&mut s, START_TLS_1_DONE);
        let mut tls = acceptor.accept(s).unwrap();
        expect(&mut tls, &delete(2));
        send(&mut tls, &delete_done(2));
        until_closed(&mut tls);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let connector = pki.connector(dir.path());
    let tls: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.start_tls(lp, &connector, done));
    tls.unwrap();
    assert!(ldap.is_tls(&lp));
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.1.1.
fn message(id: u8, op: &[u8], controls: &[Vec<u8>]) -> Vec<u8> {
    let mut body = [tlv(0x02, &[id]), op.to_vec()].concat();
    if !controls.is_empty() {
        body.extend(tlv(0xa0, &controls.concat()));
    }
    tlv(0x30, &body)
}

/// RFC 4511 §4.1.9.
fn ldap_result(tag: u8, code: u8) -> Vec<u8> {
    tlv(
        tag,
        &[tlv(0x0a, &[code]), tlv(0x04, b""), tlv(0x04, b"")].concat(),
    )
}

/// RFC 4511 §4.5.1, with the filter `(objectClass=*)`.
fn search_of(base: &str, scope: u8, attributes: &[&str]) -> Vec<u8> {
    search_filtered(base, scope, &tlv(0x87, b"objectClass"), attributes)
}

/// RFC 4511 §4.5.1.
fn search_filtered(base: &str, scope: u8, filter: &[u8], attributes: &[&str]) -> Vec<u8> {
    let attributes: Vec<u8> = attributes
        .iter()
        .flat_map(|name| tlv(0x04, name.as_bytes()))
        .collect();
    let request = [
        tlv(0x04, base.as_bytes()),
        tlv(0x0a, &[scope]),
        tlv(0x0a, &[0]),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x01, &[0]),
        filter.to_vec(),
        tlv(0x30, &attributes),
    ];
    tlv(0x63, &request.concat())
}

/// RFC 4511 §4.1.7.
fn attribute_of(name: &str, values: &[&str]) -> Vec<u8> {
    let set: Vec<u8> = values
        .iter()
        .flat_map(|value| tlv(0x04, value.as_bytes()))
        .collect();
    tlv(0x30, &[tlv(0x04, name.as_bytes()), tlv(0x31, &set)].concat())
}

/// RFC 4511 §4.5.2.
fn entry_of(dn: &str, attributes: &[(&str, Vec<&str>)]) -> Vec<u8> {
    let list: Vec<u8> = attributes
        .iter()
        .flat_map(|(name, values)| attribute_of(name, values))
        .collect();
    tlv(0x64, &[tlv(0x04, dn.as_bytes()), tlv(0x30, &list)].concat())
}

/// RFC 4511 §4.5.3.
fn reference_of(uris: &[&str]) -> Vec<u8> {
    let list: Vec<u8> = uris.iter().flat_map(|uri| tlv(0x04, uri.as_bytes())).collect();
    tlv(0x73, &list)
}

/// RFC 2696 §2.
fn paged(critical: bool, size: u8, cookie: &[u8]) -> Vec<u8> {
    let value = tlv(0x30, &[tlv(0x02, &[size]), tlv(0x04, cookie)].concat());
    let critical = if critical { tlv(0x01, &[0xff]) } else { Vec::new() };
    tlv(
        0x30,
        &[tlv(0x04, b"1.2.840.113556.1.4.319"), critical, tlv(0x04, &value)].concat(),
    )
}

fn strings(values: Vec<Vec<u8>>) -> Vec<String> {
    values
        .into_iter()
        .map(|value| String::from_utf8(value).unwrap())
        .collect()
}

/// RFC 4513 §5.1.1.
const ANONYMOUS_1: &str = "30 0c 02 01 01 60 07 02 01 03 04 00 80 00";

/// RFC 4513 §5.2.3.
const EXTERNAL_1: &str = "30 18 02 01 01 60 13 02 01 03 04 00 a3 0c 04 08 45 58 54 45 52 4e 41 4c 04 00";

#[test]
fn a_refusal_keeps_the_connection_and_a_lost_one_stays_lost() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let bind = |id| {
            let request = [tlv(0x02, &[3]), tlv(0x04, b"cn=admin"), tlv(0x80, b"secret")];
            message(id, &tlv(0x60, &request.concat()), &[])
        };
        expect_bytes(&mut s, &bind(1));
        s.write_all(&message(1, &ldap_result(0x61, 49), &[])).unwrap();
        expect_bytes(&mut s, &bind(2));
        s.write_all(&message(2, &ldap_result(0x61, 0), &[])).unwrap();
        expect_bytes(&mut s, &message(3, &search_of("dc=gone", 0, &[]), &[]));
        s.write_all(&message(3, &ldap_result(0x65, 32), &[])).unwrap();
        expect(&mut s, &delete(4));
        send(&mut s, &delete_done(4));
        expect_bytes(&mut s, &message(5, &search_of("dc=gone", 0, &[]), &[]));
        expect_bytes(&mut s, &message(6, &search_of("dc=gone", 0, &[]), &[]));
        drop(s);
        listener
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let refused: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| {
        ldap.bind_simple(lp, "cn=admin", b"secret", done)
    });
    let err = refused.unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::INVALID_CREDENTIALS), "{err}");
    let bound: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| {
        ldap.bind_simple(lp, "cn=admin", b"secret", done)
    });
    bound.unwrap();
    let query = Query::new("dc=gone", Scope::Base, "(objectClass=*)");
    let missing: truenas_ldap::Result<_> = wait(&mut lp, |lp, done| ldap.search(lp, &query, done));
    let err = missing.unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_OBJECT), "{err}");
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    let lost: Rc<RefCell<Vec<Error>>> = Rc::default();
    for _ in 0..2 {
        let lost = Rc::clone(&lost);
        ldap.search(&mut lp, &query, move |_, found| {
            lost.borrow_mut().push(found.unwrap_err())
        });
    }
    turn_until(&mut lp, SOON, || lost.borrow().len() == 2);
    for err in lost.borrow().iter() {
        assert!(matches!(err, Error::Closed(_) | Error::Io(_)), "{err}");
    }
    let late: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    assert!(matches!(late, Err(Error::State(_))), "{late:?}");
    let listener = server.join().unwrap();
    listener.set_nonblocking(true).unwrap();
    let again = listener.accept().map(|_| ());
    assert_eq!(
        again.unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "the connection was made again"
    );
}

#[test]
fn a_wait_past_the_timeout_ends_the_connection() {
    let Some(mut lp) = new_loop() else { return };
    let (_silent, addr) = listen();
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    assert!(matches!(
        ldap.set_timeout(&mut lp, Some(Duration::ZERO)),
        Err(Error::Refused(_))
    ));
    ldap.set_timeout(&mut lp, Some(Duration::from_millis(200)))
        .unwrap();
    let start = Instant::now();
    let timed_out: Rc<RefCell<Vec<truenas_ldap::Result<()>>>> = Rc::default();
    for _ in 0..2 {
        let timed_out = Rc::clone(&timed_out);
        ldap.delete(&mut lp, "cn=x", move |_, outcome| {
            timed_out.borrow_mut().push(outcome)
        });
    }
    turn_until(&mut lp, SOON, || timed_out.borrow().len() == 2);
    for outcome in timed_out.take() {
        match outcome {
            Err(Error::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::TimedOut),
            other => panic!("expected a timeout, got {other:?}"),
        }
    }
    let waited = start.elapsed();
    assert!(
        waited >= Duration::from_millis(200) && waited < Duration::from_secs(10),
        "{waited:?}"
    );
    let late: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    assert!(matches!(late, Err(Error::State(_))), "{late:?}");
}

/// RFC 2696 §2 and §3.
#[test]
fn rfc2696_pages_follow_the_cookie() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        let page =
            |id, size, cookie: &[u8]| message(id, &search_of("dc=x", 2, &[]), &[paged(true, size, cookie)]);
        let done = |id, cookie: &[u8]| message(id, &ldap_result(0x65, 0), &[paged(false, 0, cookie)]);
        let entry = |id, dn| message(id, &entry_of(dn, &[]), &[]);
        expect_bytes(&mut s, &page(1, 2, b""));
        let answer = [entry(1, "cn=a"), entry(1, "cn=b"), done(1, b"c1")];
        s.write_all(&answer.concat()).unwrap();
        expect_bytes(&mut s, &page(2, 2, b"c1"));
        s.write_all(&[entry(2, "cn=c"), done(2, b"")].concat()).unwrap();
        expect_bytes(&mut s, &page(3, 2, b""));
        s.write_all(&[entry(3, "cn=d"), done(3, b"c2")].concat()).unwrap();
        expect_bytes(&mut s, &page(4, 0, b"c2"));
        s.write_all(&done(4, b"")).unwrap();
        expect_bytes(&mut s, &page(5, 2, b""));
        s.write_all(&done(5, b"c3")).unwrap();
        expect_bytes(&mut s, &page(6, 2, b"c3"));
        s.write_all(&done(6, b"c3")).unwrap();
        expect_bytes(&mut s, &page(7, 2, b""));
        s.write_all(&done(7, b"")).unwrap();
        expect_bytes(&mut s, &page(8, 2, b""));
        s.write_all(&[entry(8, "cn=e"), done(8, b"")].concat()).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "asked after the last page: {rest:02x?}");
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let pages: Rc<RefCell<Vec<Vec<String>>>> = Rc::default();
    let walk = |lp: &mut Loop, stop: bool| -> truenas_ldap::Result<()> {
        pages.borrow_mut().clear();
        let seen = Rc::clone(&pages);
        wait(lp, |lp, done| {
            ldap.pages(
                lp,
                &query,
                2,
                move |lp, page, next| {
                    seen.borrow_mut().push(dns(page));
                    if stop { next.stop(lp) } else { next.more(lp) }
                },
                done,
            );
        })
    };
    walk(&mut lp, false).unwrap();
    assert_eq!(*pages.borrow(), [vec!["cn=a", "cn=b"], vec!["cn=c"]]);
    walk(&mut lp, true).unwrap();
    assert_eq!(*pages.borrow(), [vec!["cn=d"]]);
    let err = walk(&mut lp, false).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err}");
    assert_eq!(*pages.borrow(), [Vec::<String>::new()]);
    walk(&mut lp, false).unwrap();
    assert!(pages.borrow().is_empty(), "{:?}", pages.borrow());
    walk(&mut lp, true).unwrap();
    assert_eq!(*pages.borrow(), [vec!["cn=e"]]);
    let none: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| {
        ldap.pages(lp, &query, 0, |lp, _, next| next.more(lp), done);
    });
    assert!(matches!(none, Err(Error::Refused(_))), "{none:?}");
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 2696 §3, which has a server ignore the control of a search whose size limit is no more than a page,
/// so that an answer without the control is the walk's one page. Without a size limit the control must come
/// back.
#[test]
fn rfc2696_3_a_size_limit_within_a_page_may_be_answered_unpaged() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        let request = [
            tlv(0x04, b"dc=x"),
            tlv(0x0a, &[2]),
            tlv(0x0a, &[0]),
            // sizeLimit
            tlv(0x02, &[2]),
            tlv(0x02, &[0]),
            tlv(0x01, &[0]),
            tlv(0x87, b"objectClass"),
            tlv(0x30, b""),
        ];
        expect_bytes(
            &mut s,
            &message(1, &tlv(0x63, &request.concat()), &[paged(true, 2, b"")]),
        );
        let answer = [
            message(1, &entry_of("cn=a", &[]), &[]),
            message(1, &entry_of("cn=b", &[]), &[]),
            message(1, &ldap_result(0x65, 0), &[]),
        ];
        s.write_all(&answer.concat()).unwrap();
        expect_bytes(
            &mut s,
            &message(2, &search_of("dc=x", 2, &[]), &[paged(true, 2, b"")]),
        );
        s.write_all(&message(2, &ldap_result(0x65, 0), &[])).unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "asked after the one page: {rest:02x?}");
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let pages: Rc<RefCell<Vec<Vec<String>>>> = Rc::default();
    let walk = |lp: &mut Loop, size_limit: u32| -> truenas_ldap::Result<()> {
        let query = Query {
            size_limit,
            ..Query::new("dc=x", Scope::Subtree, "(objectClass=*)")
        };
        let seen = Rc::clone(&pages);
        wait(lp, |lp, done| {
            ldap.pages(
                lp,
                &query,
                2,
                move |lp, page, next| {
                    seen.borrow_mut().push(dns(page));
                    next.more(lp);
                },
                done,
            );
        })
    };
    walk(&mut lp, 2).unwrap();
    assert_eq!(*pages.borrow(), [vec!["cn=a", "cn=b"]]);
    let err = walk(&mut lp, 0).unwrap_err();
    assert!(matches!(err, Error::Malformed(_)), "{err}");
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// The DNs of a page's entries and the URIs of its continuation references.
type Page = (Vec<String>, Vec<Vec<String>>);

/// RFC 4511 §4.5.3, a continuation reference reaches the caller with its URIs, so a read that meets one does
/// not pass as whole, and a last page that holds a reference alone is still given to the walk.
#[test]
fn rfc4511_4_5_3_continuation_references_reach_the_caller() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &message(1, &search_of("dc=x", 2, &[]), &[]));
        let answer = [
            message(1, &entry_of("cn=a,dc=x", &[]), &[]),
            message(
                1,
                &reference_of(&[
                    "ldap://b.example.test/ou=b,dc=x",
                    "ldap://c.example.test/ou=b,dc=x",
                ]),
                &[],
            ),
            message(1, &reference_of(&["ldap://d.example.test/ou=d,dc=x"]), &[]),
            message(1, &ldap_result(0x65, 0), &[]),
        ];
        s.write_all(&answer.concat()).unwrap();
        let page = |id, cookie: &[u8]| message(id, &search_of("dc=x", 2, &[]), &[paged(true, 2, cookie)]);
        let done = |id, cookie: &[u8]| message(id, &ldap_result(0x65, 0), &[paged(false, 0, cookie)]);
        expect_bytes(&mut s, &page(2, b""));
        s.write_all(&[message(2, &entry_of("cn=a,dc=x", &[]), &[]), done(2, b"c1")].concat())
            .unwrap();
        expect_bytes(&mut s, &page(3, b"c1"));
        let last = message(3, &reference_of(&["ldap://b.example.test/ou=b,dc=x"]), &[]);
        s.write_all(&[last, done(3, b"")].concat()).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let found: truenas_ldap::Result<Found> = wait(&mut lp, |lp, done| ldap.search(lp, &query, done));
    let found = found.unwrap();
    assert_eq!(dns(found.clone()), ["cn=a,dc=x"]);
    let uris = |uris: &[&str]| uris.iter().map(|uri| (*uri).to_owned()).collect::<Vec<String>>();
    assert_eq!(
        found.references,
        [
            uris(&[
                "ldap://b.example.test/ou=b,dc=x",
                "ldap://c.example.test/ou=b,dc=x"
            ]),
            uris(&["ldap://d.example.test/ou=d,dc=x"]),
        ]
    );
    let pages: Rc<RefCell<Vec<Page>>> = Rc::default();
    let seen = Rc::clone(&pages);
    let walked: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| {
        ldap.pages(
            lp,
            &query,
            2,
            move |lp, page, next| {
                let references = page.references.clone();
                seen.borrow_mut().push((dns(page), references));
                next.more(lp);
            },
            done,
        );
    });
    walked.unwrap();
    assert_eq!(
        *pages.borrow(),
        [
            (uris(&["cn=a,dc=x"]), Vec::new()),
            (Vec::new(), vec![uris(&["ldap://b.example.test/ou=b,dc=x"])]),
        ]
    );
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn a_walk_waits_for_its_page_to_be_handed_back() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let (quiet, heard) = std::sync::mpsc::channel();
    let server = serve(listener, move |mut s| {
        let page = |id, cookie: &[u8]| message(id, &search_of("dc=x", 2, &[]), &[paged(true, 1, cookie)]);
        let done = |id, cookie: &[u8]| message(id, &ldap_result(0x65, 0), &[paged(false, 0, cookie)]);
        let entry = |id, dn| message(id, &entry_of(dn, &[]), &[]);
        expect_bytes(&mut s, &page(1, b""));
        s.write_all(&[entry(1, "cn=a"), done(1, b"c1")].concat()).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let early = s.peek(&mut [0; 1]);
        assert!(
            early.is_err(),
            "the next page was asked for before the last was handed back"
        );
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        quiet.send(()).unwrap();
        expect_bytes(&mut s, &page(2, b"c1"));
        s.write_all(&[entry(2, "cn=b"), done(2, b"")].concat()).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let held: Rc<RefCell<Option<Next>>> = Rc::default();
    let seen: Rc<RefCell<Vec<Vec<String>>>> = Rc::default();
    let ended: Rc<RefCell<Option<truenas_ldap::Result<()>>>> = Rc::default();
    let (hold, see, end) = (Rc::clone(&held), Rc::clone(&seen), Rc::clone(&ended));
    ldap.pages(
        &mut lp,
        &query,
        1,
        move |_, page, next| {
            see.borrow_mut().push(dns(page));
            *hold.borrow_mut() = Some(next);
        },
        move |_, walked| *end.borrow_mut() = Some(walked),
    );
    turn_until(&mut lp, SOON, || held.borrow().is_some());
    turn_until(&mut lp, SOON, || heard.try_recv().is_ok());
    held.take().unwrap().more(&mut lp);
    turn_until(&mut lp, SOON, || held.borrow().is_some());
    assert_eq!(*seen.borrow(), [vec!["cn=a"], vec!["cn=b"]]);
    for _ in 0..5 {
        lp.turn(Some(Duration::from_millis(20))).unwrap();
    }
    assert!(
        ended.borrow().is_none(),
        "the walk ended before its last page was handed back"
    );
    held.take().unwrap().more(&mut lp);
    turn_until(&mut lp, SOON, || ended.borrow().is_some());
    ended.take().unwrap().unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// [`Ldap::pages`]: neither `page` nor `done` runs inside [`Next::more`] or [`Next::stop`], so a callback
/// that holds a borrow across either call on the last page does not meet the borrow that `done` takes, and
/// `done` runs once.
#[test]
fn a_walk_ends_after_the_call_that_ends_it_returns() {
    #[derive(Default)]
    struct Walked {
        pages: Vec<Vec<String>>,
        ended: Vec<truenas_ldap::Result<()>>,
    }
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        let page = |id| message(id, &search_of("dc=x", 2, &[]), &[paged(true, 2, b"")]);
        let done = |id| message(id, &ldap_result(0x65, 0), &[paged(false, 0, b"")]);
        for id in [1, 2] {
            expect_bytes(&mut s, &page(id));
            s.write_all(&[message(id, &entry_of("cn=a", &[]), &[]), done(id)].concat())
                .unwrap();
        }
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let walks = [false, true].map(|stop| {
        let walk: Rc<RefCell<Walked>> = Rc::default();
        let (seen, ended) = (Rc::clone(&walk), Rc::clone(&walk));
        ldap.pages(
            &mut lp,
            &query,
            2,
            move |lp, page, next| {
                let mut walk = seen.borrow_mut();
                walk.pages.push(dns(page));
                if stop { next.stop(lp) } else { next.more(lp) }
            },
            move |_, walked| ended.borrow_mut().ended.push(walked),
        );
        turn_until(&mut lp, SOON, || !walk.borrow().ended.is_empty());
        walk
    });
    ldap.close(&mut lp);
    finish(&mut lp, server);
    for walk in walks {
        let walk = walk.borrow();
        assert_eq!(walk.pages, [vec!["cn=a"]]);
        assert!(matches!(walk.ended.as_slice(), [Ok(())]), "{:?}", walk.ended);
    }
}

/// X.690 §8.1.3.5.
fn long(tag: u8, value: &[u8]) -> Vec<u8> {
    let length = u32::try_from(value.len()).unwrap().to_be_bytes();
    [&[tag, 0x84][..], &length, value].concat()
}

/// X.690 §8.1.3.4 and §8.1.3.5, a length in the short form or in the long form of as few bytes as it takes.
fn element(tag: u8, value: &[u8]) -> Vec<u8> {
    if value.len() < 0x80 {
        return tlv(tag, value);
    }
    let length = value.len().to_be_bytes();
    let skip = length.iter().take_while(|byte| **byte == 0).count();
    let form = 0x80 | u8::try_from(length.len() - skip).unwrap();
    [&[tag, form][..], &length[skip..], value].concat()
}

/// RFC 4511 §4.6, the ModifyRequest of message `id` that replaces `jpegPhoto` of `cn=x` with `value`.
fn photo(id: u8, value: &[u8]) -> Vec<u8> {
    let modification = element(
        0x30,
        &[tlv(0x04, b"jpegPhoto"), element(0x31, &element(0x04, value))].concat(),
    );
    let change = element(0x30, &[tlv(0x0a, &[2]), modification].concat());
    let request = element(0x66, &[tlv(0x04, b"cn=x"), element(0x30, &change)].concat());
    element(0x30, &[tlv(0x02, &[id]), request].concat())
}

fn small_backlog() -> Option<Loop> {
    let mut config = client::config(&client::Options::default());
    config.max_send_backlog = 64 << 10;
    truenas_testkit::event_loop::new_loop_configured(config)
}

fn modify_photo(lp: &mut Loop, ldap: Ldap, value: Vec<u8>) -> Rc<RefCell<Option<truenas_ldap::Result<()>>>> {
    let slot: Rc<RefCell<Option<truenas_ldap::Result<()>>>> = Rc::default();
    let put = Rc::clone(&slot);
    let photo = Modification::Replace(Attribute {
        name: "jpegPhoto".into(),
        values: vec![value],
    });
    ldap.modify(lp, "cn=x", &[photo], move |_, outcome| {
        *put.borrow_mut() = Some(outcome);
    });
    slot
}

/// RFC 4511 §4.6: a request larger than the loop's send backlog goes out whole once the backlog has room, and
/// an operation sent before it is answered as its response says.
#[test]
fn a_request_past_the_send_backlog_goes_out_whole() {
    let Some(mut lp) = small_backlog() else { return };
    let value = vec![b'v'; 4 * lp.config().max_send_backlog];
    let (listener, addr) = listen();
    let modify = photo(2, &value);
    let server = serve(listener, move |mut s| {
        expect(&mut s, &delete(1));
        expect_bytes(&mut s, &modify);
        send(&mut s, &delete_done(1));
        s.write_all(&message(2, &ldap_result(0x67, 0), &[])).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let deleted: Rc<RefCell<Option<truenas_ldap::Result<()>>>> = Rc::default();
    let put = Rc::clone(&deleted);
    ldap.delete(&mut lp, "cn=x", move |_, outcome| {
        *put.borrow_mut() = Some(outcome)
    });
    let modified = modify_photo(&mut lp, ldap, value);
    turn_until(&mut lp, SOON, || {
        deleted.borrow().is_some() && modified.borrow().is_some()
    });
    deleted.take().unwrap().unwrap();
    modified.take().unwrap().unwrap();
    assert!(ldap.is_open(&lp));
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.3: an unbind after a request larger than the loop's send backlog goes out after it, and the
/// connection closes once both are out.
#[test]
fn an_unbind_waits_for_a_request_past_the_send_backlog() {
    let Some(mut lp) = small_backlog() else { return };
    let value = vec![b'v'; 4 * lp.config().max_send_backlog];
    let (listener, addr) = listen();
    let modify = photo(1, &value);
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &modify);
        expect(&mut s, &unbind(2));
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let modified = modify_photo(&mut lp, ldap, value);
    ldap.unbind(&mut lp);
    turn_until(&mut lp, SOON, || modified.borrow().is_some());
    let modified = modified.take().unwrap();
    assert!(matches!(modified, Err(Error::Closed(_))), "{modified:?}");
    finish(&mut lp, server);
}

#[test]
fn a_message_past_16_mib_is_taken() {
    if under_memcheck() {
        return truenas_testkit::skipped("under memcheck");
    }
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let value = vec![b'm'; 17 << 20];
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &message(1, &search_of("dc=x", 0, &[]), &[]));
        let attribute = long(
            0x30,
            &[tlv(0x04, b"member"), long(0x31, &long(0x04, &value))].concat(),
        );
        let entry = long(0x64, &[tlv(0x04, b"dc=x"), long(0x30, &attribute)].concat());
        let first = long(0x30, &[tlv(0x02, &[1]), entry].concat());
        s.write_all(&first).unwrap();
        s.write_all(&message(1, &ldap_result(0x65, 0), &[])).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let query = Query::new("dc=x", Scope::Base, "(objectClass=*)");
    let found = wait(&mut lp, |lp, done| ldap.search(lp, &query, done)).unwrap();
    let values = &found.entries[0].get("member").unwrap().values;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].len(), 17 << 20);
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn a_message_past_the_bound_is_refused() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &message(1, &search_of("dc=x", 0, &[]), &[]));
        let length = u32::try_from(MESSAGE_MAX - 5).unwrap().to_be_bytes();
        s.write_all(&[&[0x30, 0x84][..], &length].concat()).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let query = Query::new("dc=x", Scope::Base, "(objectClass=*)");
    let err = wait(&mut lp, |lp, done| ldap.search(lp, &query, done)).unwrap_err();
    assert!(matches!(err, Error::Closed(CloseReason::TooLarge)), "{err}");
    finish(&mut lp, server);
}

type Part = (Vec<&'static str>, Option<Vec<(&'static str, Vec<&'static str>)>>);

fn parts(parts: Vec<Part>) -> (Url, JoinHandle<()>) {
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        for (id, (asked, attributes)) in (1..).zip(parts) {
            expect_bytes(&mut s, &message(id, &search_of("dc=x", 0, &asked), &[]));
            if let Some(attributes) = attributes {
                s.write_all(&message(id, &entry_of("dc=x", &attributes), &[]))
                    .unwrap();
            }
            s.write_all(&message(id, &ldap_result(0x65, 0), &[])).unwrap();
        }
        until_closed(&mut s);
    });
    (url(addr, "ldap"), server)
}

fn members(lp: &mut Loop, ldap: Ldap) -> truenas_ldap::Result<Vec<String>> {
    let values: truenas_ldap::Result<Vec<Vec<u8>>> =
        wait(lp, |lp, done| ldap.values(lp, "dc=x", "member", done));
    values.map(strings)
}

/// [MS-ADTS] 3.1.1.3.1.3.3.
#[test]
fn ms_adts_values_follow_the_parts_a_server_gives() {
    let Some(mut lp) = new_loop() else { return };
    let (url, server) = parts(vec![
        (
            vec!["member"],
            Some(vec![("member", vec![]), ("member;range=0-1", vec!["a", "b"])]),
        ),
        (
            vec!["member;range=2-*"],
            Some(vec![("member;range=2-3", vec!["c", "d"])]),
        ),
        (
            vec!["member;range=4-*"],
            Some(vec![("member;range=4-*", vec!["e"])]),
        ),
    ]);
    let ldap = connect(&mut lp, &url, None);
    assert_eq!(members(&mut lp, ldap).unwrap(), ["a", "b", "c", "d", "e"]);
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn ms_adts_a_whole_attribute_is_asked_for_once() {
    let Some(mut lp) = new_loop() else { return };
    let (url, server) = parts(vec![
        (vec!["member"], Some(vec![("member", vec!["a", "b"])])),
        (vec!["member"], Some(vec![("cn", vec!["x"])])),
        (
            vec!["member"],
            Some(vec![("member", vec![]), ("member;range=0-1", vec!["a", "b"])]),
        ),
    ]);
    let ldap = connect(&mut lp, &url, None);
    assert_eq!(members(&mut lp, ldap).unwrap(), ["a", "b"]);
    assert_eq!(members(&mut lp, ldap).unwrap(), Vec::<String>::new());
    let query = Query {
        attributes: &["member"],
        ..Query::new("dc=x", Scope::Base, "(objectClass=*)")
    };
    let found: truenas_ldap::Result<_> = wait(&mut lp, |lp, done| ldap.search(lp, &query, done));
    let found = found.unwrap();
    let range = Range {
        low: 0,
        high: Some(1),
    };
    assert_eq!(found.entries[0].range("member"), Some(range));
    assert_eq!(found.entries[0].range("cn"), None);
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn ms_adts_the_rest_follows_the_part_of_a_search() {
    let Some(mut lp) = new_loop() else { return };
    let (url, server) = parts(vec![
        (
            vec!["member"],
            Some(vec![("member", vec![]), ("member;range=0-1", vec!["a", "b"])]),
        ),
        (
            vec!["member;range=2-*"],
            Some(vec![("member;range=2-*", vec!["c"])]),
        ),
    ]);
    let ldap = connect(&mut lp, &url, None);
    let query = Query {
        attributes: &["member"],
        ..Query::new("dc=x", Scope::Base, "(objectClass=*)")
    };
    let found: truenas_ldap::Result<_> = wait(&mut lp, |lp, done| ldap.search(lp, &query, done));
    let entry = found.unwrap().entries.remove(0);
    let rest: truenas_ldap::Result<Vec<Vec<u8>>> = wait(&mut lp, |lp, done| {
        ldap.rest_of_values(lp, entry, "member", &[], done)
    });
    assert_eq!(strings(rest.unwrap()), ["a", "b", "c"]);
    let whole = Entry {
        dn: "dc=x".into(),
        attributes: vec![Attribute {
            name: "Member".into(),
            values: vec![b"d".to_vec()],
        }],
    };
    let given: truenas_ldap::Result<Vec<Vec<u8>>> = wait(&mut lp, |lp, done| {
        ldap.rest_of_values(lp, whole, "member", &[], done)
    });
    assert_eq!(strings(given.unwrap()), ["d"]);
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// [MS-ADTS] 3.1.1.3.1.3.3, with the control of RFC 4511 §4.1.11 written out by hand.
#[test]
fn ms_adts_the_rest_is_asked_for_with_the_controls_given() {
    let Some(mut lp) = new_loop() else { return };
    let oid = "1.2.840.113556.1.4.529";
    // Control: controlType, then criticality TRUE.
    let control = tlv(0x30, &[tlv(0x04, oid.as_bytes()), tlv(0x01, &[0xff])].concat());
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        let asked = search_of("dc=x", 0, &["member;range=2-*"]);
        expect_bytes(&mut s, &message(1, &asked, &[control]));
        let part = entry_of("dc=x", &[("member;range=2-*", vec!["c"])]);
        s.write_all(&message(1, &part, &[])).unwrap();
        s.write_all(&message(1, &ldap_result(0x65, 0), &[])).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let entry = Entry {
        dn: "dc=x".into(),
        attributes: vec![
            Attribute {
                name: "member".into(),
                values: Vec::new(),
            },
            Attribute {
                name: "member;range=0-1".into(),
                values: vec![b"a".to_vec(), b"b".to_vec()],
            },
        ],
    };
    let controls = [Control {
        oid: oid.into(),
        critical: true,
        value: None,
    }];
    let rest: truenas_ldap::Result<Vec<Vec<u8>>> = wait(&mut lp, |lp, done| {
        ldap.rest_of_values(lp, entry, "member", &controls, done)
    });
    assert_eq!(strings(rest.unwrap()), ["a", "b", "c"]);
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn ms_adts_values_in_steps_follow_a_short_part() {
    let Some(mut lp) = new_loop() else { return };
    let (url, server) = parts(vec![
        (
            vec!["member;range=0-1"],
            Some(vec![("member;range=0-1", vec!["a", "b"])]),
        ),
        (
            vec!["member;range=2-3"],
            Some(vec![("member;range=2-2", vec!["c"])]),
        ),
        (
            vec!["member;range=3-4"],
            Some(vec![("member;range=3-*", vec!["d"])]),
        ),
    ]);
    let ldap = connect(&mut lp, &url, None);
    let values: truenas_ldap::Result<Vec<Vec<u8>>> = wait(&mut lp, |lp, done| {
        ldap.values_in_steps(lp, "dc=x", "member", 2, done)
    });
    assert_eq!(strings(values.unwrap()), ["a", "b", "c", "d"]);
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn ms_adts_broken_parts_are_errors() {
    let Some(mut lp) = new_loop() else { return };
    let first: Part = (
        vec!["member"],
        Some(vec![("member", vec![]), ("member;range=0-1", vec!["a", "b"])]),
    );
    let cases = [
        vec![
            first.clone(),
            (
                vec!["member;range=2-*"],
                Some(vec![("member;range=5-*", vec!["f"])]),
            ),
        ],
        vec![first.clone(), (vec!["member;range=2-*"], Some(vec![]))],
        vec![first, (vec!["member;range=2-*"], None)],
        vec![(
            vec!["member"],
            Some(vec![("member", vec![]), ("member;range=0-2", vec!["a", "b"])]),
        )],
    ];
    for steps in cases {
        let (url, server) = parts(steps);
        let ldap = connect(&mut lp, &url, None);
        let err = members(&mut lp, ldap).unwrap_err();
        assert!(matches!(err, Error::Malformed(_)), "{err}");
        ldap.close(&mut lp);
        finish(&mut lp, server);
    }
}

#[test]
fn range_arguments_are_refused() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, &delete(1));
        send(&mut s, &delete_done(1));
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let refused: [truenas_ldap::Result<Vec<Vec<u8>>>; 3] = [
        wait(&mut lp, |lp, done| {
            ldap.values_in_steps(lp, "dc=x", "member", 0, done)
        }),
        wait(&mut lp, |lp, done| {
            ldap.values(lp, "dc=x", "member;range=0-*", done)
        }),
        wait(&mut lp, |lp, done| ldap.values(lp, "dc=x", "", done)),
    ];
    for result in refused {
        assert!(matches!(result, Err(Error::Refused(_))), "{result:?}");
    }
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.6 to §4.8 and §4.12 and RFC 4532.
#[test]
fn rfc4511_updates_and_extended_operations() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        let add = [tlv(0x04, b"cn=x"), tlv(0x30, &attribute_of("cn", &["x"]))];
        expect_bytes(&mut s, &message(1, &tlv(0x68, &add.concat()), &[]));
        s.write_all(&message(1, &ldap_result(0x69, 0), &[])).unwrap();
        let change = |op, values: &[&str]| {
            tlv(
                0x30,
                &[tlv(0x0a, &[op]), attribute_of("description", values)].concat(),
            )
        };
        let changes = [change(0, &["a"]), change(1, &[]), change(2, &["b"])].concat();
        let modify = [tlv(0x04, b"cn=x"), tlv(0x30, &changes)];
        expect_bytes(&mut s, &message(2, &tlv(0x66, &modify.concat()), &[]));
        s.write_all(&message(2, &ldap_result(0x67, 0), &[])).unwrap();
        expect(&mut s, &delete(3));
        send(&mut s, &delete_done(3));
        let who_am_i = tlv(0x77, &tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3"));
        let answer = |identity: &[u8]| {
            let answer = [
                tlv(0x0a, &[0]),
                tlv(0x04, b""),
                tlv(0x04, b""),
                tlv(0x8b, identity),
            ];
            tlv(0x78, &answer.concat())
        };
        expect_bytes(&mut s, &message(4, &who_am_i, &[]));
        s.write_all(&message(4, &answer(b"dn:cn=x"), &[])).unwrap();
        let modify_password = [tlv(0x80, b"1.3.6.1.4.1.4203.1.11.1"), tlv(0x81, &[0x30, 0x00])];
        expect_bytes(&mut s, &message(5, &tlv(0x77, &modify_password.concat()), &[]));
        s.write_all(&message(5, &ldap_result(0x78, 53), &[])).unwrap();
        expect_bytes(&mut s, &message(6, &who_am_i, &[]));
        s.write_all(&message(6, &answer(b"u:alice"), &[])).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let attribute = |name: &str, values: &[&str]| Attribute {
        name: name.into(),
        values: values.iter().map(|value| value.as_bytes().to_vec()).collect(),
    };
    let cn = [attribute("cn", &["x"])];
    let added: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.add(lp, "cn=x", &cn, done));
    added.unwrap();
    let changes = [
        Modification::Add(attribute("description", &["a"])),
        Modification::Delete(attribute("description", &[])),
        Modification::Replace(attribute("description", &["b"])),
    ];
    let changed: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.modify(lp, "cn=x", &changes, done));
    changed.unwrap();
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    let answer: truenas_ldap::Result<_> = wait(&mut lp, |lp, done| {
        ldap.extended(lp, "1.3.6.1.4.1.4203.1.11.3", None, done)
    });
    let answer = answer.unwrap();
    assert_eq!(answer.oid, None);
    assert_eq!(answer.value.as_deref(), Some(&b"dn:cn=x"[..]));
    let refused: truenas_ldap::Result<_> = wait(&mut lp, |lp, done| {
        ldap.extended(lp, "1.3.6.1.4.1.4203.1.11.1", Some(&[0x30, 0x00]), done);
    });
    let err = refused.unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::UNWILLING_TO_PERFORM), "{err}");
    let identity: truenas_ldap::Result<String> = wait(&mut lp, |lp, done| ldap.whoami(lp, done));
    assert_eq!(identity.unwrap(), "u:alice");
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn an_attribute_is_found_in_any_case() {
    let entry = Entry {
        dn: "uid=alice,dc=example,dc=test".into(),
        attributes: vec![
            Attribute {
                name: "shadowExpire".into(),
                values: vec![b"19000".to_vec(), b"1".to_vec()],
            },
            Attribute {
                name: "jpegPhoto".into(),
                values: vec![vec![0xff, 0xd8, 0x00]],
            },
            Attribute {
                name: "description".into(),
                values: Vec::new(),
            },
        ],
    };
    assert_eq!(entry.get("shadowexpire").unwrap().values.len(), 2);
    assert_eq!(entry.first("SHADOWEXPIRE"), Some("19000"));
    assert_eq!(entry.first("jpegPhoto"), None);
    assert_eq!(entry.first("description"), None);
    assert!(entry.get("uid").is_none());
}

/// RFC 4513 §5.2.3.
#[test]
fn a_client_certificate_is_presented() {
    let Some(mut lp) = new_loop() else { return };
    if !ktls() {
        return;
    }
    let pki = pki();
    let dir = tempfile::tempdir().unwrap();
    let ca_file = pki.ca_file(dir.path());
    let (cert, key) = pki.client();
    let cert_file = dir.path().join("client.pem");
    let key_file = dir.path().join("client.key");
    std::fs::write(&cert_file, cert.to_pem().unwrap()).unwrap();
    std::fs::write(&key_file, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let acceptor = pki.server_requiring_clients();
    let (listener, addr) = listen();
    let server = serve(listener, move |s| {
        let mut tls = acceptor.accept(s).unwrap();
        let presented = tls.ssl().peer_certificate().expect("a client certificate");
        assert_eq!(presented.to_der().unwrap(), cert.to_der().unwrap());
        expect(&mut tls, EXTERNAL_1);
        send(&mut tls, BIND_1_DONE);
        until_closed(&mut tls);
    });
    let connector = Connector::builder()
        .unwrap()
        .ca_file(&ca_file)
        .unwrap()
        .client_certificate(&cert_file, &key_file)
        .unwrap()
        .build();
    let ldap = connect(&mut lp, &url(addr, "ldaps"), Some(&connector));
    let bound: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.bind_external(lp, done));
    bound.unwrap();
    ldap.close(&mut lp);
    finish(&mut lp, server);
}

#[test]
fn connections_on_one_loop_keep_apart() {
    let Some(mut lp) = new_loop() else { return };
    let servers: Vec<(Url, JoinHandle<()>)> = ["cn=a", "cn=b"]
        .into_iter()
        .map(|dn| {
            let (listener, addr) = listen();
            let server = serve(listener, move |mut s| {
                expect_bytes(&mut s, &message(1, &search_of("dc=x", 0, &[]), &[]));
                let answer = [
                    message(1, &entry_of(dn, &[]), &[]),
                    message(1, &ldap_result(0x65, 0), &[]),
                ];
                s.write_all(&answer.concat()).unwrap();
                until_closed(&mut s);
            });
            (url(addr, "ldap"), server)
        })
        .collect();
    let a = connect(&mut lp, &servers[0].0, None);
    let b = connect(&mut lp, &servers[1].0, None);
    let query = Query::new("dc=x", Scope::Base, "(objectClass=*)");
    type Found = Vec<(Ldap, Vec<String>)>;
    let found: Rc<RefCell<Found>> = Rc::default();
    for ldap in [a, b] {
        let found = Rc::clone(&found);
        ldap.search(&mut lp, &query, move |_, answer| {
            found.borrow_mut().push((ldap, dns(answer.unwrap())));
        });
    }
    turn_until(&mut lp, SOON, || found.borrow().len() == 2);
    let mut found = found.take();
    found.sort_by_key(|(ldap, _)| *ldap == b);
    assert_eq!(
        found,
        [(a, vec!["cn=a".to_owned()]), (b, vec!["cn=b".to_owned()])]
    );
    a.close(&mut lp);
    b.close(&mut lp);
    for (_, server) in servers {
        finish(&mut lp, server);
    }
}

#[test]
fn a_close_answers_every_operation_though_one_panics() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, |mut s| {
        expect(&mut s, &delete(1));
        expect(&mut s, &delete(2));
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    ldap.delete(&mut lp, "cn=x", |_, _| panic!("the first callback"));
    let second: Rc<RefCell<Option<truenas_ldap::Result<()>>>> = Rc::default();
    let put = Rc::clone(&second);
    ldap.delete(&mut lp, "cn=x", move |_, outcome| {
        *put.borrow_mut() = Some(outcome)
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut panicked = false;
    while second.borrow().is_none() {
        assert!(Instant::now() < deadline, "the second delete did not answer");
        if catch_unwind(AssertUnwindSafe(|| lp.turn(Some(Duration::from_millis(50))))).is_err() {
            panicked = true;
        }
    }
    assert!(panicked, "the first callback's panic did not reach the host");
    let err = second.take().unwrap().unwrap_err();
    assert!(matches!(err, Error::Closed(_) | Error::Io(_)), "{err}");
    server.join().unwrap();
}

#[test]
fn a_host_name_comes_from_the_callers_resolver() {
    let Some(mut lp) = new_loop() else { return };
    let (_listener, addr) = listen();
    let dir = tempfile::tempdir().unwrap();
    let hosts = dir.path().join("hosts");
    std::fs::write(&hosts, "127.0.0.1 directory.example.test\n").unwrap();
    let mut resolver = Resolver::new(Vec::new());
    resolver.set_hosts(Some(hosts));
    let named: Url = format!("ldap://directory.example.test:{}", addr.port())
        .parse()
        .unwrap();
    let up: truenas_ldap::Result<Ldap> = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &resolver, &named, None, done);
    });
    let ldap = up.unwrap();
    ldap.close(&mut lp);
    let missing: Url = format!("ldap://missing.example.test:{}", addr.port())
        .parse()
        .unwrap();
    let up: truenas_ldap::Result<Ldap> = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &resolver, &missing, None, done);
    });
    assert!(matches!(up, Err(Error::Resolve(_))), "{up:?}");
}

#[test]
fn a_connect_closed_before_it_ends_fails() {
    let Some(mut lp) = new_loop() else { return };
    let (_listener, addr) = listen();
    let up: truenas_ldap::Result<Ldap> = wait(&mut lp, |lp, done| {
        let ldap = Ldap::connect(lp, &resolver(), &url(addr, "ldap"), None, done);
        ldap.close(lp);
    });
    assert!(matches!(up, Err(Error::State(_))), "{up:?}");
}

/// RFC 4511 §4.2.1 and §4.14.1, which let no request go out during a bind or StartTLS, so an unbind then
/// closes the connection without its request.
#[test]
fn rfc4511_4_2_1_an_unbind_during_a_bind_closes_the_connection() {
    let Some(mut lp) = new_loop() else { return };
    let connector = Connector::builder().unwrap().build();
    for exclusive in [BIND_1, START_TLS_1] {
        let (listener, addr) = listen();
        let server = serve(listener, move |mut s| {
            expect(&mut s, exclusive);
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).unwrap();
            assert!(rest.is_empty(), "sent after the request: {rest:02x?}");
        });
        let ldap = connect(&mut lp, &url(addr, "ldap"), None);
        let ended: Rc<RefCell<Option<truenas_ldap::Result<()>>>> = Rc::default();
        let put = Rc::clone(&ended);
        let done = move |_: &mut Loop, outcome| *put.borrow_mut() = Some(outcome);
        if exclusive == BIND_1 {
            ldap.bind_simple(&mut lp, "cn=admin", b"secret", done);
        } else {
            ldap.start_tls(&mut lp, &connector, done);
        }
        ldap.unbind(&mut lp);
        assert!(!ldap.is_open(&lp));
        turn_until(&mut lp, SOON, || ended.borrow().is_some());
        let ended = ended.take();
        assert!(matches!(ended, Some(Err(Error::Closed(_)))), "{ended:?}");
        finish(&mut lp, server);
    }
}

/// [`Ldap::close`] and [`Ldap::unbind`]: a connect that has not ended fails at once, though its TLS handshake
/// waits on a server that never answers and the loop sets no bound on it.
#[test]
fn a_connect_ended_before_it_is_up_fails_at_once() {
    let mut options = client::Options::default();
    options.connect_timeout = None;
    let Some(mut lp) = truenas_testkit::event_loop::new_loop_with(&options) else {
        return;
    };
    let (listener, addr) = listen();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let held: Vec<TcpStream> = (0..2).map(|_| listener.accept().unwrap().0).collect();
        let _ = released.recv();
        drop(held);
    });
    let connector = Connector::builder().unwrap().build();
    for end in [Ldap::close as fn(Ldap, &mut Loop), Ldap::unbind] {
        let up: Rc<RefCell<Option<truenas_ldap::Result<Ldap>>>> = Rc::default();
        let put = Rc::clone(&up);
        let ldap = Ldap::connect(
            &mut lp,
            &resolver(),
            &url(addr, "ldaps"),
            Some(&connector),
            move |_, outcome| *put.borrow_mut() = Some(outcome),
        );
        let until = Instant::now() + Duration::from_millis(200);
        turn_until(&mut lp, SOON, || Instant::now() >= until);
        assert!(up.borrow().is_none());
        end(ldap, &mut lp);
        turn_until(&mut lp, SOON, || up.borrow().is_some());
        let up = up.take();
        assert!(matches!(up, Some(Err(Error::State(_)))), "{up:?}");
    }
    release.send(()).unwrap();
    finish(&mut lp, server);
}

/// RFC 4511 §4.1.11.
fn control_of(oid: &str, value: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(0x04, oid.as_bytes()), tlv(0x04, value)].concat())
}

/// RFC 4511 §4.13.
fn intermediate_of(name: &str, value: &[u8]) -> Vec<u8> {
    tlv(0x79, &[tlv(0x80, name.as_bytes()), tlv(0x81, value)].concat())
}

fn described(streamed: Streamed) -> String {
    let controls = |controls: &[Control<'_>]| {
        controls
            .iter()
            .map(|control| control.oid.to_string())
            .collect::<Vec<_>>()
            .join(" ")
    };
    match streamed {
        Streamed::Entry { entry, controls: c } => format!("entry {} [{}]", entry.dn, controls(&c)),
        Streamed::Reference { uris, controls: c } => {
            format!("reference {} [{}]", uris.join(" "), controls(&c))
        }
        Streamed::Intermediate {
            name,
            value,
            controls: c,
        } => {
            format!("intermediate {name:?} {value:?} [{}]", controls(&c))
        }
        other => format!("{other:?}"),
    }
}

/// RFC 4511 §4.5.2, §4.5.3 and §4.13: a streamed search gives each entry, reference and intermediate response
/// as it comes, with the controls that came with it, and then the controls of its done.
#[test]
fn rfc4511_4_13_a_stream_gives_each_response_as_it_comes() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &message(1, &search_of("dc=x", 2, &[]), &[]));
        let answer = [
            message(1, &entry_of("cn=a,dc=x", &[]), &[control_of("1.2.3.1", b"")]),
            message(1, &intermediate_of("1.3.6.1.4.1.4203.1.9.1.4", b"\x80\x01c"), &[]),
            message(1, &reference_of(&["ldap://b.example.test/ou=b,dc=x"]), &[]),
            message(1, &entry_of("cn=b,dc=x", &[]), &[]),
            message(1, &ldap_result(0x65, 0), &[control_of("1.2.3.9", b"done")]),
        ];
        s.write_all(&answer.concat()).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let seen: Rc<RefCell<Vec<String>>> = Rc::default();
    let each = Rc::clone(&seen);
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let done: truenas_ldap::Result<Vec<Control<'static>>> = wait(&mut lp, |lp, done| {
        ldap.search_each(
            lp,
            &query,
            move |_, streamed| each.borrow_mut().push(described(streamed)),
            done,
        );
    });
    let controls = done.unwrap();
    assert_eq!(
        seen.borrow().as_slice(),
        [
            "entry cn=a,dc=x [1.2.3.1]",
            "intermediate Some(\"1.3.6.1.4.1.4203.1.9.1.4\") Some([128, 1, 99]) []",
            "reference ldap://b.example.test/ou=b,dc=x []",
            "entry cn=b,dc=x []",
        ]
    );
    assert_eq!(
        controls
            .iter()
            .map(|control| control.oid.as_ref())
            .collect::<Vec<_>>(),
        ["1.2.3.9"]
    );
    ldap.unbind(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4511 §4.11: an abandoned stream sends the AbandonRequest of its message ID, its done runs with the
/// abandon, and what the server sends after it reaches no callback.
#[test]
fn rfc4511_4_11_an_abandoned_stream_runs_no_more() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &message(1, &search_of("dc=x", 2, &[]), &[]));
        s.write_all(&message(1, &entry_of("cn=a,dc=x", &[]), &[]))
            .unwrap();
        // An AbandonRequest of message 2 for message 1.
        expect(&mut s, "30 06 02 01 02 50 01 01");
        let late = [
            message(1, &entry_of("cn=b,dc=x", &[]), &[]),
            message(1, &ldap_result(0x65, 0), &[]),
        ];
        s.write_all(&late.concat()).unwrap();
        expect(&mut s, &delete(3));
        send(&mut s, &delete_done(3));
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let seen: Rc<RefCell<Vec<String>>> = Rc::default();
    let each = Rc::clone(&seen);
    let ended: Rc<RefCell<Option<truenas_ldap::Result<Vec<Control<'static>>>>>> = Rc::default();
    let end = Rc::clone(&ended);
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let stream = ldap
        .search_each(
            &mut lp,
            &query,
            move |_, streamed| each.borrow_mut().push(described(streamed)),
            move |_, done| *end.borrow_mut() = Some(done),
        )
        .unwrap();
    turn_until(&mut lp, SOON, || seen.borrow().len() == 1);
    stream.abandon(&mut lp);
    turn_until(&mut lp, SOON, || ended.borrow().is_some());
    let deleted: truenas_ldap::Result<()> = wait(&mut lp, |lp, done| ldap.delete(lp, "cn=x", done));
    deleted.unwrap();
    assert_eq!(seen.borrow().as_slice(), ["entry cn=a,dc=x []"]);
    assert!(
        matches!(
            ended.borrow_mut().take(),
            Some(Err(Error::State("the search was abandoned")))
        ),
        "the stream's done"
    );
    ldap.unbind(&mut lp);
    finish(&mut lp, server);
}

/// [`Ldap::search_each`]: no time limit of the connection applies to a stream, so a persistent search
/// outlives one.
#[test]
fn a_stream_outlives_the_connections_time_limit() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let server = serve(listener, move |mut s| {
        expect_bytes(&mut s, &message(1, &search_of("dc=x", 2, &[]), &[]));
        thread::sleep(Duration::from_millis(600));
        s.write_all(&message(1, &ldap_result(0x65, 0), &[])).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    ldap.set_timeout(&mut lp, Some(Duration::from_millis(200)))
        .unwrap();
    let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
    let done: truenas_ldap::Result<Vec<Control<'static>>> = wait(&mut lp, |lp, done| {
        ldap.search_each(lp, &query, |_, _| {}, done);
    });
    assert_eq!(done.unwrap(), Vec::<Control<'static>>::new());
    ldap.unbind(&mut lp);
    finish(&mut lp, server);
}

/// RFC 4512 §5.1 and §4.4: the root DSE is read by a base search of the empty DN for `(objectClass=*)`, and a
/// subschema entry by a base search of its DN for `(objectClass=subschema)`, each naming its attributes since
/// they are operational. A search that finds no entry gives what an empty entry holds.
#[test]
fn rfc4512_5_1_and_4_4_the_root_dse_and_a_subschema() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let root = [
        "altServer",
        "namingContexts",
        "supportedControl",
        "supportedExtension",
        "supportedFeatures",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
        "subschemaSubentry",
    ];
    let schema = ["attributeTypes", "objectClasses", "matchingRules", "ldapSyntaxes"];
    let server = serve(listener, move |mut s| {
        let done = |id| message(id, &ldap_result(0x65, 0), &[]);
        expect_bytes(&mut s, &message(1, &search_of("", 0, &root), &[]));
        let dse = [
            ("supportedControl", vec!["1.2.840.113556.1.4.319"]),
            ("supportedLDAPVersion", vec!["3"]),
            ("subschemaSubentry", vec!["cn=Subschema"]),
        ];
        s.write_all(&[message(1, &entry_of("", &dse), &[]), done(1)].concat())
            .unwrap();
        // An equalityMatch of objectClass and `subschema`.
        let subschema = tlv(
            0xa3,
            &[tlv(0x04, b"objectClass"), tlv(0x04, b"subschema")].concat(),
        );
        expect_bytes(
            &mut s,
            &message(2, &search_filtered("cn=Subschema", 0, &subschema, &schema), &[]),
        );
        let types = [(
            "attributeTypes",
            vec![
                "( 2.5.4.41 NAME 'name' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                "( 2.5.4.3 NAME 'cn' SUP name )",
            ],
        )];
        s.write_all(&[message(2, &entry_of("cn=Subschema", &types), &[]), done(2)].concat())
            .unwrap();
        expect_bytes(&mut s, &message(3, &search_of("", 0, &root), &[]));
        s.write_all(&done(3)).unwrap();
        expect_bytes(
            &mut s,
            &message(4, &search_filtered("cn=none", 0, &subschema, &schema), &[]),
        );
        s.write_all(&done(4)).unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let dse: truenas_ldap::Result<RootDse> = wait(&mut lp, |lp, done| ldap.root_dse(lp, done));
    let dse = dse.unwrap();
    assert_eq!(
        (
            dse.supported_controls,
            dse.supported_versions,
            dse.subschema_subentry.as_deref()
        ),
        (
            vec!["1.2.840.113556.1.4.319".to_owned()],
            vec![3],
            Some("cn=Subschema")
        )
    );
    let found: truenas_ldap::Result<Subschema> =
        wait(&mut lp, |lp, done| ldap.subschema(lp, "cn=Subschema", done));
    let found = found.unwrap();
    assert_eq!(found.attribute_types.len(), 2);
    let cn = found.inherited("cn").unwrap().unwrap();
    assert_eq!(cn.syntax.as_deref(), Some("1.3.6.1.4.1.1466.115.121.1.15"));
    let empty: truenas_ldap::Result<RootDse> = wait(&mut lp, |lp, done| ldap.root_dse(lp, done));
    assert_eq!(empty.unwrap(), RootDse::default());
    let none: truenas_ldap::Result<Subschema> = wait(&mut lp, |lp, done| ldap.subschema(lp, "cn=none", done));
    assert_eq!(none.unwrap(), Subschema::default());
    ldap.unbind(&mut lp);
    finish(&mut lp, server);
}

/// [MS-ADTS] 3.1.1.3.1.3.3: an attribute of a subschema that the server gives with no values beside a part
/// with a range is read whole, each such attribute in turn, and an attribute given whole is kept.
#[test]
fn ms_adts_a_subschema_given_in_parts_is_read_whole() {
    let Some(mut lp) = new_loop() else { return };
    let (listener, addr) = listen();
    let schema = ["attributeTypes", "objectClasses", "matchingRules", "ldapSyntaxes"];
    let server = serve(listener, move |mut s| {
        let done = |id| message(id, &ldap_result(0x65, 0), &[]);
        // An equalityMatch of objectClass and `subschema`.
        let subschema = tlv(
            0xa3,
            &[tlv(0x04, b"objectClass"), tlv(0x04, b"subschema")].concat(),
        );
        expect_bytes(
            &mut s,
            &message(1, &search_filtered("cn=Aggregate", 0, &subschema, &schema), &[]),
        );
        let first = [
            ("attributeTypes", vec![]),
            (
                "attributeTypes;range=0-1",
                vec![
                    "( 2.5.4.41 NAME 'name' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                    "( 2.5.4.3 NAME 'cn' SUP name )",
                ],
            ),
            ("objectClasses", vec![]),
            (
                "objectClasses;range=0-0",
                vec!["( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )"],
            ),
            (
                "matchingRules",
                vec!["( 2.5.13.2 NAME 'caseIgnoreMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"],
            ),
        ];
        s.write_all(&[message(1, &entry_of("cn=Aggregate", &first), &[]), done(1)].concat())
            .unwrap();
        let types = ["attributeTypes;range=2-*"];
        expect_bytes(&mut s, &message(2, &search_of("cn=Aggregate", 0, &types), &[]));
        let rest = [(types[0], vec!["( 2.5.4.4 NAME 'sn' SUP name )"])];
        s.write_all(&[message(2, &entry_of("cn=Aggregate", &rest), &[]), done(2)].concat())
            .unwrap();
        let classes = ["objectClasses;range=1-*"];
        expect_bytes(&mut s, &message(3, &search_of("cn=Aggregate", 0, &classes), &[]));
        let rest = [(
            classes[0],
            vec!["( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) )"],
        )];
        s.write_all(&[message(3, &entry_of("cn=Aggregate", &rest), &[]), done(3)].concat())
            .unwrap();
        until_closed(&mut s);
    });
    let ldap = connect(&mut lp, &url(addr, "ldap"), None);
    let found: truenas_ldap::Result<Subschema> =
        wait(&mut lp, |lp, done| ldap.subschema(lp, "cn=Aggregate", done));
    let found = found.unwrap();
    let types: Vec<&str> = found
        .attribute_types
        .iter()
        .map(|found| found.oid.as_str())
        .collect();
    assert_eq!(types, ["2.5.4.41", "2.5.4.3", "2.5.4.4"]);
    let classes: Vec<&str> = found
        .object_classes
        .iter()
        .map(|found| found.oid.as_str())
        .collect();
    assert_eq!(classes, ["2.5.6.0", "2.5.6.6"]);
    let rules: Vec<&str> = found
        .matching_rules
        .iter()
        .map(|found| found.oid.as_str())
        .collect();
    assert_eq!(rules, ["2.5.13.2"]);
    ldap.unbind(&mut lp);
    finish(&mut lp, server);
}
