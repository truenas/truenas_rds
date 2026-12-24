// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The API's calls over HTTPS with Negotiate (RFC 4559), against a scripted server under TLS that accepts the
//! client's context with a key from a throwaway KDC, the calls whose connect fails or never ends, and the
//! calls to a name whose first addresses cannot be reached. It needs the MIT KDC tools and kernel TLS, and
//! `TRUENAS_IPA_REQUIRE_HTTPS=1` turns their skip into a failure.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::OnceLock;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use openssl::ssl::{SslAcceptor, SslMethod};
use openssl::x509::X509;
use serde_json::{Map, Value, json};
use truenas_gssapi::{AcceptorCred, OwningAcceptor, Step};
use truenas_ipa::Error;
use truenas_ipa::api;
use truenas_ipa::client::Api;
use truenas_ldap::client::{self, Connector, Loop, Options, Resolver};
use truenas_rds_common::base64;
use truenas_rds_common::event_loop::tls_handshakes_waiting;
use truenas_testkit::event_loop::held_loop;
use truenas_testkit::kdc::{Realm, Tools};
use truenas_testkit::tls;

const REQUIRE: &str = "TRUENAS_IPA_REQUIRE_HTTPS";
const CHILD: &str = "TRUENAS_IPA_NEGOTIATE_CHILD";
const KEYTAB: &str = "TRUENAS_IPA_NEGOTIATE_KEYTAB";
const PASSWORD: &str = "the user's password";
const SERVER: &str = "127.0.0.1";
const NAME: &str = "ipa.example.test";
const HOLE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const STALLER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);

struct Pki {
    ca: X509,
    acceptor: SslAcceptor,
}

fn pki() -> Pki {
    let (ca, ca_key) = tls::authority("authority");
    let (server, server_key) = tls::issued(&ca, &ca_key, "server.example", &[SERVER], &[NAME]);
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
    acceptor.set_certificate(&server).unwrap();
    acceptor.set_private_key(&server_key).unwrap();
    Pki {
        ca,
        acceptor: acceptor.build(),
    }
}

fn ktls() -> bool {
    static PROBE: OnceLock<bool> = OnceLock::new();
    *PROBE.get_or_init(|| {
        let pki = pki();
        let listener = TcpListener::bind((SERVER, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            if let Ok(mut tls) = pki.acceptor.accept(stream) {
                let _ = tls.read(&mut [0; 1]);
            }
        });
        let stream = TcpStream::connect(address).unwrap();
        let connector = Connector::builder().unwrap().accept_any_certificate().build();
        let result = connector.connect(std::os::fd::AsFd::as_fd(&stream), SERVER);
        drop(stream);
        server.join().unwrap();
        match result {
            Ok(_) => true,
            Err(truenas_ktls::Error::NotEngaged { .. }) => false,
            Err(err) => panic!("the kernel TLS probe: {err}"),
        }
    })
}

#[test]
fn negotiate() {
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        return truenas_testkit::skip!(REQUIRE, "the MIT KDC tools are not installed");
    };
    if !ktls() {
        return truenas_testkit::skip!(REQUIRE, "the kernel does not take TLS");
    }
    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path(), None);
    let keytab = realm.dir.join("http.keytab");
    for query in [
        format!("addprinc -pw \"{PASSWORD}\" user"),
        format!("addprinc -randkey HTTP/{SERVER}"),
        format!("addprinc -randkey HTTP/{NAME}"),
        format!("ktadd -k {} HTTP/{SERVER} HTTP/{NAME}", keytab.display()),
    ] {
        realm.kadmin(&query);
    }
    let _kdc = realm.start_kdc();
    let done = realm.run_child("negotiate", CHILD, &[(KEYTAB, keytab.as_os_str())]);
    assert!(done.exists(), "the child ran no test");
}

enum Answer {
    Proved(&'static str),
    Interim(&'static str),
    Unproved(&'static str),
    Status(&'static str),
    CompletedOn401,
    Garbled,
    Silent,
}

fn serve(pki: Pki, keytab: String, answer: Answer) -> (SocketAddr, JoinHandle<String>) {
    let listener = TcpListener::bind((SERVER, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    (address, serve_on(listener, pki, keytab, answer))
}

fn serve_on(listener: TcpListener, pki: Pki, keytab: String, answer: Answer) -> JoinHandle<String> {
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut tls = pki.acceptor.accept(stream).unwrap();
        let (head, _) = truenas_testkit::http_request(&mut tls).expect("a request");
        let token = head
            .lines()
            .find_map(|line| line.strip_prefix("Authorization: Negotiate "))
            .map(|token| base64::decode(token.trim().as_bytes()).unwrap())
            .unwrap_or_default();
        let mut acceptor = OwningAcceptor::new(AcceptorCred::from_keytab(&keytab, None).unwrap());
        let last = match acceptor.step(&token).unwrap() {
            Step::Complete { token } => token,
            Step::Continue { token } => token,
        };
        let proof = format!("WWW-Authenticate: Negotiate {}\r\n", base64::encode(&last));
        let reply = |status: &str, fields: &str, body: &str| {
            format!(
                "HTTP/1.1 {status}\r\n{fields}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let sent = match answer {
            Answer::Proved(body) => reply("200 OK", &proof, body),
            Answer::Interim(body) => {
                format!("HTTP/1.1 100 Continue\r\n\r\n{}", reply("200 OK", &proof, body))
            }
            Answer::Unproved(body) => reply("200 OK", "", body),
            Answer::Status(status) => reply(status, "", ""),
            Answer::CompletedOn401 => reply("401 Unauthorized", &proof, ""),
            Answer::Garbled => reply("200 OK", "WWW-Authenticate: Negotiate YWJj\r\n", "{}"),
            Answer::Silent => String::new(),
        };
        tls.write_all(sent.as_bytes()).unwrap();
        let _ = tls.read(&mut [0; 1]);
        head
    })
}

fn api_at(server: &str, port: u16, ca: &Path, resolver: Resolver, timeout: Duration) -> Api {
    let connector = Connector::builder().unwrap().ca_file(ca).unwrap().build();
    Api::new(server, connector, resolver, None)
        .unwrap()
        .with_port(port)
        .with_timeout(timeout)
}

fn ping(lp: &mut Loop, api: &Api) -> Result<Value, Error> {
    truenas_testkit::event_loop::wait(lp, |lp, done| {
        api.call(lp, api::body("ping", Vec::new(), Map::new()), done)
    })
}

fn called(lp: &mut Loop, address: SocketAddr, ca: &Path, timeout: Duration) -> Result<Value, Error> {
    let api = api_at(SERVER, address.port(), ca, Resolver::new(Vec::new()), timeout);
    ping(lp, &api)
}

fn io_error(result: &Result<Value, Error>) -> Option<ErrorKind> {
    match result {
        Err(Error::Https(truenas_ldap::Error::Io(err))) => Some(err.kind()),
        _ => None,
    }
}

fn child() {
    let keytab = format!("FILE:{}", std::env::var(KEYTAB).unwrap());
    truenas_krb5::kinit_password("user", PASSWORD, None).expect("the user's ticket");
    let mut lp = client::new_loop(&Options::default()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut run = |answer: Answer, timeout: Duration| {
        let pki = pki();
        let ca = dir.path().join("ca.pem");
        std::fs::write(&ca, pki.ca.to_pem().unwrap()).unwrap();
        let (address, server) = serve(pki, keytab.clone(), answer);
        let result = called(&mut lp, address, &ca, timeout);
        truenas_testkit::event_loop::turn_until(&mut lp, Duration::from_secs(10), || server.is_finished());
        (result, server.join().unwrap())
    };
    let answered = r#"{"result": {"summary": "IPA server version 4.12.2"}, "error": null, "id": 0}"#;
    let soon = Duration::from_secs(10);

    truenas_testkit::check!("an_answer_once_the_server_proves_itself", || {
        let (result, head) = run(Answer::Proved(answered), soon);
        assert_eq!(result.unwrap(), json!({"summary": "IPA server version 4.12.2"}));
        assert!(
            head.starts_with(
                "POST /ipa/json HTTP/1.1\r\nHost: 127.0.0.1\r\nReferer: https://127.0.0.1/ipa\r\n\
                 Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Negotiate "
            ),
            "{head}"
        );
    });
    truenas_testkit::check!("an_interim_response_before_the_answer", || {
        let (result, _) = run(Answer::Interim(answered), soon);
        assert_eq!(result.unwrap(), json!({"summary": "IPA server version 4.12.2"}));
    });
    truenas_testkit::check!("a_server_that_does_not_prove_itself", || {
        let (result, _) = run(Answer::Unproved(answered), soon);
        assert!(matches!(result, Err(Error::Malformed(_))), "{result:?}");
    });
    truenas_testkit::check!("an_error_of_the_api", || {
        let failed = concat!(
            r#"{"result": null, "error": {"#,
            r#""code": 2100, "name": "ACIError", "message": "Insufficient access"}}"#
        );
        let (result, _) = run(Answer::Proved(failed), soon);
        assert!(
            matches!(&result, Err(Error::Api { code: Some(2100), name, .. }) if name == "ACIError"),
            "{result:?}"
        );
    });
    truenas_testkit::check!("a_status_other_than_success", || {
        let (result, _) = run(Answer::Status("500 Internal Server Error"), soon);
        assert!(
            matches!(result, Err(Error::Status { status: 500, .. })),
            "{result:?}"
        );
    });
    truenas_testkit::check!("a_401_whose_token_completes_the_context", || {
        let (result, _) = run(Answer::CompletedOn401, soon);
        assert!(
            matches!(result, Err(Error::Status { status: 401, .. })),
            "{result:?}"
        );
    });
    truenas_testkit::check!("a_final_token_that_is_not_the_context", || {
        let (result, _) = run(Answer::Garbled, soon);
        assert!(
            matches!(result, Err(Error::Https(truenas_ldap::Error::Gss(_)))),
            "{result:?}"
        );
    });
    truenas_testkit::check!("a_call_that_does_not_end_in_time", || {
        let (result, _) = run(Answer::Silent, Duration::from_millis(500));
        assert!(
            matches!(&result, Err(Error::Https(truenas_ldap::Error::Io(err)))
                if err.kind() == std::io::ErrorKind::TimedOut),
            "{result:?}"
        );
    });

    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pki().ca.to_pem().unwrap()).unwrap();
    truenas_testkit::check!("a_refused_connect_leaves_no_handshake_waiting", || {
        let refused = TcpListener::bind((SERVER, 0)).unwrap().local_addr().unwrap();
        let result = called(&mut lp, refused, &ca, soon);
        assert_eq!(
            io_error(&result),
            Some(ErrorKind::ConnectionRefused),
            "{result:?}"
        );
        assert_eq!(tls_handshakes_waiting(&lp), 0);
    });
    let (hole, _queued) = truenas_testkit::hole(HOLE, 0);
    let port = hole.local_addr().unwrap().port();
    truenas_testkit::check!(
        "a_call_that_ends_as_it_connects_leaves_no_handshake_waiting",
        || {
            let resolver = Resolver::new(Vec::new());
            let result = ping(
                &mut lp,
                &api_at(&HOLE.to_string(), port, &ca, resolver, Duration::from_secs(1)),
            );
            assert_eq!(io_error(&result), Some(ErrorKind::TimedOut), "{result:?}");
            assert_eq!(tls_handshakes_waiting(&lp), 0);
        }
    );

    let named = |lp: &mut Loop, addresses: &[Ipv4Addr], timeout: Duration| {
        let pki = pki();
        std::fs::write(&ca, pki.ca.to_pem().unwrap()).unwrap();
        let listener = TcpListener::bind((SERVER, port)).unwrap();
        let server = serve_on(listener, pki, keytab.clone(), Answer::Proved(answered));
        let hosts = dir.path().join(format!("hosts-{}", addresses.len()));
        let lines: String = addresses
            .iter()
            .map(|address| format!("{address} {NAME}\n"))
            .collect();
        std::fs::write(&hosts, lines).unwrap();
        let mut resolver = Resolver::new(Vec::new());
        resolver.set_hosts(Some(hosts));
        let answer = ping(lp, &api_at(NAME, port, &ca, resolver, timeout)).unwrap();
        truenas_testkit::event_loop::turn_until(lp, Duration::from_secs(10), || server.is_finished());
        server.join().unwrap();
        answer
    };
    let summary = json!({"summary": "IPA server version 4.12.2"});
    truenas_testkit::check!("a_call_waits_for_a_place_on_the_loop", || {
        let Some((mut one, busy, _held)) = held_loop() else {
            return;
        };
        one.timer(Duration::from_millis(200), move |lp| lp.close_now(busy));
        let pki = pki();
        std::fs::write(&ca, pki.ca.to_pem().unwrap()).unwrap();
        let (address, server) = serve(pki, keytab.clone(), Answer::Proved(answered));
        let answer = called(&mut one, address, &ca, soon).unwrap();
        truenas_testkit::event_loop::turn_until(&mut one, soon, || server.is_finished());
        server.join().unwrap();
        assert_eq!(answer, summary);
    });
    truenas_testkit::check!(
        "a_late_handshake_error_does_not_end_the_call_at_another_address",
        || {
            let mut config = truenas_rds_common::event_loop::config(&Options::default());
            config.connect_timeout = Some(Duration::from_secs(1));
            config.tls_handshake_timeout = Some(Duration::from_secs(8));
            let mut quick = truenas_testkit::event_loop::new_loop_configured(config).unwrap();
            let staller = TcpListener::bind((STALLER, port)).unwrap();
            let stalled = thread::spawn(move || {
                let (mut stream, _) = staller.accept().unwrap();
                let _ = stream.read_to_end(&mut Vec::new());
            });
            let answer = named(
                &mut quick,
                &[STALLER, HOLE, Ipv4Addr::LOCALHOST],
                Duration::from_secs(30),
            );
            stalled.join().unwrap();
            assert_eq!(answer, summary);
        }
    );
}
