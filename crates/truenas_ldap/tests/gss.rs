// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4752 §3.2.

use truenas_gssapi::{AcceptorCred, Context, OwningAcceptor, RoutineError, Step};
use truenas_ldap::message::{Authentication, BindResponse, LdapResult, Message, Op, ResultCode};
use truenas_ldap::sasl::{self, ContextFlags, GssMechanism, Protection};
use truenas_ldap::{Connection, Event, Framing, Operation};
use truenas_testkit::kdc::{Realm, Tools};

const CHILD: &str = "TRUENAS_LDAP_KDC_CHILD";
const REQUIRE: &str = "TRUENAS_LDAP_REQUIRE_KDC";
const HOST: &str = "ldap.example.test";
const USER_PW: &str = "the user password";

#[test]
fn sasl_binds_with_kerberos() {
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        return truenas_testkit::skip!(REQUIRE, "the MIT KDC tools are not installed");
    };
    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path(), None);
    let keytab = realm.dir.join("ldap.keytab");
    for query in [
        format!("addprinc -pw \"{USER_PW}\" user"),
        format!("addprinc -randkey ldap/{HOST}"),
        format!("ktadd -k {} ldap/{HOST}", keytab.display()),
    ] {
        realm.kadmin(&query);
    }
    let _kdc = realm.start_kdc();
    let done = realm.run_child(
        "sasl_binds_with_kerberos",
        CHILD,
        &[("TRUENAS_LDAP_TEST_KT", keytab.as_os_str())],
    );
    assert!(done.exists(), "the child ran no test");
}

fn child() {
    let keytab = format!("FILE:{}", std::env::var("TRUENAS_LDAP_TEST_KT").unwrap());
    truenas_krb5::kinit_password("user", USER_PW, None).expect("client kinit");

    truenas_testkit::check!("gssapi_layers", || {
        for protection in [Protection::Integrity, Protection::Confidentiality] {
            let (mut conn, mut server) = bind(&keytab, GssMechanism::Gssapi, protection, None);
            assert_eq!(
                conn.framing(),
                Framing::Sasl {
                    max: sasl::RECEIVE_MAX
                }
            );
            delete_under_layer(&mut conn, &mut server, protection == Protection::Confidentiality);
        }
    });
    truenas_testkit::check!("gssapi_without_layer", || {
        let (conn, _) = bind(&keytab, GssMechanism::Gssapi, Protection::None, None);
        assert!(conn.layer().is_none());
    });

    // [MS-ADTS] 5.1.2.1, whose server takes the layer of GSS-SPNEGO from the protection that the context
    // claims, which RFC 4121 §4.1.1.1 carries in the flags of the initial token.
    truenas_testkit::check!("spnego_layers", || {
        let claimed = |server: &Server| server.context.flags() & (ContextFlags::CONF | ContextFlags::INTEG);
        let (mut conn, mut server) = bind(&keytab, GssMechanism::Spnego, Protection::Integrity, None);
        assert_eq!(claimed(&server), ContextFlags::INTEG);
        delete_under_layer(&mut conn, &mut server, false);
        let (mut conn, mut server) = bind(&keytab, GssMechanism::Spnego, Protection::Confidentiality, None);
        assert_eq!(claimed(&server), ContextFlags::CONF | ContextFlags::INTEG);
        delete_under_layer(&mut conn, &mut server, true);
    });

    // RFC 5056 §2.1 and RFC 5929 §4, the TLS channel binding that a bind of either mechanism carries.
    truenas_testkit::check!("channel_bindings", || {
        let bindings = b"tls-server-end-point:0123456789abcdef";
        for mechanism in [GssMechanism::Spnego, GssMechanism::Gssapi] {
            let (conn, server) = bind(&keytab, mechanism, Protection::None, Some((bindings, bindings)));
            assert!(conn.layer().is_none());
            let flags = server.context.flags();
            assert!(
                flags.contains(ContextFlags::CHANNEL_BOUND),
                "{mechanism:?}: {flags:?}"
            );
            if mechanism == GssMechanism::Spnego {
                assert!(
                    !flags.intersects(ContextFlags::CONF | ContextFlags::INTEG),
                    "{flags:?}"
                );
            }
            let mut conn = Connection::new(false);
            let initiator = sasl::initiator(HOST, mechanism, Protection::None, None, Some(bindings)).unwrap();
            conn.bind_gss(mechanism, initiator, Protection::None, "").unwrap();
            let (_, creds) = request(&mut conn, mechanism);
            let mut acceptor = OwningAcceptor::new(AcceptorCred::from_keytab(&keytab, None).unwrap());
            acceptor.set_channel_bindings(b"tls-server-end-point:other");
            let err = acceptor
                .step(&creds)
                .expect_err("an acceptor took channel bindings that differ");
            assert_eq!(
                err.routine(),
                Some(RoutineError::BAD_BINDINGS),
                "{mechanism:?}: {err}"
            );
        }
    });
}

struct Server {
    context: Context,
}

fn reply(id: i32, code: ResultCode, creds: Option<&[u8]>) -> Vec<u8> {
    let op = Op::BindResponse(BindResponse {
        result: LdapResult::new(code),
        server_sasl_creds: creds.map(std::borrow::Cow::Borrowed),
    });
    Message {
        id,
        op,
        controls: vec![],
    }
    .encode()
}

fn request(conn: &mut Connection, mechanism: GssMechanism) -> (i32, Vec<u8>) {
    let bytes = conn.transmit().expect("a bind request");
    let message = Message::decode(&bytes).unwrap();
    let Op::BindRequest(req) = message.op else {
        panic!("not a bind request")
    };
    let Authentication::Sasl {
        mechanism: name,
        credentials,
    } = req.auth
    else {
        panic!("not a SASL bind")
    };
    assert_eq!(name, mechanism.name());
    (
        message.id,
        credentials.map(|c| c.into_owned()).unwrap_or_default(),
    )
}

/// RFC 4752 §3.3.
fn bind(
    keytab: &str,
    mechanism: GssMechanism,
    protection: Protection,
    bindings: Option<(&[u8], &[u8])>,
) -> (Connection, Server) {
    let mut conn = Connection::new(false);
    let initiator = sasl::initiator(HOST, mechanism, protection, None, bindings.map(|b| b.0)).unwrap();
    conn.bind_gss(mechanism, initiator, protection, "").unwrap();
    let cred = AcceptorCred::from_keytab(keytab, None).unwrap();
    let mut acceptor = OwningAcceptor::new(cred);
    if let Some((_, theirs)) = bindings {
        acceptor.set_channel_bindings(theirs);
    }
    let (mut id, creds) = request(&mut conn, mechanism);
    let mut step = acceptor.step(&creds).expect("accept");
    while let Step::Continue { token } = &step {
        conn.receive(&reply(id, ResultCode::SASL_BIND_IN_PROGRESS, Some(token)))
            .unwrap();
        let (next, creds) = request(&mut conn, mechanism);
        id = next;
        step = acceptor.step(&creds).expect("accept");
    }
    let Step::Complete { token } = step else {
        unreachable!()
    };
    let mut context = acceptor.into_context().expect("established");
    if mechanism == GssMechanism::Spnego {
        conn.receive(&reply(
            id,
            ResultCode::SUCCESS,
            (!token.is_empty()).then_some(&token[..]),
        ))
        .unwrap();
        expect_bound(&mut conn);
        return (conn, Server { context });
    }
    if !token.is_empty() {
        conn.receive(&reply(id, ResultCode::SASL_BIND_IN_PROGRESS, Some(&token)))
            .unwrap();
        let (next, creds) = request(&mut conn, mechanism);
        assert!(creds.is_empty(), "the response to the last token carries data");
        id = next;
    }
    let (offer, _) = context.wrap(false, &[0b111, 0x01, 0x00, 0x00]).unwrap();
    conn.receive(&reply(id, ResultCode::SASL_BIND_IN_PROGRESS, Some(&offer)))
        .unwrap();
    let (id, answer) = request(&mut conn, mechanism);
    let answer = context.unwrap(&answer).unwrap();
    assert!(
        !answer.confidential,
        "RFC 4752 §3.1 wraps the answer without confidentiality"
    );
    let chosen = match protection {
        Protection::None => [1, 0, 0, 0],
        Protection::Integrity => [2, 0xff, 0xff, 0xff],
        Protection::Confidentiality => [4, 0xff, 0xff, 0xff],
    };
    assert_eq!(answer.message, chosen, "the layer and buffer the session chose");
    conn.receive(&reply(id, ResultCode::SUCCESS, None)).unwrap();
    expect_bound(&mut conn);
    (conn, Server { context })
}

fn expect_bound(conn: &mut Connection) {
    match conn.poll_event() {
        Some(Event::Done {
            operation: Operation::Bind,
            response,
            ..
        }) => {
            assert_eq!(response.result().code, ResultCode::SUCCESS)
        }
        other => panic!("expected the bind's end, got {other:?}"),
    }
}

fn delete_under_layer(conn: &mut Connection, server: &mut Server, sealed: bool) {
    let id = conn.delete("cn=x,dc=example,dc=test", &[]).unwrap();
    let bytes = conn.transmit().unwrap();
    let len = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    assert_eq!(bytes.len(), 4 + len, "one buffer");
    let plain = server.context.unwrap(&bytes[4..]).unwrap();
    assert_eq!(plain.confidential, sealed);
    let message = Message::decode(&plain.message).unwrap();
    assert_eq!(message.id, id);
    assert_eq!(message.op, Op::DelRequest("cn=x,dc=example,dc=test".into()));
    let response = Message {
        id,
        op: Op::DelResponse(LdapResult::new(ResultCode::SUCCESS)),
        controls: vec![],
    };
    let (token, was_sealed) = server.context.wrap(sealed, &response.encode()).unwrap();
    assert_eq!(was_sealed, sealed);
    conn.receive(&token).unwrap();
    match conn.poll_event() {
        Some(Event::Done {
            id: done,
            operation: Operation::Delete,
            response,
            ..
        }) => {
            assert_eq!(done, id);
            assert_eq!(response.result().code, ResultCode::SUCCESS);
        }
        other => panic!("expected the delete's end, got {other:?}"),
    }
}
