// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4752 §3.2.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use truenas_gssapi::{AcceptorCred, Context, OwningAcceptor, RoutineError, Step};
use truenas_ldap::message::{Authentication, BindResponse, LdapResult, Message, Op, ResultCode};
use truenas_ldap::sasl::{self, GssMechanism, Protection};
use truenas_ldap::{Connection, Event, Framing, Operation};

const CHILD: &str = "TRUENAS_LDAP_KDC_CHILD";
const REQUIRE: &str = "TRUENAS_LDAP_REQUIRE_KDC";
const REALM: &str = "EXAMPLE.TEST";
const HOST: &str = "ldap.example.test";
const USER_PW: &str = "the user password";

#[test]
fn sasl_binds_with_kerberos() {
    if std::env::var_os(CHILD).is_some() {
        child();
        return;
    }
    let Some(tools) = Tools::find() else {
        if std::env::var_os(REQUIRE).is_some() {
            panic!("{REQUIRE} is set but the MIT KDC tools are not installed");
        }
        truenas_testkit::ignored!("MIT KDC tools not installed");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path());
    let _kdc = realm.start_kdc(&tools);
    realm.await_ready(&tools);
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--test-threads=1",
            "--nocapture",
            "--exact",
            "sasl_binds_with_kerberos",
        ])
        .env(CHILD, "1")
        .env("KRB5_CONFIG", &realm.krb5_conf)
        .env("KRB5CCNAME", format!("FILE:{}", realm.dir.join("cc").display()))
        .env("TRUENAS_LDAP_TEST_KT", &realm.keytab)
        .env_remove("KRB5_KTNAME")
        .status()
        .unwrap();
    assert!(status.success(), "child failed; kdc log:\n{}", realm.kdc_log());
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

    truenas_testkit::check!("spnego_layers", || {
        let (mut conn, mut server) = bind(&keytab, GssMechanism::Spnego, Protection::Integrity, None);
        delete_under_layer(&mut conn, &mut server, false);
        let (mut conn, mut server) = bind(&keytab, GssMechanism::Spnego, Protection::Confidentiality, None);
        delete_under_layer(&mut conn, &mut server, true);
    });

    truenas_testkit::check!("channel_bindings", || {
        let bindings = b"tls-server-end-point:0123456789abcdef";
        let (conn, _) = bind(
            &keytab,
            GssMechanism::Spnego,
            Protection::None,
            Some((bindings, bindings)),
        );
        assert!(conn.layer().is_none());
        let mut conn = Connection::new(false);
        let initiator =
            sasl::initiator(HOST, GssMechanism::Spnego, Protection::None, None, Some(bindings)).unwrap();
        conn.bind_gss(GssMechanism::Spnego, initiator, Protection::None, "")
            .unwrap();
        let (_, creds) = request(&mut conn, GssMechanism::Spnego);
        let mut acceptor = OwningAcceptor::new(AcceptorCred::from_keytab(&keytab, None).unwrap());
        acceptor.set_channel_bindings(b"tls-server-end-point:other");
        let err = acceptor
            .step(&creds)
            .expect_err("an acceptor took channel bindings that differ");
        assert_eq!(err.routine(), Some(RoutineError::BAD_BINDINGS), "{err}");
        assert!(sasl::initiator(HOST, GssMechanism::Gssapi, Protection::None, None, Some(bindings)).is_err());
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

struct Tools {
    kdb5_util: PathBuf,
    kadmin_local: PathBuf,
    krb5kdc: PathBuf,
    kinit: PathBuf,
}

impl Tools {
    fn find() -> Option<Tools> {
        fn locate(name: &str) -> Option<PathBuf> {
            let dirs = std::env::var("PATH").unwrap_or_default();
            dirs.split(':')
                .chain(["/usr/sbin", "/sbin"])
                .filter(|d| !d.is_empty())
                .map(|dir| Path::new(dir).join(name))
                .find(|candidate| candidate.is_file())
        }
        Some(Tools {
            kdb5_util: locate("kdb5_util")?,
            kadmin_local: locate("kadmin.local")?,
            krb5kdc: locate("krb5kdc")?,
            kinit: locate("kinit")?,
        })
    }
}

struct Realm {
    dir: PathBuf,
    krb5_conf: PathBuf,
    kdc_conf: PathBuf,
    keytab: PathBuf,
}

impl Realm {
    fn build(tools: &Tools, dir: &Path) -> Realm {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let krb5_conf = dir.join("krb5.conf");
        std::fs::write(
            &krb5_conf,
            format!(
                "[libdefaults]\n\
                 \x20   default_realm = {REALM}\n\
                 \x20   dns_lookup_realm = false\n\
                 \x20   dns_lookup_kdc = false\n\
                 \x20   rdns = false\n\
                 \x20   udp_preference_limit = 1\n\
                 [realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       kdc = 127.0.0.1:{port}\n\
                 \x20   }}\n\
                 [domain_realm]\n\
                 \x20   .example.test = {REALM}\n\
                 \x20   {HOST} = {REALM}\n"
            ),
        )
        .unwrap();
        let kdc_conf = dir.join("kdc.conf");
        std::fs::write(
            &kdc_conf,
            format!(
                "[realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       database_name = {dir}/principal\n\
                 \x20       key_stash_file = {dir}/stash\n\
                 \x20       acl_file = {dir}/kadm5.acl\n\
                 \x20       kdc_ports = {port}\n\
                 \x20       kdc_tcp_ports = {port}\n\
                 \x20   }}\n\
                 [logging]\n\
                 \x20   kdc = FILE:{dir}/kdc.log\n",
                dir = dir.display()
            ),
        )
        .unwrap();
        std::fs::write(dir.join("kadm5.acl"), "*/admin@EXAMPLE.TEST *\n").unwrap();
        let realm = Realm {
            dir: dir.to_path_buf(),
            krb5_conf,
            kdc_conf,
            keytab: dir.join("ldap.keytab"),
        };
        realm.run(
            &tools.kdb5_util,
            &["-r", REALM, "create", "-s", "-P", "master key password"],
        );
        for query in [
            format!("addprinc -pw \"{USER_PW}\" user"),
            format!("addprinc -randkey ldap/{HOST}"),
            format!("ktadd -k {} ldap/{HOST}", realm.keytab.display()),
        ] {
            realm.run(&tools.kadmin_local, &["-r", REALM, "-q", &query]);
        }
        realm
    }

    fn run(&self, tool: &Path, args: &[&str]) {
        let output = Command::new(tool)
            .args(args)
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {:?} failed:\n{}{}",
            tool.display(),
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn start_kdc(&self, tools: &Tools) -> KdcGuard {
        let child = Command::new(&tools.krb5kdc)
            .args(["-r", REALM, "-n"])
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        KdcGuard { child }
    }

    fn await_ready(&self, tools: &Tools) {
        let scratch = self.dir.join("cc-ready");
        for attempt in 0.. {
            let mut child = Command::new(&tools.kinit)
                .args(["-c", &format!("FILE:{}", scratch.display()), "user"])
                .env("KRB5_CONFIG", &self.krb5_conf)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(USER_PW.as_bytes()).unwrap();
            if child.wait().unwrap().success() {
                return;
            }
            assert!(attempt < 100, "KDC never became ready; log:\n{}", self.kdc_log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn kdc_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("kdc.log")).unwrap_or_default()
    }
}

struct KdcGuard {
    child: Child,
}

impl Drop for KdcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
