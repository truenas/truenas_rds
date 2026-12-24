// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The client's connections on a loop against a throwaway directory server.

#![cfg(feature = "client")]

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};
use truenas_testkit::kdc::{Daemon, REALM, Realm, Tools};

use truenas_krb5::kinit_password;
use truenas_ktls::Connector;
use truenas_ldap::client::{
    self, Attribute, Done, Entry, Extended, Found, Ldap, Loop, Modification, Options, Query, Resolver,
    Streamed, Url,
};
use truenas_ldap::controls::{
    self, DEREF, DerefRes, DerefSpec, PasswordPolicy, PolicyError, PolicyWarning, SORT_REQUEST, SYNC_INFO,
    SYNC_REQUEST, SortKey, SortResult, SyncDone, SyncInfo, SyncMode, SyncRequest, SyncState, SyncStateKind,
    VLV_REQUEST, VlvRequest, VlvResponse, VlvTarget, deref, sort,
};
use truenas_ldap::schema::{Kind, RootDse, Subschema};
use truenas_ldap::syntax::{DirectoryString, Syntax};
use truenas_ldap::{Control, Error, Protection, ResultCode, Scope};

const CHILD: &str = "TRUENAS_LDAP_SLAPD_CHILD";
const DONE: &str = "TRUENAS_LDAP_TEST_DONE";
const SLAPD_LOG: &str = "TRUENAS_LDAP_TEST_SLAPD_LOG";
const REQUIRE: &str = "TRUENAS_LDAP_REQUIRE_SLAPD";
const ROOT: &str = "TRUENAS_LDAP_SLAPD_ROOT";
const URI: &str = "TRUENAS_LDAP_TEST_URI";
const SOCKET_URI: &str = "TRUENAS_LDAP_TEST_SOCKET_URI";
const TLS_URI: &str = "TRUENAS_LDAP_TEST_TLS_URI";
const CA_FILE: &str = "TRUENAS_LDAP_TEST_CA";
const OTHER_CA_FILE: &str = "TRUENAS_LDAP_TEST_OTHER_CA";
const CLIENT_CERT: &str = "TRUENAS_LDAP_TEST_CLIENT_CERT";
const CLIENT_KEY: &str = "TRUENAS_LDAP_TEST_CLIENT_KEY";
const KERBEROS_URI: &str = "TRUENAS_LDAP_TEST_KERBEROS_URI";

const BASE: &str = "dc=ldap,dc=test";
const PEOPLE: &str = "ou=people,dc=ldap,dc=test";
const ADMIN: &str = "cn=admin,dc=ldap,dc=test";
const PASSWORD: &str = "the suite's password";

const USER_PASSWORD: &str = "the user's password";

/// RFC 2696.
const PAGED: &str = "1.2.840.113556.1.4.319";

const POLICY_BASE: &str = "dc=policy,dc=test";

const POLICY_PASSWORD: &str = "the policy users' password";

const EXPIRING_SINCE: &str = "20200101000000Z";
const EXPIRING_MAX_AGE: i64 = 631_152_000;
const EXPIRES_AT: i64 = 2_208_988_800;

fn ldif() -> String {
    let mut text = format!(
        "dn: {BASE}\n\
         objectClass: dcObject\n\
         objectClass: organization\n\
         dc: ldap\n\
         o: ldap\n\
         \n\
         dn: {PEOPLE}\n\
         objectClass: organizationalUnit\n\
         ou: people\n\
         \n\
         dn: uid=photo,{PEOPLE}\n\
         objectClass: inetOrgPerson\n\
         uid: photo\n\
         cn: Photo\n\
         sn: Graph\n\
         jpegPhoto:: /9gA/wABAgM=\n\
         \n"
    );
    for n in 1..=7 {
        text.push_str(&format!(
            "dn: uid=user{n},{PEOPLE}\n\
             objectClass: inetOrgPerson\n\
             uid: user{n}\n\
             cn: User {n}\n\
             sn: Number {n}\n\
             mail: user{n}@ldap.test\n\
             mail: u{n}@ldap.test\n\
             \n"
        ));
    }
    text
}

/// draft-behera-ldap-password-policy-11 §5.2 and §5.3.
fn policy_ldif() -> String {
    let mut text = format!(
        "dn: {POLICY_BASE}\n\
         objectClass: dcObject\n\
         objectClass: organization\n\
         dc: policy\n\
         o: policy\n\
         \n"
    );
    for (name, policy, state) in [
        (
            "grace",
            "pwdMaxAge: 86400\npwdGraceAuthNLimit: 2\n",
            "pwdChangedTime: 20000101000000Z\n",
        ),
        (
            "expired",
            "pwdMaxAge: 86400\npwdGraceAuthNLimit: 0\n",
            "pwdChangedTime: 20000101000000Z\n",
        ),
        (
            "locked",
            "pwdLockout: TRUE\npwdMaxFailure: 3\n",
            "pwdAccountLockedTime: 000001010000Z\n",
        ),
        ("reset", "pwdMustChange: TRUE\n", "pwdReset: TRUE\n"),
        (
            "expiring",
            &format!("pwdMaxAge: {EXPIRING_MAX_AGE}\npwdExpireWarning: {EXPIRING_MAX_AGE}\n"),
            &format!("pwdChangedTime: {EXPIRING_SINCE}\n"),
        ),
    ] {
        text.push_str(&format!(
            "dn: cn={name}-policy,{POLICY_BASE}\n\
             objectClass: device\n\
             objectClass: pwdPolicy\n\
             cn: {name}-policy\n\
             pwdAttribute: userPassword\n\
             {policy}\
             \n\
             dn: cn={name},{POLICY_BASE}\n\
             objectClass: person\n\
             cn: {name}\n\
             sn: {name}\n\
             userPassword: {POLICY_PASSWORD}\n\
             pwdPolicySubentry: cn={name}-policy,{POLICY_BASE}\n\
             {state}\
             \n"
        ));
    }
    text
}

fn required() -> bool {
    std::env::var_os(REQUIRE).is_some_and(|v| v == "1")
}

fn part<T>(part: Option<T>, step: &str, missing: &str) -> Option<T> {
    if part.is_none() {
        assert!(!required(), "{REQUIRE} is set and there is no {missing}");
        truenas_testkit::ignored!(step, format!("no {missing}"));
    }
    part
}

#[test]
fn slapd() {
    if std::env::var_os(CHILD).is_some() {
        child();
        fs::write(std::env::var_os(DONE).unwrap(), b"").unwrap();
        return;
    }
    let root = std::env::var_os(ROOT)
        .map(PathBuf::from)
        .unwrap_or_else(|| "/".into());
    for tool in ["slapd", "slapadd"] {
        if !root.join("usr/sbin").join(tool).is_file() {
            return truenas_testkit::skip!(REQUIRE, format!("no {tool} under {}", root.display()));
        }
    }
    if truenas_testkit::event_loop::new_loop().is_none() {
        return truenas_testkit::skip!(REQUIRE, "no io_uring");
    }

    let dir = tempfile::tempdir().unwrap();
    let tls = part(Tls::make(dir.path()), "tls", "openssl");
    let kdc = part(Kdc::start(dir.path()), "kerberos", "MIT KDC tools");
    let server = Slapd::start(&root, dir.path(), tls.as_ref(), kdc.as_ref());

    let mut child = Command::new(std::env::current_exe().unwrap());
    child
        .args(["--test-threads=1", "--nocapture", "--exact", "slapd"])
        .env(CHILD, "1")
        .env(SLAPD_LOG, dir.path().join("slapd.out"))
        .env(URI, format!("ldap://127.0.0.1:{}", server.port))
        .env(SOCKET_URI, &server.socket_uri);
    if let Some(tls) = &tls {
        child
            .env(TLS_URI, format!("ldaps://127.0.0.1:{}", server.tls_port))
            .env(CA_FILE, &tls.certificate)
            .env(OTHER_CA_FILE, &tls.other)
            .env(CLIENT_CERT, &tls.client)
            .env(CLIENT_KEY, &tls.client_key);
    }
    if let Some(kdc) = &kdc {
        child
            .env(KERBEROS_URI, format!("ldap://localhost:{}", server.port))
            .env("KRB5_CONFIG", &kdc.realm.krb5_conf)
            .env("KRB5CCNAME", format!("FILE:{}", dir.path().join("cc").display()));
    }
    run(&mut child, &dir.path().join("done"));
}

fn run(child: &mut Command, done: &Path) {
    let dir = done.parent().unwrap();
    let mut running = child.env(DONE, done).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(300);
    let status = loop {
        if let Some(status) = running.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = running.kill();
            let _ = running.wait();
            panic!("the child was still running after five minutes");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(
        status.success(),
        "the child failed; slapd said:\n{}",
        fs::read_to_string(dir.join("slapd.out")).unwrap_or_default()
    );
    assert!(done.exists(), "the child ran no test");
}

struct Tls {
    certificate: PathBuf,
    key: PathBuf,
    other: PathBuf,
    client: PathBuf,
    client_key: PathBuf,
}

impl Tls {
    fn make(dir: &Path) -> Option<Tls> {
        let made = |name: &str, subject: &str| {
            let certificate = dir.join(format!("{name}.pem"));
            let key = dir.join(format!("{name}.key"));
            let done = Command::new("openssl")
                .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes"])
                .args(["-days", "2", "-subj", subject])
                .args(["-addext", "subjectAltName=IP:127.0.0.1"])
                .arg("-keyout")
                .arg(&key)
                .arg("-out")
                .arg(&certificate)
                .output()
                .ok()?;
            assert!(
                done.status.success(),
                "openssl: {}",
                String::from_utf8_lossy(&done.stderr)
            );
            Some((certificate, key))
        };
        let (certificate, key) = made("server", "/CN=localhost")?;
        let (other, _) = made("other", "/CN=localhost")?;
        let (client, client_key) = made("client", "/CN=client")?;
        Some(Tls {
            certificate,
            key,
            other,
            client,
            client_key,
        })
    }
}

struct Kdc {
    realm: Realm,
    _daemon: Daemon,
    keytab: PathBuf,
}

impl Kdc {
    fn start(dir: &Path) -> Option<Kdc> {
        let tools = Tools::find()?;
        let realm = Realm::build(&tools, dir, None);
        let keytab = dir.join("ldap.keytab");
        for query in [
            format!("addprinc -pw \"{USER_PASSWORD}\" user"),
            "addprinc -randkey ldap/localhost".to_owned(),
            format!("ktadd -k {} ldap/localhost", keytab.display()),
        ] {
            realm.kadmin(&query);
        }
        let daemon = realm.start_kdc();
        Some(Kdc {
            realm,
            _daemon: daemon,
            keytab,
        })
    }
}

struct Slapd {
    child: Child,
    port: u16,
    tls_port: u16,
    socket_uri: String,
}

impl Slapd {
    fn start(root: &Path, dir: &Path, tls: Option<&Tls>, kdc: Option<&Kdc>) -> Slapd {
        fs::create_dir(dir.join("db")).unwrap();
        fs::create_dir(dir.join("policy")).unwrap();
        fs::write(dir.join("data.ldif"), ldif()).unwrap();
        fs::write(dir.join("policy.ldif"), policy_ldif()).unwrap();
        let conf = dir.join("slapd.conf");
        let schema = root.join("etc/ldap/schema");
        let mut text = format!(
            "include {schema}/core.schema\n\
             include {schema}/cosine.schema\n\
             include {schema}/inetorgperson.schema\n\
             modulepath {modules}\n\
             moduleload back_mdb\n\
             moduleload syncprov\n\
             moduleload deref\n\
             moduleload sssvlv\n\
             moduleload ppolicy\n\
             pidfile {dir}/slapd.pid\n\
             argsfile {dir}/slapd.args\n",
            schema = schema.display(),
            modules = root.join("usr/lib/ldap").display(),
            dir = dir.display(),
        );
        if let Some(tls) = tls {
            text.push_str(&format!(
                "TLSCertificateFile {}\nTLSCertificateKeyFile {}\n\
                 TLSCACertificateFile {}\nTLSVerifyClient try\n",
                tls.certificate.display(),
                tls.key.display(),
                tls.client.display(),
            ));
        }
        if kdc.is_some() {
            text.push_str(&format!("sasl-host localhost\nsasl-realm {REALM}\n"));
        }
        text.push_str(&format!(
            "database mdb\n\
             maxsize 16777216\n\
             suffix \"{BASE}\"\n\
             rootdn \"{ADMIN}\"\n\
             rootpw \"{PASSWORD}\"\n\
             directory {dir}/db\n\
             overlay syncprov\n\
             overlay deref\n\
             overlay sssvlv\n\
             database mdb\n\
             maxsize 16777216\n\
             suffix \"{POLICY_BASE}\"\n\
             directory {dir}/policy\n\
             overlay ppolicy\n\
             ppolicy_use_lockout\n",
            dir = dir.display(),
        ));
        fs::write(&conf, text).unwrap();
        for (base, ldif) in [(BASE, "data.ldif"), (POLICY_BASE, "policy.ldif")] {
            let loaded = Command::new(root.join("usr/sbin/slapadd"))
                .env("LDAPNOINIT", "1")
                .arg("-f")
                .arg(&conf)
                .arg("-b")
                .arg(base)
                .arg("-l")
                .arg(dir.join(ldif))
                .output()
                .unwrap();
            assert!(
                loaded.status.success(),
                "slapadd: {}",
                String::from_utf8_lossy(&loaded.stderr)
            );
        }

        let socket = dir.join("ldapi");
        let socket_uri = format!("ldapi://{}", socket.to_str().unwrap().replace('/', "%2F"));
        let free = || {
            TcpListener::bind("127.0.0.1:0")
                .and_then(|listener| listener.local_addr())
                .unwrap()
                .port()
        };
        let output = dir.join("slapd.out");
        for _ in 0..5 {
            let (port, tls_port) = (free(), free());
            let mut listen = format!("ldap://127.0.0.1:{port}/ {socket_uri}");
            if tls.is_some() {
                listen.push_str(&format!(" ldaps://127.0.0.1:{tls_port}/"));
            }
            let _ = fs::remove_file(dir.join("slapd.pid"));
            let _ = fs::remove_file(&socket);
            let log = fs::File::create(&output).unwrap();
            let mut command = Command::new(root.join("usr/sbin/slapd"));
            command
                .arg("-f")
                .arg(&conf)
                .arg("-h")
                .arg(listen)
                .args(["-d", "stats"])
                .env("LDAPNOINIT", "1")
                .env("KRB5RCACHEDIR", dir)
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log);
            if let Some(kdc) = kdc {
                command
                    .env("KRB5_CONFIG", &kdc.realm.krb5_conf)
                    .env("KRB5_KTNAME", format!("FILE:{}", kdc.keytab.display()));
            }
            let child = command.spawn().unwrap();
            let pid = child.id().to_string();
            let mut server = Slapd {
                child,
                port,
                tls_port,
                socket_uri: socket_uri.clone(),
            };
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let bound = fs::read_to_string(dir.join("slapd.pid")).is_ok_and(|text| text.trim() == pid);
                if bound && socket.exists() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return server;
                }
                let gone = server.child.try_wait().unwrap();
                let said = fs::read_to_string(&output).unwrap_or_default();
                if gone.is_some() && said.contains("Address already in use") {
                    break;
                }
                assert!(
                    gone.is_none() && Instant::now() < deadline,
                    "slapd did not serve ({gone:?}): {said}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        panic!("slapd found every port it was given in use");
    }
}

impl Drop for Slapd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type Shared = Rc<RefCell<Loop>>;

type Answer<T> = Box<dyn FnOnce(&mut Loop, T)>;

fn wait<T: 'static>(lp: &Shared, start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    truenas_testkit::event_loop::wait(&mut lp.borrow_mut(), start)
}

struct Conn {
    lp: Shared,
    ldap: Ldap,
}

impl Conn {
    fn open(lp: &Shared, uri: &str, connector: Option<&Connector>) -> Result<Conn, Error> {
        let url: Url = uri.parse()?;
        let resolver = Resolver::system()?;
        let ldap = wait(lp, |lp, done| {
            Ldap::connect(lp, &resolver, &url, connector, done);
        })?;
        Ok(Conn {
            lp: Rc::clone(lp),
            ldap,
        })
    }

    fn call<T: 'static>(&self, start: impl FnOnce(&mut Loop, Ldap, Answer<T>)) -> T {
        let ldap = self.ldap;
        wait(&self.lp, |lp, done| start(lp, ldap, done))
    }

    fn whoami(&self) -> Result<String, Error> {
        self.call(|lp, ldap, done| ldap.whoami(lp, done))
    }

    fn bind_anonymous(&self) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.bind_anonymous(lp, done))
    }

    fn bind_simple(&self, dn: &str, password: &str) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.bind_simple(lp, dn, password.as_bytes(), done))
    }

    fn bind_simple_with(&self, dn: &str, password: &str, controls: &[Control<'_>]) -> Result<Done, Error> {
        self.call(|lp, ldap, done| ldap.bind_simple_with(lp, dn, password.as_bytes(), controls, done))
    }

    fn bind_external(&self) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.bind_external(lp, done))
    }

    fn bind_gssapi(&self, ccache: Option<&str>) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.bind_gssapi(lp, ccache, done))
    }

    fn start_tls(&self, connector: &Connector) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.start_tls(lp, connector, done))
    }

    fn protection(&self) -> Protection {
        self.ldap.protection(&self.lp.borrow())
    }

    fn search(&self, query: &Query<'_>) -> Result<Found, Error> {
        self.call(|lp, ldap, done| ldap.search(lp, query, done))
    }

    fn pages(&self, query: &Query<'_>, size: u32, first: bool) -> Result<Vec<Vec<Entry>>, Error> {
        let pages: Rc<RefCell<Vec<Vec<Entry>>>> = Rc::default();
        let seen = Rc::clone(&pages);
        self.call(|lp, ldap, done| {
            ldap.pages(
                lp,
                query,
                size,
                move |lp, page, next| {
                    seen.borrow_mut().push(page.entries);
                    if first { next.stop(lp) } else { next.more(lp) }
                },
                done,
            );
        })?;
        Ok(pages.take())
    }

    fn values(&self, dn: &str, name: &str) -> Result<Vec<Vec<u8>>, Error> {
        self.call(|lp, ldap, done| ldap.values(lp, dn, name, done))
    }

    fn add(&self, dn: &str, attributes: &[Attribute]) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.add(lp, dn, attributes, done))
    }

    fn modify(&self, dn: &str, changes: &[Modification]) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.modify(lp, dn, changes, done))
    }

    fn delete(&self, dn: &str) -> Result<(), Error> {
        self.call(|lp, ldap, done| ldap.delete(lp, dn, done))
    }

    fn extended(&self, oid: &str, value: Option<&[u8]>) -> Result<Extended, Error> {
        self.call(|lp, ldap, done| ldap.extended(lp, oid, value, done))
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.ldap.close(&mut self.lp.borrow_mut());
    }
}

fn trusting(ca: &Path) -> Connector {
    Connector::builder().unwrap().ca_file(ca).unwrap().build()
}

fn accepting_any() -> Connector {
    Connector::builder().unwrap().accept_any_certificate().build()
}

fn child() {
    let lp: Shared = Rc::new(RefCell::new(client::new_loop(&Options::default()).unwrap()));
    let uri = std::env::var(URI).unwrap();
    let ldap = Conn::open(&lp, &uri, None).unwrap();

    truenas_testkit::check!("identities", || identities(&ldap));
    truenas_testkit::check!("entries", || entries(&ldap));
    truenas_testkit::check!("refusals", || refusals(&ldap));
    truenas_testkit::check!("pages", || pages(&ldap));
    truenas_testkit::check!("controls", || controls(&ldap));
    truenas_testkit::check!("over_the_socket", || over_the_socket(&lp));
    let tls_up = match std::env::var(TLS_URI) {
        Ok(tls_uri) => truenas_testkit::check!("tls", || tls(&lp, &uri, &tls_uri)),
        Err(_) => false,
    };
    if let Ok(kerberos_uri) = std::env::var(KERBEROS_URI) {
        truenas_testkit::check!("kerberos", || kerberos(&lp, &kerberos_uri, tls_up));
    }
    truenas_testkit::check!("simple_bind", || {
        let other = Conn::open(&lp, &uri, None).unwrap();
        ldap.bind_simple(ADMIN, PASSWORD).unwrap();
        assert_eq!(other.whoami().unwrap(), "");
        assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));
    });
    truenas_testkit::check!("password_policy", || password_policy(&lp, &uri));
    truenas_testkit::check!("changes", || changes(&ldap));
    truenas_testkit::check!("extensions", || extensions(&lp, &ldap));
    if truenas_testkit::under_memcheck() {
        truenas_testkit::ignored!("schema", "under memcheck");
    } else {
        truenas_testkit::check!("schema", || schema(&lp, &ldap));
    }
    truenas_testkit::check!("extended_operations", || extended_operations(&lp, &uri));
}

fn dns(found: &[Entry]) -> BTreeSet<String> {
    found.iter().map(|entry| entry.dn.clone()).collect()
}

fn with_uid() -> BTreeSet<String> {
    let mut all: BTreeSet<String> = (1..=7).map(|n| format!("uid=user{n},{PEOPLE}")).collect();
    all.insert(format!("uid=photo,{PEOPLE}"));
    all
}

fn identities(ldap: &Conn) {
    assert_eq!(ldap.whoami().unwrap(), "");
    ldap.bind_anonymous().unwrap();
    assert_eq!(ldap.whoami().unwrap(), "");

    ldap.bind_simple(ADMIN, PASSWORD).unwrap();
    assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));

    let err = ldap.bind_simple(ADMIN, "not the password").unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::INVALID_CREDENTIALS), "{err}");
    assert_eq!(ldap.whoami().unwrap(), "");
}

fn entries(ldap: &Conn) {
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");
    let found = ldap.search(&users).unwrap();
    assert_eq!(dns(&found.entries), with_uid());
    assert!(found.controls.is_empty());

    let everything = Query::new(BASE, Scope::Subtree, "(objectClass=*)");
    assert_eq!(ldap.search(&everything).unwrap().entries.len(), 10);
    let below = Query::new(BASE, Scope::OneLevel, "(objectClass=*)");
    let found = ldap.search(&below).unwrap();
    assert_eq!(dns(&found.entries), BTreeSet::from([PEOPLE.to_owned()]));
    let itself = Query::new(PEOPLE, Scope::Base, "(objectClass=*)");
    let found = ldap.search(&itself).unwrap();
    assert_eq!(dns(&found.entries), BTreeSet::from([PEOPLE.to_owned()]));
    let none = Query::new(BASE, Scope::Subtree, "(uid=nobody)");
    assert!(ldap.search(&none).unwrap().entries.is_empty());

    let dn = format!("uid=user3,{PEOPLE}");
    let one = Query {
        attributes: &["cn", "mail"],
        ..Query::new(&dn, Scope::Base, "(objectClass=*)")
    };
    let found = ldap.search(&one).unwrap();
    let [entry] = &found.entries[..] else {
        panic!("{found:?}");
    };
    assert_eq!(entry.dn, dn);
    assert_eq!(entry.attributes.len(), 2);
    assert_eq!(entry.first("cn"), Some("User 3"));
    let mut mail = entry.get("MAIL").unwrap().values.clone();
    mail.sort();
    let addresses = [b"u3@ldap.test".to_vec(), b"user3@ldap.test".to_vec()];
    assert_eq!(mail, addresses);
    assert!(entry.get("sn").is_none());
    let mut whole = ldap.values(&dn, "mail").unwrap();
    whole.sort();
    assert_eq!(whole, addresses);

    let dn = format!("uid=photo,{PEOPLE}");
    let photo = Query {
        attributes: &["jpegPhoto"],
        ..Query::new(&dn, Scope::Base, "(objectClass=*)")
    };
    let found = ldap.search(&photo).unwrap();
    assert_eq!(
        found.entries[0].get("jpegPhoto").unwrap().values,
        [[0xff, 0xd8, 0x00, 0xff, 0x00, 0x01, 0x02, 0x03]]
    );
    assert_eq!(found.entries[0].first("jpegPhoto"), None);

    let server = Query {
        attributes: &["namingContexts", "supportedControl"],
        ..Query::new("", Scope::Base, "(objectClass=*)")
    };
    let found = ldap.search(&server).unwrap();
    assert_eq!(found.entries[0].first("namingContexts"), Some(BASE));
    let supported = &found.entries[0].get("supportedControl").unwrap().values;
    assert!(supported.contains(&PAGED.as_bytes().to_vec()));
}

fn refusals(ldap: &Conn) {
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");

    let nowhere = format!("ou=nowhere,{BASE}");
    let missing = Query::new(&nowhere, Scope::Base, "(objectClass=*)");
    let err = ldap.search(&missing).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_OBJECT), "{err}");

    let limited = Query {
        size_limit: 3,
        ..users
    };
    let err = ldap.search(&limited).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::SIZE_LIMIT_EXCEEDED), "{err}");
    let roomy = Query {
        size_limit: 8,
        ..users
    };
    assert_eq!(ldap.search(&roomy).unwrap().entries.len(), 8);

    let broken = Query::new(BASE, Scope::Subtree, "(uid=");
    let err = ldap.search(&broken).unwrap_err();
    assert!(matches!(err, Error::Syntax { .. }), "{err}");

    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);
}

fn pages(ldap: &Conn) {
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");

    let pages = ldap.pages(&users, 3, false).unwrap();
    let sizes: Vec<usize> = pages.iter().map(Vec::len).collect();
    assert_eq!(sizes, [3, 3, 2]);
    let all: Vec<_> = pages.into_iter().flatten().collect();
    assert_eq!(all.len(), 8);
    assert_eq!(dns(&all), with_uid());

    let before = released();
    let sizes: Vec<usize> = ldap
        .pages(&users, 100, false)
        .unwrap()
        .iter()
        .map(Vec::len)
        .collect();
    assert_eq!(sizes, [8]);
    let none = Query::new(BASE, Scope::Subtree, "(uid=nobody)");
    assert_eq!(ldap.pages(&none, 3, false).unwrap().len(), 0);

    let nowhere = format!("ou=nowhere,{BASE}");
    let missing = Query::new(&nowhere, Scope::Subtree, "(uid=*)");
    let err = ldap.pages(&missing, 3, false).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_OBJECT), "{err}");

    // RFC 2696 §3.
    let first = ldap.pages(&users, 3, true).unwrap();
    assert_eq!(first.iter().map(Vec::len).collect::<Vec<_>>(), [3]);
    let deadline = Instant::now() + Duration::from_secs(10);
    while released() == before {
        assert!(Instant::now() < deadline, "slapd logged no release");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(released(), before + 1);
    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);
}

fn released() -> usize {
    let log = std::env::var_os(SLAPD_LOG).unwrap();
    fs::read_to_string(log)
        .unwrap_or_default()
        .matches("text=search abandoned by pagedResult size=0")
        .count()
}

/// RFC 4511 §4.1.11.
fn controls(ldap: &Conn) {
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");
    let unknown = |critical| {
        [Control {
            oid: "1.3.6.1.4.1.32473.1.2".into(),
            critical,
            value: Some(Cow::Borrowed(&[0x04, 0x00][..])),
        }]
    };

    let critical = unknown(true);
    let demanded = Query {
        controls: &critical,
        ..users
    };
    let err = ldap.search(&demanded).unwrap_err();
    assert_eq!(
        err.code(),
        Some(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION),
        "{err}"
    );

    let optional = unknown(false);
    let offered = Query {
        controls: &optional,
        ..users
    };
    assert_eq!(ldap.search(&offered).unwrap().entries.len(), 8);

    // RFC 2696. A sequence of the integer 3 and an empty cookie.
    let paged = [Control {
        oid: PAGED.into(),
        critical: true,
        value: Some(Cow::Borrowed(&[0x30, 0x05, 0x02, 0x01, 0x03, 0x04, 0x00][..])),
    }];
    let first = Query {
        controls: &paged,
        ..users
    };
    let found = ldap.search(&first).unwrap();
    assert_eq!(found.entries.len(), 3);
    let [answer] = &found.controls[..] else {
        panic!("{:?}", found.controls);
    };
    assert_eq!(answer.oid, PAGED);
    let value = answer.value.as_deref().unwrap();
    assert_eq!(value[0], 0x30, "{value:?}");
    assert!(value.len() > 7, "{value:?}");
}

/// draft-behera-ldap-password-policy-11 §8.1 and §9.1: a bind with the request control is answered with the
/// result and the warning or error of the account's state, and one without it gets no response control.
fn password_policy(lp: &Shared, uri: &str) {
    let ldap = Conn::open(lp, uri, None).unwrap();
    let asked = [controls::password_policy(false)];
    let bind = |name: &str, controls: &[Control<'_>]| {
        let done = ldap
            .bind_simple_with(&format!("cn={name},{POLICY_BASE}"), POLICY_PASSWORD, controls)
            .unwrap();
        let policy = PasswordPolicy::find(&done.controls).transpose().unwrap();
        (done.response.result().code, policy)
    };
    let answer = |warning, error| Some(PasswordPolicy { warning, error });
    // §8.1.2.3.1.
    assert_eq!(
        bind("grace", &asked),
        (
            ResultCode::SUCCESS,
            answer(Some(PolicyWarning::GraceAuthNsRemaining(1)), None)
        )
    );
    // §9.
    assert_eq!(bind("grace", &[]), (ResultCode::SUCCESS, None));
    // §8.1.2.3.2.
    assert_eq!(
        bind("expired", &asked),
        (
            ResultCode::INVALID_CREDENTIALS,
            answer(None, Some(PolicyError::PasswordExpired))
        )
    );
    // §8.1.1.
    assert_eq!(
        bind("locked", &asked),
        (
            ResultCode::INVALID_CREDENTIALS,
            answer(None, Some(PolicyError::AccountLocked))
        )
    );
    // §8.1.2.2.
    assert_eq!(
        bind("reset", &asked),
        (
            ResultCode::SUCCESS,
            answer(None, Some(PolicyError::ChangeAfterReset))
        )
    );
    // §8.1.2.4.
    let before = now();
    let (code, policy) = bind("expiring", &asked);
    let after = now();
    assert_eq!(code, ResultCode::SUCCESS);
    let Some(PasswordPolicy {
        warning: Some(PolicyWarning::TimeBeforeExpiration(left)),
        error: None,
    }) = policy
    else {
        panic!("{policy:?}");
    };
    assert!(
        (EXPIRES_AT - after..=EXPIRES_AT - before).contains(&i64::from(left)),
        "{left}"
    );
}

fn now() -> i64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(since.as_secs()).unwrap()
}

fn over_the_socket(lp: &Shared) {
    let me = fs::metadata("/proc/self").unwrap();
    let ldap = Conn::open(lp, &std::env::var(SOCKET_URI).unwrap(), None).unwrap();
    ldap.bind_external().unwrap();
    assert_eq!(
        ldap.whoami().unwrap(),
        format!(
            "dn:gidNumber={}+uidNumber={},cn=peercred,cn=external,cn=auth",
            me.gid(),
            me.uid()
        )
    );
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");
    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);

    // RFC 4513 §5.2.3.
    let tcp = Conn::open(lp, &std::env::var(URI).unwrap(), None).unwrap();
    let err = tcp.bind_external().unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::AUTH_METHOD_NOT_SUPPORTED), "{err}");
}

fn untrusted<T>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Tls(truenas_ktls::Error::Certificate(_))))
}

fn tls(lp: &Shared, uri: &str, tls_uri: &str) -> bool {
    let ca = PathBuf::from(std::env::var(CA_FILE).unwrap());
    let other = PathBuf::from(std::env::var(OTHER_CA_FILE).unwrap());
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");

    match Conn::open(lp, tls_uri, Some(&accepting_any())) {
        Ok(_) => {}
        Err(Error::Tls(truenas_ktls::Error::NotEngaged { .. })) => {
            part(None::<()>, "ktls", "kernel TLS");
            return false;
        }
        Err(err) => panic!("the kernel TLS probe: {err}"),
    }

    let ldap = Conn::open(lp, tls_uri, Some(&trusting(&ca))).unwrap();
    ldap.bind_simple(ADMIN, PASSWORD).unwrap();
    assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));
    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);
    assert_eq!(ldap.protection(), Protection::None);

    assert!(untrusted(Conn::open(lp, tls_uri, Some(&trusting(&other)))));
    let system = Connector::builder().unwrap().build();
    assert!(untrusted(Conn::open(lp, tls_uri, Some(&system))));

    let ldap = Conn::open(lp, uri, None).unwrap();
    ldap.start_tls(&trusting(&ca)).unwrap();
    ldap.bind_simple(ADMIN, PASSWORD).unwrap();
    assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));
    assert!(matches!(ldap.start_tls(&trusting(&ca)), Err(Error::State(_))));
    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);

    let ldap = Conn::open(lp, uri, None).unwrap();
    assert!(untrusted(ldap.start_tls(&trusting(&other))));

    let ldap = Conn::open(lp, uri, None).unwrap();
    ldap.start_tls(&accepting_any()).unwrap();
    ldap.bind_simple(ADMIN, PASSWORD).unwrap();
    assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));

    client_certificate(lp, tls_uri, &ca);
    true
}

fn client_certificate(lp: &Shared, tls_uri: &str, ca: &Path) {
    let certificate = PathBuf::from(std::env::var(CLIENT_CERT).unwrap());
    let key = PathBuf::from(std::env::var(CLIENT_KEY).unwrap());

    let presenting = Connector::builder()
        .unwrap()
        .ca_file(ca)
        .unwrap()
        .client_certificate(&certificate, &key)
        .unwrap()
        .build();
    let ldap = Conn::open(lp, tls_uri, Some(&presenting)).unwrap();
    ldap.bind_external().unwrap();
    assert_eq!(ldap.whoami().unwrap(), "dn:cn=client");
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");
    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);

    let ldap = Conn::open(lp, tls_uri, Some(&trusting(ca))).unwrap();
    let err = ldap.bind_external().unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::AUTH_METHOD_NOT_SUPPORTED), "{err}");
}

fn sorted_values(ldap: &Conn, dn: &str, name: &str) -> Option<Vec<Vec<u8>>> {
    let one = Query {
        attributes: &[name],
        ..Query::new(dn, Scope::Base, "(objectClass=*)")
    };
    match ldap.search(&one) {
        Ok(found) => {
            let mut values = found.entries[0]
                .get(name)
                .map(|attribute| attribute.values.clone())
                .unwrap_or_default();
            values.sort();
            Some(values)
        }
        Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => None,
        Err(err) => panic!("{dn}: {err}"),
    }
}

fn attribute(name: &str, values: &[&[u8]]) -> Attribute {
    Attribute {
        name: name.into(),
        values: values.iter().map(|value| value.to_vec()).collect(),
    }
}

/// RFC 4511 §4.6 to §4.8.
fn changes(ldap: &Conn) {
    let ou = format!("ou=changes,{BASE}");
    let dn = format!("uid=added,{ou}");
    let mail = |values: &[&str]| -> Option<Vec<Vec<u8>>> {
        let mut values: Vec<Vec<u8>> = values.iter().map(|v| v.as_bytes().to_vec()).collect();
        values.sort();
        Some(values)
    };

    ldap.add(
        &ou,
        &[
            attribute("objectClass", &[b"organizationalUnit"]),
            attribute("ou", &[b"changes"]),
        ],
    )
    .unwrap();
    let photo: &[u8] = &[0x00, 0xff, 0x80, 0x0a];
    let person = [
        attribute("objectClass", &[b"inetOrgPerson"]),
        attribute("uid", &[b"added"]),
        attribute("cn", &[b"Added"]),
        attribute("sn", &[b"Person"]),
        attribute("mail", &[b"one@ldap.test", b"two@ldap.test"]),
        attribute("jpegPhoto", &[photo]),
    ];
    ldap.add(&dn, &person).unwrap();
    assert_eq!(
        sorted_values(ldap, &dn, "mail"),
        mail(&["one@ldap.test", "two@ldap.test"])
    );
    assert_eq!(sorted_values(ldap, &dn, "jpegPhoto"), Some(vec![photo.to_vec()]));
    let err = ldap.add(&dn, &person).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::ENTRY_ALREADY_EXISTS), "{err}");

    ldap.modify(
        &dn,
        &[Modification::Add(attribute("mail", &[b"three@ldap.test"]))],
    )
    .unwrap();
    assert_eq!(
        sorted_values(ldap, &dn, "mail"),
        mail(&["one@ldap.test", "three@ldap.test", "two@ldap.test"])
    );
    let err = ldap
        .modify(&dn, &[Modification::Add(attribute("mail", &[b"one@ldap.test"]))])
        .unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS), "{err}");

    ldap.modify(
        &dn,
        &[Modification::Delete(attribute("mail", &[b"two@ldap.test"]))],
    )
    .unwrap();
    assert_eq!(
        sorted_values(ldap, &dn, "mail"),
        mail(&["one@ldap.test", "three@ldap.test"])
    );
    let err = ldap
        .modify(
            &dn,
            &[Modification::Delete(attribute("mail", &[b"two@ldap.test"]))],
        )
        .unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_ATTRIBUTE), "{err}");

    let err = ldap
        .modify(
            &dn,
            &[
                Modification::Add(attribute("mail", &[b"four@ldap.test"])),
                Modification::Delete(attribute("mail", &[b"two@ldap.test"])),
            ],
        )
        .unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_ATTRIBUTE), "{err}");
    assert_eq!(
        sorted_values(ldap, &dn, "mail"),
        mail(&["one@ldap.test", "three@ldap.test"])
    );

    ldap.modify(
        &dn,
        &[
            Modification::Replace(attribute("mail", &[b"five@ldap.test"])),
            Modification::Add(attribute("mail", &[b"six@ldap.test"])),
            Modification::Replace(attribute("cn", &[b"Changed"])),
        ],
    )
    .unwrap();
    assert_eq!(
        sorted_values(ldap, &dn, "mail"),
        mail(&["five@ldap.test", "six@ldap.test"])
    );
    assert_eq!(sorted_values(ldap, &dn, "cn"), Some(vec![b"Changed".to_vec()]));

    ldap.modify(&dn, &[Modification::Delete(attribute("mail", &[]))])
        .unwrap();
    assert_eq!(sorted_values(ldap, &dn, "mail"), Some(vec![]));
    ldap.modify(&dn, &[Modification::Replace(attribute("jpegPhoto", &[]))])
        .unwrap();
    assert_eq!(sorted_values(ldap, &dn, "jpegPhoto"), Some(vec![]));
    ldap.modify(&dn, &[Modification::Replace(attribute("mail", &[]))])
        .unwrap();

    let err = ldap.delete(&ou).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NOT_ALLOWED_ON_NON_LEAF), "{err}");
    ldap.delete(&dn).unwrap();
    assert_eq!(sorted_values(ldap, &dn, "uid"), None);
    let err = ldap.delete(&dn).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_OBJECT), "{err}");
    ldap.delete(&ou).unwrap();
    assert_eq!(sorted_values(ldap, &ou, "ou"), None);
}

fn extended_operations(lp: &Shared, uri: &str) {
    const WHO_AM_I: &str = "1.3.6.1.4.1.4203.1.11.3";
    const PASSWORD_MODIFY: &str = "1.3.6.1.4.1.4203.1.11.1";
    let user = format!("uid=user1,{PEOPLE}");

    // RFC 4532 §2.
    let ldap = Conn::open(lp, uri, None).unwrap();
    ldap.bind_simple(ADMIN, PASSWORD).unwrap();
    let answer = ldap.extended(WHO_AM_I, None).unwrap();
    assert_eq!(answer.oid, None);
    assert_eq!(answer.value, Some(format!("dn:{ADMIN}").into_bytes()));
    assert!(answer.controls.is_empty());

    // RFC 3062 §2. PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0] OCTET STRING OPTIONAL,
    // oldPasswd [1] ..., newPasswd [2] ... }.
    let mut request = vec![0x30, 0x00, 0x80, user.len() as u8];
    request.extend_from_slice(user.as_bytes());
    request.extend_from_slice(&[0x82, 9]);
    request.extend_from_slice(b"first one");
    request[1] = (request.len() - 2) as u8;
    let answer = ldap.extended(PASSWORD_MODIFY, Some(&request)).unwrap();
    // RFC 3062 §2.
    assert_eq!(answer.oid, None);
    assert_eq!(answer.value, None);
    let bound = Conn::open(lp, uri, None).unwrap();
    bound.bind_simple(&user, "first one").unwrap();
    assert_eq!(bound.whoami().unwrap(), format!("dn:{user}"));

    // RFC 3062 §2. PasswdModifyResponseValue ::= SEQUENCE { genPasswd [0] OCTET STRING OPTIONAL }.
    let mut request = vec![0x30, 0x00, 0x80, user.len() as u8];
    request.extend_from_slice(user.as_bytes());
    request[1] = (request.len() - 2) as u8;
    let answer = ldap.extended(PASSWORD_MODIFY, Some(&request)).unwrap();
    let value = answer.value.unwrap();
    assert_eq!(value[0], 0x30, "{value:?}");
    assert_eq!(usize::from(value[1]), value.len() - 2, "{value:?}");
    assert_eq!(value[2], 0x80, "{value:?}");
    assert_eq!(usize::from(value[3]), value.len() - 4, "{value:?}");
    let made = String::from_utf8(value[4..].to_vec()).unwrap();
    let err = bound.bind_simple(&user, "first one").unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::INVALID_CREDENTIALS), "{err}");
    bound.bind_simple(&user, &made).unwrap();

    // RFC 4511 §4.12.
    let err = ldap.extended("1.3.6.1.4.1.32473.1.3", None).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::PROTOCOL_ERROR), "{err}");
    assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));
}

fn kerberos(lp: &Shared, uri: &str, tls_up: bool) {
    let ldap = Conn::open(lp, uri, None).unwrap();
    let mechanisms = Query {
        attributes: &["supportedSASLMechanisms"],
        ..Query::new("", Scope::Base, "(objectClass=*)")
    };
    let found = ldap.search(&mechanisms).unwrap();
    let offered = found.entries[0]
        .get("supportedSASLMechanisms")
        .is_some_and(|a| a.values.contains(&b"GSSAPI".to_vec()));
    if part(offered.then_some(()), "gssapi", "GSSAPI mechanism in slapd").is_none() {
        return;
    }

    let err = ldap.bind_gssapi(None).unwrap_err();
    assert!(matches!(err, Error::Gss(_)), "{err}");
    assert_eq!(ldap.whoami().unwrap(), "");

    let principal = "dn:uid=user,cn=example.test,cn=gssapi,cn=auth";
    let named = kinit_password("user", USER_PASSWORD, Some("MEMORY:slapd")).unwrap();
    let ldap = Conn::open(lp, uri, None).unwrap();
    ldap.bind_gssapi(Some("MEMORY:slapd")).unwrap();
    assert_eq!(ldap.whoami().unwrap(), principal);
    named.destroy().unwrap();

    kinit_password("user", USER_PASSWORD, None).unwrap();
    let ldap = Conn::open(lp, uri, None).unwrap();
    ldap.bind_gssapi(None).unwrap();
    assert_eq!(ldap.whoami().unwrap(), principal);
    assert_eq!(ldap.protection(), Protection::Confidentiality);
    let users = Query::new(BASE, Scope::Subtree, "(uid=*)");
    assert_eq!(ldap.search(&users).unwrap().entries.len(), 8);
    assert_eq!(ldap.pages(&users, 5, false).unwrap().len(), 2);

    if tls_up {
        let over_tls = Conn::open(lp, uri, None).unwrap();
        over_tls.start_tls(&accepting_any()).unwrap();
        over_tls.bind_gssapi(None).unwrap();
        assert_eq!(over_tls.whoami().unwrap(), principal);
        assert_eq!(over_tls.protection(), Protection::None);
        assert_eq!(over_tls.search(&users).unwrap().entries.len(), 8);
    }
}

type Ended = Result<Vec<Control<'static>>, Error>;

fn stream(lp: &Shared, ldap: &Conn, query: &Query<'_>) -> (Vec<Streamed>, Vec<Control<'static>>) {
    let seen: Rc<RefCell<Vec<Streamed>>> = Rc::default();
    let each = Rc::clone(&seen);
    let done: Result<Vec<Control<'static>>, Error> = wait(lp, |lp, done| {
        ldap.ldap.search_each(
            lp,
            query,
            move |_, streamed| each.borrow_mut().push(streamed),
            done,
        );
    });
    let streamed = seen.borrow_mut().drain(..).collect();
    (streamed, done.unwrap())
}

fn states(streamed: &[Streamed]) -> Vec<(String, SyncStateKind)> {
    streamed
        .iter()
        .filter_map(|streamed| match streamed {
            Streamed::Entry { entry, controls } => {
                let state = SyncState::find(controls).unwrap().unwrap();
                Some((entry.dn.clone(), state.state))
            }
            _ => None,
        })
        .collect()
}

/// RFC 2891, draft-ietf-ldapext-ldapv3-vlv-09, draft-masarati-ldap-deref-00 and RFC 4533 against slapd's
/// sssvlv, deref and syncprov overlays.
fn extensions(lp: &Shared, ldap: &Conn) {
    let key = |reverse| SortKey {
        attribute: "cn".into(),
        ordering_rule: Some("caseIgnoreOrderingMatch".into()),
        reverse,
    };
    let names = |found: &Found| -> Vec<String> {
        found
            .entries
            .iter()
            .map(|entry| entry.first("cn").unwrap().to_owned())
            .collect()
    };
    let users = Query {
        attributes: &["cn"],
        ..Query::new(PEOPLE, Scope::OneLevel, "(uid=user*)")
    };
    let down = [sort(&[key(true)], true).unwrap()];
    let found = ldap
        .search(&Query {
            controls: &down,
            ..users
        })
        .unwrap();
    let want: Vec<String> = (1..=7).rev().map(|n| format!("User {n}")).collect();
    assert_eq!(names(&found), want);
    assert_eq!(
        SortResult::find(&found.controls).unwrap().unwrap().result,
        ResultCode(0)
    );

    let window = VlvRequest {
        before: 0,
        after: 1,
        target: VlvTarget::ByOffset {
            offset: 3,
            content_count: 0,
        },
        context: None,
    };
    let viewed = [sort(&[key(false)], true).unwrap(), window.control(true).unwrap()];
    let found = ldap
        .search(&Query {
            controls: &viewed,
            ..users
        })
        .unwrap();
    assert_eq!(names(&found), ["User 3", "User 4"]);
    let response = VlvResponse::find(&found.controls).unwrap().unwrap();
    assert_eq!(
        (response.target_position, response.content_count, response.result),
        (3, 7, ResultCode(0))
    );

    let ou = format!("ou=groups,{BASE}");
    let group = format!("cn=team,{ou}");
    let member = |n: u32| format!("uid=user{n},{PEOPLE}");
    ldap.add(
        &ou,
        &[
            attribute("objectClass", &[b"organizationalUnit"]),
            attribute("ou", &[b"groups"]),
        ],
    )
    .unwrap();
    ldap.add(
        &group,
        &[
            attribute("objectClass", &[b"groupOfNames"]),
            attribute("cn", &[b"team"]),
            attribute("member", &[member(1).as_bytes(), member(2).as_bytes()]),
        ],
    )
    .unwrap();
    let derefs = [deref(
        &[DerefSpec {
            attribute: "member".into(),
            attributes: vec!["uid".into()],
        }],
        true,
    )
    .unwrap()];
    let (streamed, _) = stream(
        lp,
        ldap,
        &Query {
            attributes: &["cn"],
            controls: &derefs,
            ..Query::new(&group, Scope::Base, "(objectClass=*)")
        },
    );
    let [Streamed::Entry { controls, .. }] = streamed.as_slice() else {
        panic!("{streamed:?}");
    };
    let mut members: Vec<(String, Vec<u8>)> = DerefRes::find(controls)
        .unwrap()
        .unwrap()
        .into_iter()
        .map(|res| (res.dn.into_owned(), res.values[0].values[0].to_vec()))
        .collect();
    members.sort();
    assert_eq!(
        members,
        [(member(1), b"user1".to_vec()), (member(2), b"user2".to_vec())]
    );
    ldap.delete(&group).unwrap();
    ldap.delete(&ou).unwrap();

    let all = Query {
        attributes: &["mail"],
        ..Query::new(PEOPLE, Scope::OneLevel, "(uid=user*)")
    };
    let refresh = |cookie: Option<Vec<u8>>| {
        [SyncRequest {
            mode: SyncMode::RefreshOnly,
            cookie: cookie.map(Cow::Owned),
            reload_hint: false,
        }
        .control(true)]
    };
    let first = refresh(None);
    let (streamed, done) = stream(
        lp,
        ldap,
        &Query {
            controls: &first,
            ..all
        },
    );
    let initial = states(&streamed);
    assert_eq!(initial.len(), 7, "{initial:?}");
    assert!(
        initial.iter().all(|(_, state)| *state == SyncStateKind::Add),
        "{initial:?}"
    );
    let cookie = SyncDone::find(&done)
        .unwrap()
        .unwrap()
        .cookie
        .unwrap()
        .into_owned();
    let mail = |n: u32| Modification::Replace(attribute("mail", &[format!("moved{n}@ldap.test").as_bytes()]));
    ldap.modify(&member(1), &[mail(1)]).unwrap();
    let again = refresh(Some(cookie));
    let (streamed, done) = stream(
        lp,
        ldap,
        &Query {
            controls: &again,
            ..all
        },
    );
    let changed: Vec<_> = states(&streamed)
        .into_iter()
        .filter(|(_, state)| *state != SyncStateKind::Present)
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert_eq!(changed[0].0, member(1));
    let cookie = SyncDone::find(&done)
        .unwrap()
        .unwrap()
        .cookie
        .unwrap()
        .into_owned();

    let persist = [SyncRequest {
        mode: SyncMode::RefreshAndPersist,
        cookie: Some(Cow::Owned(cookie)),
        reload_hint: false,
    }
    .control(true)];
    let seen: Rc<RefCell<Vec<Streamed>>> = Rc::default();
    let each = Rc::clone(&seen);
    let ended: Rc<RefCell<Option<Ended>>> = Rc::default();
    let end = Rc::clone(&ended);
    let persisting = ldap
        .ldap
        .search_each(
            &mut lp.borrow_mut(),
            &Query {
                controls: &persist,
                ..all
            },
            move |_, streamed| each.borrow_mut().push(streamed),
            move |_, done| *end.borrow_mut() = Some(done),
        )
        .unwrap();
    let refreshed = || {
        seen.borrow().iter().any(|streamed| {
            matches!(
                streamed,
                Streamed::Intermediate { name: Some(name), value: Some(value), .. }
                    if name == SYNC_INFO
                        && matches!(
                            SyncInfo::decode(value),
                            Ok(SyncInfo::RefreshDelete { done: true, .. }
                                | SyncInfo::RefreshPresent { done: true, .. })
                        )
            )
        })
    };
    truenas_testkit::event_loop::turn_until(&mut lp.borrow_mut(), Duration::from_secs(10), refreshed);
    assert!(refreshed(), "{:?}", seen.borrow());
    ldap.modify(&member(2), &[mail(2)]).unwrap();
    let persisted = || states(&seen.borrow()).contains(&(member(2), SyncStateKind::Modify));
    truenas_testkit::event_loop::turn_until(&mut lp.borrow_mut(), Duration::from_secs(10), persisted);
    assert!(persisted(), "{:?}", seen.borrow());

    // RFC 3296 §2 and RFC 4533 §3.4.2: a referral object that joins the content comes as a reference with its
    // URIs, and one that leaves it as a reference with no URIs, each with its Sync State Control.
    let referral = format!("uid=userref,{PEOPLE}");
    let elsewhere = "ldap://elsewhere.test/uid=userref,ou=people,dc=ldap,dc=test";
    ldap.add(
        &referral,
        &[
            attribute("objectClass", &[b"referral", b"extensibleObject"]),
            attribute("uid", &[b"userref"]),
            attribute("ref", &[elsewhere.as_bytes()]),
        ],
    )
    .unwrap();
    let references = || -> Vec<(Vec<String>, SyncStateKind)> {
        seen.borrow()
            .iter()
            .filter_map(|streamed| match streamed {
                Streamed::Reference { uris, controls } => {
                    Some((uris.clone(), SyncState::find(controls).unwrap().unwrap().state))
                }
                _ => None,
            })
            .collect()
    };
    truenas_testkit::event_loop::turn_until(&mut lp.borrow_mut(), Duration::from_secs(10), || {
        !references().is_empty()
    });
    assert_eq!(
        references(),
        [(vec![elsewhere.to_owned()], SyncStateKind::Add)],
        "{:?}",
        seen.borrow()
    );
    let manage_dsa_it = Control {
        oid: "2.16.840.1.113730.3.4.2".into(),
        critical: true,
        value: None,
    };
    let deleted: Result<Done, Error> = ldap.call(|lp, ldap, done| {
        ldap.run(
            lp,
            move |session| session.delete(&referral, &[manage_dsa_it]),
            done,
        );
    });
    deleted.unwrap().response.result().success().unwrap();
    truenas_testkit::event_loop::turn_until(&mut lp.borrow_mut(), Duration::from_secs(10), || {
        references().len() == 2
    });
    assert_eq!(
        references().get(1),
        Some(&(Vec::new(), SyncStateKind::Delete)),
        "{:?}",
        seen.borrow()
    );
    persisting.abandon(&mut lp.borrow_mut());
    truenas_testkit::event_loop::turn_until(&mut lp.borrow_mut(), Duration::from_secs(10), || {
        ended.borrow().is_some()
    });
    assert!(matches!(
        ended.borrow_mut().take(),
        Some(Err(Error::State("the search was abandoned")))
    ));
    assert_eq!(ldap.whoami().unwrap(), format!("dn:{ADMIN}"));
}

/// RFC 4512 §5.1 and §4.4 against slapd, whose root DSE lists the controls of its overlays and whose whole
/// subschema parses.
fn schema(lp: &Shared, ldap: &Conn) {
    let dse: Result<RootDse, Error> = wait(lp, |lp, done| ldap.ldap.root_dse(lp, done));
    let dse = dse.unwrap();
    assert_eq!(dse.naming_contexts, [BASE, POLICY_BASE]);
    assert_eq!(dse.supported_versions, [3]);
    for control in [PAGED, SORT_REQUEST, VLV_REQUEST, DEREF, SYNC_REQUEST] {
        assert!(
            dse.supports_control(control),
            "{control}: {:?}",
            dse.supported_controls
        );
    }
    assert!(
        dse.supports_extension("1.3.6.1.4.1.4203.1.11.3"),
        "{:?}",
        dse.supported_extensions
    );
    let dn = dse.subschema_subentry.unwrap();
    let found: Result<Subschema, Error> = wait(lp, |lp, done| ldap.ldap.subschema(lp, &dn, done));
    let found = found.unwrap();
    assert!(
        found.attribute_types.len() > 100,
        "{}",
        found.attribute_types.len()
    );
    assert!(
        !found.object_classes.is_empty() && !found.matching_rules.is_empty() && !found.syntaxes.is_empty()
    );
    let cn = found.inherited("commonName").unwrap().unwrap();
    assert_eq!(
        (
            cn.oid.as_str(),
            cn.superior.as_deref(),
            cn.syntax.as_deref(),
            cn.equality.as_deref()
        ),
        (
            "2.5.4.3",
            Some("name"),
            Some(DirectoryString::OID),
            Some("caseIgnoreMatch")
        )
    );
    let person = found.object_class("inetOrgPerson").unwrap();
    assert_eq!(
        (person.superiors.as_slice(), person.kind),
        (&["organizationalPerson".to_owned()][..], Kind::Structural)
    );
    let syntax = found
        .syntaxes
        .iter()
        .find(|syntax| syntax.oid == DirectoryString::OID)
        .unwrap();
    assert_eq!(syntax.description.as_deref(), Some("Directory String"));
}
