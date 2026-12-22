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

use truenas_krb5::kinit_password;
use truenas_ktls::Connector;
use truenas_ldap::client::{
    self, Attribute, Entry, Extended, Found, Ldap, Loop, Modification, Options, Query, Resolver, Url,
};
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

const REALM: &str = "EXAMPLE.TEST";
const USER_PASSWORD: &str = "the user's password";

/// RFC 2696.
const PAGED: &str = "1.2.840.113556.1.4.319";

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

fn io_uring() -> bool {
    match client::new_loop(&Options::default()) {
        Ok(_) => true,
        Err(Error::Io(err))
            if matches!(
                err.raw_os_error(),
                Some(
                    truenas_ros::libc::ENOSYS
                        | truenas_ros::libc::EPERM
                        | truenas_ros::libc::EACCES
                        | truenas_ros::libc::ENOMEM
                )
            ) =>
        {
            false
        }
        Err(err) => panic!("the loop: {err}"),
    }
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
            assert!(!required(), "{REQUIRE} is set and there is no {tool}");
            truenas_testkit::ignored!(format!("no {tool} under {}", root.display()));
            return;
        }
    }
    if !io_uring() {
        assert!(!required(), "{REQUIRE} is set and there is no io_uring");
        truenas_testkit::ignored!("no io_uring");
        return;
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
            .env("KRB5_CONFIG", &kdc.krb5_conf)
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
    child: Child,
    krb5_conf: PathBuf,
    keytab: PathBuf,
}

impl Kdc {
    fn start(dir: &Path) -> Option<Kdc> {
        let locate = |name: &str| {
            let path = std::env::var_os("PATH").unwrap_or_default();
            std::env::split_paths(&path)
                .chain(["/usr/sbin".into(), "/sbin".into()])
                .map(|dir| dir.join(name))
                .find(|tool| tool.is_file())
        };
        let kdb5_util = locate("kdb5_util")?;
        let kadmin = locate("kadmin.local")?;
        let krb5kdc = locate("krb5kdc")?;

        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        let krb5_conf = dir.join("krb5.conf");
        fs::write(
            &krb5_conf,
            format!(
                "[libdefaults]\n\
                 \x20   default_realm = {REALM}\n\
                 \x20   dns_lookup_realm = false\n\
                 \x20   dns_lookup_kdc = false\n\
                 \x20   dns_canonicalize_hostname = false\n\
                 \x20   qualify_shortname = \"\"\n\
                 \x20   rdns = false\n\
                 \x20   udp_preference_limit = 1\n\
                 [realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       kdc = 127.0.0.1:{port}\n\
                 \x20   }}\n"
            ),
        )
        .unwrap();
        let kdc_conf = dir.join("kdc.conf");
        fs::write(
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
        fs::write(dir.join("kadm5.acl"), "").unwrap();

        let keytab = dir.join("ldap.keytab");
        let run = |tool: &Path, args: &[&str]| {
            let done = Command::new(tool)
                .args(args)
                .env("KRB5_CONFIG", &krb5_conf)
                .env("KRB5_KDC_PROFILE", &kdc_conf)
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                done.status.success(),
                "{} {args:?}: {}{}",
                tool.display(),
                String::from_utf8_lossy(&done.stdout),
                String::from_utf8_lossy(&done.stderr),
            );
        };
        run(&kdb5_util, &["-r", REALM, "create", "-s", "-P", "master key"]);
        for query in [
            format!("addprinc -pw \"{USER_PASSWORD}\" user"),
            "addprinc -randkey ldap/localhost".to_owned(),
            format!("ktadd -k {} ldap/localhost", keytab.display()),
        ] {
            run(&kadmin, &["-r", REALM, "-q", &query]);
        }

        let child = Command::new(krb5kdc)
            .args(["-r", REALM, "-n"])
            .env("KRB5_CONFIG", &krb5_conf)
            .env("KRB5_KDC_PROFILE", &kdc_conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut kdc = Kdc {
            child,
            krb5_conf,
            keytab,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            let gone = kdc.child.try_wait().unwrap();
            assert!(
                gone.is_none() && Instant::now() < deadline,
                "the KDC did not serve ({gone:?}): {}",
                fs::read_to_string(dir.join("kdc.log")).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        Some(kdc)
    }
}

impl Drop for Kdc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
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
        fs::write(dir.join("data.ldif"), ldif()).unwrap();
        let conf = dir.join("slapd.conf");
        let schema = root.join("etc/ldap/schema");
        let mut text = format!(
            "include {schema}/core.schema\n\
             include {schema}/cosine.schema\n\
             include {schema}/inetorgperson.schema\n\
             modulepath {modules}\n\
             moduleload back_mdb\n\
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
             directory {dir}/db\n",
            dir = dir.display(),
        ));
        fs::write(&conf, text).unwrap();
        let loaded = Command::new(root.join("usr/sbin/slapadd"))
            .env("LDAPNOINIT", "1")
            .arg("-f")
            .arg(&conf)
            .arg("-l")
            .arg(dir.join("data.ldif"))
            .output()
            .unwrap();
        assert!(
            loaded.status.success(),
            "slapadd: {}",
            String::from_utf8_lossy(&loaded.stderr)
        );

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
                    .env("KRB5_CONFIG", &kdc.krb5_conf)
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
    let mut lp = lp.borrow_mut();
    let slot: Rc<RefCell<Option<T>>> = Rc::default();
    let put = Rc::clone(&slot);
    start(&mut lp, Box::new(move |_, value| *put.borrow_mut() = Some(value)));
    assert!(slot.borrow().is_none(), "a callback ran before its call returned");
    let deadline = Instant::now() + Duration::from_secs(60);
    while slot.borrow().is_none() {
        assert!(Instant::now() < deadline, "no answer within a minute");
        lp.turn(Some(Duration::from_millis(100))).unwrap();
    }
    slot.take().unwrap()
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
                    seen.borrow_mut().push(page);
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
    truenas_testkit::check!("changes", || changes(&ldap));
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
