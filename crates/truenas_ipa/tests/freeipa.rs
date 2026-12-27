// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The crate against a real FreeIPA server.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use truenas_testkit::live::{client_certificate, is_run, random_hex, run_tag, verify_count};
use truenas_testkit::under_memcheck;

use std::cell::RefCell;
use std::rc::Rc;

use truenas_ipa::api::{self, CertificateRequest, Issued, Reason};
use truenas_ipa::client::{Api, Ipa};
use truenas_ipa::{Error, Host, Keys, Service, SmbDomain};
use truenas_krb5::{Ccache, EncType, ErrCode, KeySpec, Keytab, kinit_keytab, kinit_password};
use truenas_ldap::client::{Attribute, Connector, Found, Ldap, Loop, Modification, Query, Resolver, Url};
use truenas_ldap::schema::{RootDse, Subschema};
use truenas_ldap::{Protection, ResultCode, Scope};
use truenas_testkit::event_loop::Answer;

const CHILD: &str = "TRUENAS_IPA_SUITE_CHILD";
const SSSD_ROOT: &str = "TRUENAS_IPA_SSSD_ROOT";
const DIR: &str = "TRUENAS_IPA_SUITE_DIR";
const REQUIRE: &str = "TRUENAS_IPA_REQUIRE_SERVER";
const VERIFY: &str = "TRUENAS_IPA_SUITE_VERIFY";

const PASSED: &str = "passed";

const PREFIX: &str = "tnipa-";
const DNS: &str = "TRUENAS_IPA_DNS";
const VIEW_UID: u32 = 1_990_001;
const VIEW_GID: u32 = 1_990_002;
const VIEW_GROUP_GID: u32 = 1_990_003;
const VIEW_HOME: &str = "/home/viewed";
const VIEW_SHELL: &str = "/bin/viewed";
const VIEW_GECOS: &str = "Viewed";

const STALE: u64 = 3600;

fn password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(|| format!("Tn-{}-0", random_hex(16)))
}

const AES256: EncType = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
const AES128: EncType = EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96;
const AES128_SHA2: EncType = EncType::ENCTYPE_AES128_CTS_HMAC_SHA256_128;
const AES256_SHA2: EncType = EncType::ENCTYPE_AES256_CTS_HMAC_SHA384_192;
const RC4: EncType = EncType::ENCTYPE_ARCFOUR_HMAC;

#[derive(Clone)]
struct Config {
    server: String,
    address: Option<String>,
    domain: String,
    realm: String,
    base: String,
    admin: String,
    password: String,
}

impl Config {
    fn from_env() -> Option<Config> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let server = var("TRUENAS_IPA_SERVER")?.to_ascii_lowercase();
        let password = var("TRUENAS_IPA_PASSWORD")?;
        let domain = var("TRUENAS_IPA_DOMAIN")
            .unwrap_or_else(|| server.split_once('.').map_or(&*server, |(_, d)| d).to_owned());
        let realm = var("TRUENAS_IPA_REALM").unwrap_or_else(|| domain.to_ascii_uppercase());
        let base = var("TRUENAS_IPA_BASE").unwrap_or_else(|| {
            domain
                .split('.')
                .map(|label| format!("dc={label}"))
                .collect::<Vec<_>>()
                .join(",")
        });
        Some(Config {
            server,
            address: var("TRUENAS_IPA_ADDRESS"),
            domain,
            realm,
            base,
            admin: var("TRUENAS_IPA_ADMIN").unwrap_or_else(|| "admin".into()),
            password,
        })
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("server", &self.server)
            .field("address", &self.address)
            .field("domain", &self.domain)
            .field("realm", &self.realm)
            .field("base", &self.base)
            .field("admin", &self.admin)
            .finish_non_exhaustive()
    }
}

fn required() -> bool {
    std::env::var_os(REQUIRE).is_some_and(|v| v == "1")
}

const NAMESPACE: &str = r#"set -e
mount --make-rprivate /
mount --bind "$1/hosts" /etc/hosts
exec "$2" --exact freeipa --nocapture --test-threads=1
"#;

const VERIFY_NAMESPACE: &str = r#"set -e
mount --make-rprivate /
mkdir -p /var/lib/sss
mount -t tmpfs -o mode=0755 tmpfs /var/lib/sss
mkdir /var/lib/sss/pipes /var/lib/sss/mc
mount --bind "$1" /var/lib/sss/pipes
exec "$2" --exact freeipa --nocapture --test-threads=1
"#;

fn build_for_verify(path: &Path) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    let settings = Settings::parse(&fs::read_to_string(path).unwrap()).unwrap();
    let secrets = Rc::new(Secrets::default());
    let outcome = match built(|lp, done| truenas_ds_cache::build(lp, &settings, secrets, done)) {
        Ok(_) => "ok".to_owned(),
        Err(err) => err.to_string(),
    };
    fs::write(path.with_extension("outcome"), outcome).unwrap();
}

fn verified(text: &str, pipes: &Path) -> String {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("verify.conf");
    fs::write(&settings, text).unwrap();
    fs::write(dir.path().join("verify.sh"), VERIFY_NAMESPACE).unwrap();
    let status = Command::new("unshare")
        .args(["--mount", "sh"])
        .arg(dir.path().join("verify.sh"))
        .arg(pipes)
        .arg(std::env::current_exe().unwrap())
        .env(VERIFY, &settings)
        .status()
        .unwrap();
    assert!(status.success(), "the build in its own namespace: {status}");
    fs::read_to_string(settings.with_extension("outcome")).unwrap()
}

#[test]
fn freeipa() {
    if let Some(settings) = std::env::var_os(VERIFY) {
        build_for_verify(Path::new(&settings));
        return;
    }
    if std::env::var_os(CHILD).is_some() {
        child();
        return;
    }
    let Some(config) = Config::from_env() else {
        return truenas_testkit::skip!(
            REQUIRE,
            "no server named by TRUENAS_IPA_SERVER and TRUENAS_IPA_PASSWORD"
        );
    };
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path();
    fs::write(
        t.join("krb5.conf"),
        format!(
            "[libdefaults]\n\
             \x20   default_realm = {realm}\n\
             \x20   dns_lookup_realm = false\n\
             \x20   dns_lookup_kdc = false\n\
             \x20   rdns = false\n\
             \x20   dns_canonicalize_hostname = false\n\
             \x20   qualify_shortname = \"\"\n\
             \x20   udp_preference_limit = 1\n\
             [realms]\n\
             \x20   {realm} = {{\n\
             \x20       kdc = {server}\n\
             \x20   }}\n\
             [domain_realm]\n\
             \x20   .{domain} = {realm}\n\
             \x20   {domain} = {realm}\n",
            realm = config.realm,
            server = config.server,
            domain = config.domain,
        ),
    )
    .unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut command = match &config.address {
        None => {
            let mut command = Command::new(&exe);
            command.args(["--exact", "freeipa", "--nocapture", "--test-threads=1"]);
            command
        }
        Some(address) => {
            if fs::metadata("/proc/self").unwrap().uid() != 0 {
                return truenas_testkit::skip!(REQUIRE, "a server named by its address needs root");
            }
            fs::write(
                t.join("hosts"),
                format!("127.0.0.1 localhost\n{address} {}\n", config.server),
            )
            .unwrap();
            fs::write(t.join("namespace.sh"), NAMESPACE).unwrap();
            let mut command = Command::new("unshare");
            command
                .args(["--mount", "sh"])
                .arg(t.join("namespace.sh"))
                .arg(t)
                .arg(&exe);
            command
        }
    };
    let status = command
        .env(CHILD, "1")
        .env(DIR, t)
        .env("KRB5_CONFIG", t.join("krb5.conf"))
        .env("KRB5CCNAME", format!("FILE:{}", t.join("cc").display()))
        .env_remove("KRB5_KTNAME")
        .status()
        .unwrap();
    assert!(status.success(), "the suite failed: {status}");
    assert!(t.join(PASSED).exists(), "the child ran no test");
}

type Shared = Rc<RefCell<Loop>>;

thread_local! {
    static LOOP: Shared =
        Rc::new(RefCell::new(truenas_testkit::event_loop::new_loop().expect("a loop, which needs io_uring")));
}

fn sync<T: 'static>(start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    let lp = LOOP.with(Rc::clone);
    let mut lp = lp.borrow_mut();
    truenas_testkit::event_loop::wait(&mut lp, start)
}

fn built<T: 'static>(start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    let lp = LOOP.with(Rc::clone);
    let mut lp = lp.borrow_mut();
    truenas_testkit::event_loop::wait_within(&mut lp, truenas_testkit::live::build_limit(), start)
}

#[derive(Clone, Copy)]
struct Conn(Ldap);

impl Conn {
    fn open(uri: &str, connector: Option<&Connector>) -> Result<Conn, truenas_ldap::Error> {
        let url: Url = uri.parse()?;
        let resolver = Resolver::system()?;
        sync(|lp, done| {
            Ldap::connect(lp, &resolver, &url, connector, done);
        })
        .map(Conn)
    }

    fn whoami(self) -> truenas_ldap::Result<String> {
        sync(|lp, done| self.0.whoami(lp, done))
    }

    fn bind_anonymous(self) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.bind_anonymous(lp, done))
    }

    fn bind_gssapi(self) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.bind_gssapi(lp, None, done))
    }

    fn protection(self) -> Protection {
        LOOP.with(|lp| self.0.protection(&lp.borrow()))
    }

    fn search(self, query: &Query<'_>) -> truenas_ldap::Result<Found> {
        sync(|lp, done| self.0.search(lp, query, done))
    }

    fn root_dse(self) -> truenas_ldap::Result<RootDse> {
        sync(|lp, done| self.0.root_dse(lp, done))
    }

    fn subschema(self, dn: &str) -> truenas_ldap::Result<Subschema> {
        sync(|lp, done| self.0.subschema(lp, dn, done))
    }

    fn add(self, dn: &str, attributes: &[Attribute]) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.add(lp, dn, attributes, done))
    }

    fn modify(self, dn: &str, changes: &[Modification]) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.modify(lp, dn, changes, done))
    }

    fn delete(self, dn: &str) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.delete(lp, dn, done))
    }
}

#[derive(Clone)]
struct IpaOn(Ipa);

impl IpaOn {
    fn ldap(&self) -> Conn {
        Conn(self.0.ldap())
    }

    fn base(&self) -> &str {
        self.0.base()
    }

    fn ca_certificates(&self) -> Result<Vec<Vec<u8>>, Error> {
        sync(|lp, done| self.0.ca_certificates(lp, done))
    }

    fn host(&self, fqdn: &str) -> Result<Option<Host>, Error> {
        sync(|lp, done| self.0.host(lp, fqdn, done))
    }

    fn join(&self, fqdn: &str) -> Result<Host, Error> {
        sync(|lp, done| self.0.join(lp, fqdn, done))
    }

    fn disable_host(&self, fqdn: &str) -> Result<(), Error> {
        sync(|lp, done| self.0.disable_host(lp, fqdn, done))
    }

    fn service(&self, principal: &str) -> Result<Option<Service>, Error> {
        sync(|lp, done| self.0.service(lp, principal, done))
    }

    fn add_service(&self, kind: &str, fqdn: &str) -> Result<Service, Error> {
        sync(|lp, done| self.0.add_service(lp, kind, fqdn, done))
    }

    fn add_smb_service(&self, fqdn: &str, netbios_name: &str) -> Result<Service, Error> {
        sync(|lp, done| self.0.add_smb_service(lp, fqdn, netbios_name, done))
    }

    fn delete_service(&self, principal: &str) -> Result<(), Error> {
        sync(|lp, done| self.0.delete_service(lp, principal, done))
    }

    fn regenerate_nt_hash(&self, principal: &str) -> Result<(), Error> {
        sync(|lp, done| self.0.regenerate_nt_hash(lp, principal, done))
    }

    fn new_keys(&self, principal: &str, enctypes: &[EncType], password: Option<&str>) -> Result<Keys, Error> {
        sync(|lp, done| self.0.new_keys(lp, principal, enctypes, password, done))
    }

    fn current_keys(&self, principal: &str) -> Result<Keys, Error> {
        sync(|lp, done| self.0.current_keys(lp, principal, done))
    }

    fn smb_domain(&self) -> Result<Option<SmbDomain>, Error> {
        sync(|lp, done| self.0.smb_domain(lp, done))
    }
}

fn child() {
    let config = Config::from_env().unwrap();
    let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
    let tag = format!("{PREFIX}{}", run_tag());

    let admin = administrator(&config).unwrap_or_else(|err| panic!("binding as the administrator: {err}"));
    assert_eq!(
        bound_as(&admin.ldap()),
        format!("uid={},cn=users,cn=accounts,{}", config.admin, config.base)
    );
    assert_eq!(admin.ldap().protection(), Protection::Confidentiality);

    let stale = generalized_time(now() - STALE);
    truenas_testkit::check!("sweep", || {
        let older = |_: &str, created: Option<&str>| created.is_some_and(|created| created < stale.as_str());
        sweep(&admin, older);
        sweep_views(&admin, older);
        sweep_records(&admin, older);
        sweep_rules(&admin, older);
    });
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        run(&config, &dir, &tag, &admin);
    }));
    let swept = catch_unwind(AssertUnwindSafe(|| {
        truenas_testkit::check!("swept", || {
            let admin = administrator(&config).unwrap();
            sweep(&admin, |run, _| run == tag);
            sweep_views(&admin, |run, _| run == tag);
            sweep_records(&admin, |run, _| run == tag);
            sweep_rules(&admin, |run, _| run == tag);
        });
    }));
    if let Err(panic) = outcome.and(swept) {
        resume_unwind(panic);
    }
    fs::write(dir.join(PASSED), b"").unwrap();
}

fn administrator(config: &Config) -> Result<IpaOn, Error> {
    kinit_password(&config.admin, &config.password, None).expect("a ticket as the administrator");
    connect(config)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn run(config: &Config, dir: &Path, tag: &str, admin: &IpaOn) {
    truenas_testkit::check!("certificates", || certificates(config, dir, admin));
    if under_memcheck() {
        truenas_testkit::ignored!("schema_table", "under memcheck");
    } else {
        truenas_testkit::check!("schema_table", || schema_table(&admin.ldap()));
    }
    let users = truenas_testkit::check!("users", || Users::add(config, tag, admin));
    let fqdn = format!("{tag}.{}", config.domain);
    let keytab = truenas_testkit::check!("enroll", || enroll(config, dir, &fqdn, admin));

    let (host_cc, host) = truenas_testkit::check!("host_binds", || {
        let principal = format!("host/{fqdn}@{}", config.realm);
        let host_cc = kinit_keytab(&principal, Some(&format!("FILE:{}", keytab.display())), None)
            .expect("a ticket as the joined host");
        let host = connect(config).expect("binding as the joined host");
        assert_eq!(
            bound_as(&host.ldap()),
            format!("fqdn={fqdn},cn=computers,cn=accounts,{}", config.base)
        );
        (host_cc, host)
    });

    if std::env::var_os(DNS).is_none_or(|value| value != "1") {
        for step in ["dns_update", "dns_soa_mailbox"] {
            truenas_testkit::ignored!(
                step,
                format!("{DNS} does not say that the server serves the domain's DNS")
            );
        }
    } else {
        truenas_testkit::check!("dns_update", || dns_update(config, &fqdn, &keytab));
        truenas_testkit::check!("dns_soa_mailbox", || dns_soa_mailbox(config, dir));
    }
    truenas_testkit::check!("host_certificate", || host_certificate(
        config, dir, &fqdn, &keytab
    ));
    truenas_testkit::check!("services", || services(config, dir, &fqdn, tag, &host, admin));
    truenas_testkit::check!("tickets", || tickets(config, &users, &host_cc, admin));
    truenas_testkit::check!("id_view", || id_view(config, dir, tag, &fqdn, &users));
    truenas_testkit::check!("certmap_rules", || certmap_rules(config, tag, admin));
    truenas_testkit::check!("sssd", || sssd(config, dir, &fqdn, &keytab, &users, &host, admin));
    truenas_testkit::check!("pac", || pac_names_the_user(
        config, &fqdn, &keytab, &users, admin
    ));
    truenas_testkit::check!("leave", || leave(config, &fqdn, &keytab, &host, admin));
    truenas_testkit::check!("id_view_removed", || remove_view(config, dir, tag));
}

/// RFC 3007 and RFC 3645: the joined host adds an A record and an AAAA record of its own name to the
/// domain's zone with an update signed under its own ticket, which IPA's BIND takes under its `krb5-self`
/// policy. Both read back, and the host then deletes both.
fn dns_update(config: &Config, fqdn: &str, keytab: &Path) {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
    use std::time::Duration;
    use truenas_dns::Data;
    use truenas_dns::message::{TYPE_A, TYPE_AAAA, TYPE_SOA};
    use truenas_dns::update::{Change, Prerequisite};
    use truenas_dns::updater::{self, Update};
    use truenas_gssapi::InitiatorCred;

    let server: SocketAddr = (config.server.as_str(), truenas_dns::PORT)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();
    let principal = format!("host/{fqdn}@{}", config.realm);
    let ccache = "MEMORY:dns-host";
    kinit_keytab(
        &principal,
        Some(&format!("FILE:{}", keytab.display())),
        Some(ccache),
    )
    .expect("a ticket as the joined host");
    let resolve = |name: &str, rtype: u16| {
        let resolver = truenas_dns::client::Resolver::new(vec![server]);
        let answer: truenas_dns::Result<truenas_dns::Answer> =
            sync(|lp, done| resolver.resolve(lp, name, rtype, done));
        answer
    };
    let zone = resolve(&config.domain, TYPE_SOA).unwrap();
    let [
        truenas_dns::Record {
            data: Data::Soa(soa), ..
        },
    ] = &zone.records[..]
    else {
        panic!("{}: {:?}", config.domain, zone.records);
    };
    let update = |prerequisites: Vec<Prerequisite>, changes: Vec<Change>| Update {
        server,
        server_name: soa.mname.clone(),
        zone: config.domain.clone(),
        prerequisites,
        changes,
        credential: Some(InitiatorCred::from_ccache(ccache).unwrap()),
        timeout: Duration::from_secs(30),
    };
    let records = [
        (TYPE_A, Data::A(Ipv4Addr::new(192, 0, 2, 78))),
        (
            TYPE_AAAA,
            Data::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x78)),
        ),
    ];
    let adds = records
        .iter()
        .map(|(_, data)| Change::Add {
            name: fqdn.to_owned(),
            ttl: 300,
            data: data.clone(),
        })
        .collect();
    let added: truenas_dns::Result<()> = sync(|lp, done| {
        updater::update(
            lp,
            update(vec![Prerequisite::NameNotInUse(fqdn.to_owned())], adds),
            done,
        )
    });
    added.unwrap();
    for (rtype, data) in &records {
        let answer = resolve(fqdn, *rtype).unwrap();
        let held: Vec<&Data> = answer.records.iter().map(|record| &record.data).collect();
        assert_eq!(held, [data], "{fqdn} {rtype}");
    }
    let deletes = records
        .iter()
        .map(|(rtype, _)| Change::DeleteRrset {
            name: fqdn.to_owned(),
            rtype: *rtype,
        })
        .collect();
    let deleted: truenas_dns::Result<()> = sync(|lp, done| {
        updater::update(
            lp,
            update(vec![Prerequisite::NameInUse(fqdn.to_owned())], deletes),
            done,
        )
    });
    deleted.unwrap();
    for (rtype, _) in &records {
        let gone = resolve(fqdn, *rtype);
        assert!(
            !matches!(&gone, Ok(answer) if !answer.records.is_empty()),
            "{fqdn} {rtype}: {gone:?}"
        );
    }
}

fn admin_api(config: &Config, dir: &Path) -> (Api, Ccache) {
    let connector = Connector::builder()
        .unwrap()
        .ca_file(dir.join("ca.pem"))
        .unwrap()
        .build();
    let forwardable = truenas_krb5::InitOptions {
        forwardable: Some(true),
        ..truenas_krb5::InitOptions::default()
    };
    let cache = truenas_krb5::kinit_password_with(
        &config.admin,
        &config.password,
        Some("MEMORY:view-admin"),
        &forwardable,
    )
    .unwrap();
    let api = Api::new(
        &config.server,
        connector,
        Resolver::system().unwrap(),
        Some(&format!("{}:{}", cache.cc_type(), cache.name())),
    )
    .unwrap();
    (api, cache)
}

fn call(api: &Api, method: &str, args: Vec<serde_json::Value>, options: serde_json::Value) {
    answer(api, method, args, options);
}

fn answer(
    api: &Api,
    method: &str,
    args: Vec<serde_json::Value>,
    options: serde_json::Value,
) -> serde_json::Value {
    let serde_json::Value::Object(options) = options else {
        panic!("{options}");
    };
    let body = api::body(method, args, options);
    let answer: Result<serde_json::Value, Error> = sync(|lp, done| api.call(lp, body, done));
    answer.unwrap_or_else(|err| panic!("{method}: {err}"))
}

/// RFC 1035 §8 and §5.1: a zone whose SOA mailbox holds a dot in its local part, as the address
/// `dns.admin@<zone>` is written, gives that mailbox with the dot escaped, and a negative answer whose
/// authority section carries that SOA still reads as no such name.
fn dns_soa_mailbox(config: &Config, dir: &Path) {
    use serde_json::json;
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::time::{Duration, Instant};
    use truenas_dns::Data;
    use truenas_dns::message::{TYPE_A, TYPE_SOA};

    let server: SocketAddr = (config.server.as_str(), truenas_dns::PORT)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();
    let resolve = |name: &str, rtype: u16| {
        let resolver = truenas_dns::client::Resolver::new(vec![server]);
        let answer: truenas_dns::Result<truenas_dns::Answer> =
            sync(|lp, done| resolver.resolve(lp, name, rtype, done));
        answer
    };
    let (api, _cache) = admin_api(config, dir);
    let zone = format!("{}.", config.domain);
    let shown = answer(&api, "dnszone_show", vec![json!(zone)], json!({ "all": true }));
    let held = &shown["result"]["idnssoarname"][0];
    let held = held
        .get("__dns_name__")
        .unwrap_or(held)
        .as_str()
        .unwrap()
        .to_owned();
    call(
        &api,
        "dnszone_mod",
        vec![json!(zone)],
        json!({ "idnssoarname": format!("dns\\.admin.{zone}") }),
    );
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let want = format!("dns\\.admin.{}", config.domain);
        let until = Instant::now() + Duration::from_secs(60);
        loop {
            let answer = resolve(&config.domain, TYPE_SOA).unwrap();
            if let [
                truenas_dns::Record {
                    data: Data::Soa(soa), ..
                },
            ] = &answer.records[..]
                && soa.rname == want
            {
                break;
            }
            assert!(Instant::now() < until, "{want}: {:?}", answer.records);
            std::thread::sleep(Duration::from_secs(1));
        }
        let missing = format!("{PREFIX}{}-absent.{}", std::process::id(), config.domain);
        let refused = resolve(&missing, TYPE_A);
        assert!(
            matches!(refused, Err(truenas_dns::Error::NxDomain { .. })),
            "{missing}: {refused:?}"
        );
    }));
    call(
        &api,
        "dnszone_mod",
        vec![json!(zone)],
        json!({ "idnssoarname": held }),
    );
    if let Err(panic) = checked {
        std::panic::resume_unwind(panic);
    }
}

fn id_view(config: &Config, dir: &Path, tag: &str, fqdn: &str, users: &Users) {
    use serde_json::json;

    let (api, _cache) = admin_api(config, dir);
    let view = format!("{tag}-view");
    let group = format!("{tag}-viewed");
    call(&api, "group_add", vec![json!(group)], json!({}));
    call(
        &api,
        "group_add_member",
        vec![json!(group)],
        json!({ "user": [users.stale] }),
    );
    call(&api, "idview_add", vec![json!(view)], json!({}));
    call(
        &api,
        "idoverrideuser_add",
        vec![json!(view), json!(users.stale)],
        json!({
            "uidnumber": VIEW_UID,
            "gidnumber": VIEW_GID,
            "homedirectory": VIEW_HOME,
            "loginshell": VIEW_SHELL,
            "gecos": VIEW_GECOS,
        }),
    );
    call(
        &api,
        "idoverridegroup_add",
        vec![json!(view), json!(group)],
        json!({ "cn": format!("{tag}-renamed"), "gidnumber": VIEW_GROUP_GID }),
    );
    call(&api, "idview_apply", vec![json!(view)], json!({ "host": [fqdn] }));
}

fn remove_view(config: &Config, dir: &Path, tag: &str) {
    use serde_json::json;

    let (api, _cache) = admin_api(config, dir);
    call(&api, "idview_del", vec![json!(format!("{tag}-view"))], json!({}));
    call(&api, "group_del", vec![json!(format!("{tag}-viewed"))], json!({}));
}

fn sweep_views(admin: &IpaOn, take: impl Fn(&str, Option<&str>) -> bool) {
    let base = admin.base().to_owned();
    for (container, suffix) in [("cn=views", "view"), ("cn=groups", "viewed")] {
        let within = format!("{container},cn=accounts,{base}");
        let filter = format!("(cn={PREFIX}*)");
        let query = Query {
            attributes: &["cn", "createTimestamp"],
            ..Query::new(&within, Scope::OneLevel, &filter)
        };
        let found = admin.ldap().search(&query).unwrap();
        for entry in found.entries {
            let run = entry
                .first("cn")
                .and_then(|cn| cn.strip_suffix(suffix)?.strip_suffix('-'))
                .filter(|run| is_run(run, PREFIX));
            let Some(run) = run else {
                continue;
            };
            if !take(run, entry.first("createTimestamp")) {
                continue;
            }
            let below = Query {
                attributes: &["1.1"],
                ..Query::new(&entry.dn, Scope::OneLevel, "(objectClass=*)")
            };
            for child in admin.ldap().search(&below).unwrap().entries {
                admin.ldap().delete(&child.dn).unwrap();
            }
            admin.ldap().delete(&entry.dn).unwrap();
        }
    }
}

fn sweep_records(admin: &IpaOn, take: impl Fn(&str, Option<&str>) -> bool) {
    let within = format!("cn=dns,{}", admin.base());
    let filter = format!("(&(objectClass=idnsRecord)(idnsName={PREFIX}*))");
    let query = Query {
        attributes: &["idnsName", "createTimestamp"],
        ..Query::new(&within, Scope::Subtree, &filter)
    };
    let found = match admin.ldap().search(&query) {
        Ok(found) => found,
        Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => return,
        Err(err) => panic!("{within}: {err}"),
    };
    for entry in found.entries {
        let run = entry
            .first("idnsName")
            .and_then(|name| name.split('.').next())
            .filter(|run| is_run(run, PREFIX));
        if let Some(run) = run
            && take(run, entry.first("createTimestamp"))
        {
            admin.ldap().delete(&entry.dn).unwrap();
        }
    }
}

/// RFC 4532.
fn bound_as(ldap: &Conn) -> String {
    let identity = ldap.whoami().unwrap();
    let dn = identity
        .strip_prefix("dn:")
        .unwrap_or_else(|| panic!("{identity}"));
    dn.trim_start().to_owned()
}

fn connect(config: &Config) -> Result<IpaOn, Error> {
    let ldap = Conn::open(&format!("ldap://{}", config.server), None)?;
    ldap.bind_gssapi()?;
    Ok(IpaOn(Ipa::new(ldap.0, &config.realm, &config.base)?))
}

fn sweep_rules(admin: &IpaOn, take: impl Fn(&str, Option<&str>) -> bool) {
    let within = format!("cn=certmaprules,cn=certmap,{}", admin.base());
    let filter = format!("(cn={PREFIX}*)");
    let query = Query {
        attributes: &["cn", "createTimestamp"],
        ..Query::new(&within, Scope::OneLevel, &filter)
    };
    let found = admin.ldap().search(&query).unwrap();
    for entry in found.entries {
        let run = entry
            .first("cn")
            .and_then(|cn| cn.rsplit_once("-cm"))
            .map(|(run, _)| run)
            .filter(|run| is_run(run, PREFIX));
        if let Some(run) = run
            && take(run, entry.first("createTimestamp"))
        {
            admin.ldap().delete(&entry.dn).unwrap();
        }
    }
}

/// sss-certmap(5), RULE COMPONENTS: the rules of a run, each over certificates of an issuer of the run's own.
fn certmap_rules(config: &Config, tag: &str, admin: &IpaOn) {
    let rules = [
        (
            "cm1",
            Some("10"),
            format!("<ISSUER>^CN={tag} CA1$"),
            Some("(ipacertmapdata=X509:<I>{issuer_dn!nss_x500}<S>{subject_dn!nss_x500})".to_owned()),
            None,
            true,
        ),
        (
            "cm2",
            Some("20"),
            format!("<ISSUER>^CN={tag} CA2$"),
            Some("(mail={subject_rfc822_name})".to_owned()),
            None,
            true,
        ),
        (
            "cm3",
            Some("5"),
            format!("<ISSUER>^CN={tag} CA1$<SUBJECT>^CN={tag}-locked$"),
            Some(format!("(uid={tag}-nobody)")),
            None,
            true,
        ),
        (
            "cm4",
            Some("1"),
            format!("<ISSUER>^CN={tag} CA3$"),
            Some(format!("(uid={tag}-alice)")),
            Some("other.example"),
            true,
        ),
        (
            "cm5",
            Some("30"),
            format!("<ISSUER>^CN={tag} CA0$"),
            None,
            None,
            true,
        ),
        (
            "cm6",
            None,
            format!("<ISSUER>^CN={tag} CA4$"),
            Some("LDAPU1:(uid={subject_dn_component.uid})".to_owned()),
            None,
            true,
        ),
        (
            "cm7",
            Some("0"),
            format!("<ISSUER>^CN={tag} CA1$"),
            Some(format!("(uid={tag}-expired)")),
            None,
            false,
        ),
    ];
    for (name, priority, matching, mapping, domain, enabled) in rules {
        let mut attributes = vec![
            Attribute {
                name: "objectClass".into(),
                values: vec![b"top".to_vec(), b"ipaCertMapRule".to_vec()],
            },
            value("cn", &format!("{tag}-{name}")),
            value("ipaCertMapMatchRule", &matching),
            value("ipaEnabledFlag", if enabled { "TRUE" } else { "FALSE" }),
        ];
        attributes.extend(priority.map(|priority| value("ipaCertMapPriority", priority)));
        attributes.extend(mapping.map(|mapping| value("ipaCertMapMapRule", &mapping)));
        attributes.extend(domain.map(|domain| value("associatedDomain", domain)));
        let dn = format!("cn={tag}-{name},cn=certmaprules,cn=certmap,{}", config.base);
        admin.ldap().add(&dn, &attributes).unwrap();
    }
}

fn mapped_certificate(issuer: &[(&str, &str)], subject: &[(&str, &str)], email: Option<&str>) -> Vec<u8> {
    use openssl::asn1::{Asn1Integer, Asn1Time};
    use openssl::bn::{BigNum, MsbOption};
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
    use openssl::x509::{X509Builder, X509NameBuilder};

    let name = |entries: &[(&str, &str)]| {
        let mut name = X509NameBuilder::new().unwrap();
        for (field, text) in entries {
            name.append_entry_by_text(field, text).unwrap();
        }
        name.build()
    };
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::ONE, false).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&serial).unwrap())
        .unwrap();
    builder.set_issuer_name(&name(issuer)).unwrap();
    builder.set_subject_name(&name(subject)).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder
        .append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    builder
        .append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
        .unwrap();
    if let Some(email) = email {
        let names = SubjectAlternativeName::new()
            .email(email)
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(names).unwrap();
    }
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

fn sweep(admin: &IpaOn, take: impl Fn(&str, Option<&str>) -> bool) {
    let base = admin.base().to_owned();
    for (container, filter, name) in [
        (
            "cn=services",
            format!("(krbPrincipalName=*/{PREFIX}*)"),
            "krbCanonicalName",
        ),
        ("cn=computers", format!("(fqdn={PREFIX}*)"), "fqdn"),
        ("cn=users", format!("(uid={PREFIX}*)"), "uid"),
    ] {
        let within = format!("{container},cn=accounts,{base}");
        let query = Query {
            attributes: &[name, "createTimestamp"],
            ..Query::new(&within, Scope::OneLevel, &filter)
        };
        let found = admin.ldap().search(&query).unwrap();
        for entry in found.entries {
            let run = entry.first(name).and_then(|value| match name {
                "krbCanonicalName" => run_of_host(value.split_once('/')?.1.split('@').next()?),
                "fqdn" => run_of_host(value),
                _ => run_of_user(value),
            });
            if let Some(run) = run
                && take(run, entry.first("createTimestamp"))
            {
                admin.ldap().delete(&entry.dn).unwrap();
            }
        }
    }
}

fn run_of_host(fqdn: &str) -> Option<&str> {
    let (run, _domain) = fqdn.split_once('.')?;
    is_run(run, PREFIX).then_some(run)
}

fn run_of_user(uid: &str) -> Option<&str> {
    let (run, user) = uid.rsplit_once('-')?;
    let ours = ["alice", "disabled", "expired", "locked", "stale"];
    (is_run(run, PREFIX) && ours.contains(&user)).then_some(run)
}

#[test]
fn runs() {
    assert_eq!(run_of_host("tnipa-12.ipa.test"), Some("tnipa-12"));
    assert_eq!(run_of_user("tnipa-12-alice"), Some("tnipa-12"));
    for host in ["tnipa-.ipa.test", "tnipa-12x.ipa.test", "tnipa-12", "x"] {
        assert_eq!(run_of_host(host), None, "{host}");
    }
    for user in ["tnipa-12-bob", "tnipa-x-alice", "tnipa-alice", "tnipa-12"] {
        assert_eq!(run_of_user(user), None, "{user}");
    }
}

/// A host asks the domain's CA for its own certificate through IPA's JSON API, over HTTPS with Negotiate (RFC
/// 4559), with forwardable tickets since the server acts on the caller's behalf. The certificate names the
/// host as its CN and in its subject alternative name, holds the request's key, and is signed by one of the
/// domain's CAs, which the chain begins with. An administrator revokes it, and `cert_show` then reports it
/// revoked for that reason.
fn host_certificate(config: &Config, dir: &Path, fqdn: &str, keytab: &Path) {
    use openssl::nid::Nid;
    use openssl::x509::X509;
    use serde_json::{Map, Value};

    let connector = Connector::builder()
        .unwrap()
        .ca_file(dir.join("ca.pem"))
        .unwrap()
        .build();
    let resolver = Resolver::system().unwrap();
    let forwardable = truenas_krb5::InitOptions {
        forwardable: Some(true),
        ..truenas_krb5::InitOptions::default()
    };
    let principal = format!("host/{fqdn}@{}", config.realm);
    let keytab = format!("FILE:{}", keytab.display());
    let host_cc =
        truenas_krb5::kinit_keytab_with(&principal, Some(&keytab), Some("MEMORY:api-host"), &forwardable)
            .unwrap();
    let as_host = Api::new(
        &config.server,
        connector.clone(),
        resolver.clone(),
        Some(&format!("{}:{}", host_cc.cc_type(), host_cc.name())),
    )
    .unwrap();
    let request = CertificateRequest::new(fqdn).unwrap();
    let issued: Result<Issued, Error> =
        sync(|lp, done| as_host.request_certificate(lp, request.request(), &principal, done));
    let issued = issued.unwrap();
    let certificate = X509::from_der(&issued.certificate).unwrap();
    let cn: Vec<String> = certificate
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .map(|entry| entry.data().to_string().unwrap())
        .collect();
    assert_eq!(cn, [fqdn]);
    let names: Vec<String> = certificate
        .subject_alt_names()
        .into_iter()
        .flatten()
        .filter_map(|name| name.dnsname().map(str::to_owned))
        .collect();
    assert!(names.iter().any(|name| name == fqdn), "{names:?}");
    let key = openssl::pkey::PKey::private_key_from_pem(request.key()).unwrap();
    assert!(certificate.public_key().unwrap().public_eq(&key));
    let pem = fs::read(dir.join("ca.pem")).unwrap();
    let authorities = X509::stack_from_pem(&pem).unwrap();
    let issuer = authorities
        .iter()
        .find(|ca| certificate.verify(&ca.public_key().unwrap()).unwrap_or(false))
        .expect("no CA of the domain signed the certificate");
    assert_eq!(
        issued.chain.first(),
        Some(&issuer.to_der().unwrap()),
        "the chain does not begin with the CA that signed the certificate"
    );

    let admin_cc = truenas_krb5::kinit_password_with(
        &config.admin,
        &config.password,
        Some("MEMORY:api-admin"),
        &forwardable,
    )
    .unwrap();
    let as_admin = Api::new(
        &config.server,
        connector,
        resolver,
        Some(&format!("{}:{}", admin_cc.cc_type(), admin_cc.name())),
    )
    .unwrap();
    let revoked: Result<(), Error> =
        sync(|lp, done| as_admin.revoke_certificate(lp, &issued.serial, Reason::CessationOfOperation, done));
    revoked.unwrap();
    let serial: String = issued.serial.iter().map(|byte| format!("{byte:02X}")).collect();
    let show = api::body(
        "cert_show",
        vec![Value::String(format!("0x{serial}"))],
        Map::new(),
    );
    let shown: Result<Value, Error> = sync(|lp, done| as_admin.call(lp, show, done));
    let shown = shown.unwrap();
    assert_eq!(shown["result"]["revoked"], Value::Bool(true), "{shown}");
    assert_eq!(shown["result"]["revocation_reason"], Value::from(5), "{shown}");
}

fn certificates(config: &Config, dir: &Path, admin: &IpaOn) {
    let certificates = admin.ca_certificates().unwrap();
    assert!(!certificates.is_empty());
    let mut pem = Vec::new();
    for (n, der) in certificates.iter().enumerate() {
        assert_eq!(der.first(), Some(&0x30), "certificate {n}");
        let path = dir.join(format!("ca{n}.der"));
        fs::write(&path, der).unwrap();
        let converted = Command::new("openssl")
            .args(["x509", "-inform", "DER", "-in"])
            .arg(&path)
            .env_remove("TRUENAS_IPA_PASSWORD")
            .output()
            .expect("openssl, to write a certificate as PEM");
        assert!(converted.status.success(), "openssl x509: {converted:?}");
        pem.extend_from_slice(&converted.stdout);
    }
    let authorities = dir.join("ca.pem");
    fs::write(&authorities, pem).unwrap();

    let uri = format!("ldaps://{}", config.server);
    let trusting = Connector::builder()
        .unwrap()
        .ca_file(&authorities)
        .unwrap()
        .build();
    let tls = Conn::open(&uri, Some(&trusting)).unwrap();
    tls.bind_anonymous().unwrap();

    let other = dir.join("other.pem");
    let made = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1"])
        .args(["-subj", "/CN=another authority", "-keyout"])
        .arg(dir.join("other.key"))
        .arg("-out")
        .arg(&other)
        .env_remove("TRUENAS_IPA_PASSWORD")
        .output()
        .unwrap();
    assert!(made.status.success(), "openssl req: {made:?}");
    let distrusting = Connector::builder().unwrap().ca_file(&other).unwrap().build();
    let err = Conn::open(&uri, Some(&distrusting))
        .err()
        .expect("a server another authority vouched for");
    assert!(matches!(err, truenas_ldap::Error::Tls(_)), "{err}");
}

/// RFC 4512 §4.1.2.
/// RFC 4512 §5.1 and §4.4: the root DSE names the subschema entry, every description in it parses, and each
/// attribute type of the schema table has the syntax that the subschema gives it through its supertypes.
fn schema_table(ldap: &Conn) {
    let dse = ldap.root_dse().unwrap();
    let dn = dse.subschema_subentry.unwrap();
    let subschema = ldap.subschema(&dn).unwrap();
    for (name, syntax) in truenas_ipa::schema::ATTRIBUTES {
        let attribute = name.split(';').next().unwrap();
        let inherited = subschema.inherited(attribute).unwrap();
        let inherited = inherited.unwrap_or_else(|| panic!("{name} is not in the subschema"));
        assert_eq!(inherited.syntax.as_deref(), Some(*syntax), "{name}");
    }
}

struct Users {
    alice: String,
    disabled: String,
    expired: String,
    locked: String,
    stale: String,
}

impl Users {
    fn add(config: &Config, tag: &str, admin: &IpaOn) -> Users {
        let users = Users {
            alice: format!("{tag}-alice"),
            disabled: format!("{tag}-disabled"),
            expired: format!("{tag}-expired"),
            locked: format!("{tag}-locked"),
            stale: format!("{tag}-stale"),
        };
        let config_dn = format!("cn=ipaConfig,cn=etc,{}", config.base);
        let query = Query {
            attributes: &["ipaUserObjectClasses"],
            ..Query::new(&config_dn, Scope::Base, "(objectClass=*)")
        };
        let found = admin.ldap().search(&query).unwrap();
        let classes = found.entries[0]
            .get("ipaUserObjectClasses")
            .expect("the domain's user object classes")
            .clone();

        let mut extra = BTreeMap::<&str, Vec<Attribute>>::new();
        extra.insert(&users.disabled, vec![value("nsAccountLock", "TRUE")]);
        extra.insert(
            &users.expired,
            vec![value("krbPrincipalExpiration", "20200101000000Z")],
        );
        for name in [
            &users.alice,
            &users.disabled,
            &users.expired,
            &users.locked,
            &users.stale,
        ] {
            let principal = format!("{name}@{}", config.realm);
            let mut attributes = vec![
                Attribute {
                    name: "objectClass".into(),
                    values: classes.values.clone(),
                },
                value("uid", name),
                value("givenName", "Suite"),
                value("sn", name),
                value("cn", &format!("Suite {name}")),
                value("gecos", &format!("Suite {name}")),
                value("homeDirectory", &format!("/home/{name}")),
                value("loginShell", "/bin/sh"),
                value("krbPrincipalName", &principal),
                value("krbCanonicalName", &principal),
                value("uidNumber", "-1"),
                value("gidNumber", "-1"),
                value("ipaUniqueID", "autogenerate"),
            ];
            attributes.extend(extra.remove(name.as_str()).unwrap_or_default());
            let dn = user_dn(config, name);
            admin.ldap().add(&dn, &attributes).unwrap();
        }

        let tomorrow = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 86_400;
        for name in [&users.alice, &users.locked, &users.stale] {
            let set = [Modification::Replace(value("userPassword", password()))];
            admin.ldap().modify(&user_dn(config, name), &set).unwrap();
        }
        for name in [&users.alice, &users.locked] {
            let set = [Modification::Replace(value(
                "krbPasswordExpiration",
                &generalized_time(tomorrow),
            ))];
            admin.ldap().modify(&user_dn(config, name), &set).unwrap();
        }
        users
    }
}

fn user_dn(config: &Config, name: &str) -> String {
    format!("uid={name},cn=users,cn=accounts,{}", config.base)
}

fn value(name: &str, value: &str) -> Attribute {
    Attribute {
        name: name.into(),
        values: vec![value.as_bytes().to_vec()],
    }
}

/// RFC 4517 §3.3.13.
fn generalized_time(secs: u64) -> String {
    format!(
        "{}Z",
        truenas_testkit::live::generalized_time(i64::try_from(secs).unwrap())
    )
}

/// RFC 3962.
fn enroll(config: &Config, dir: &Path, fqdn: &str, admin: &IpaOn) -> PathBuf {
    let principal = format!("host/{fqdn}@{}", config.realm);
    assert_eq!(admin.host(fqdn).unwrap(), None);
    let host = admin.join(fqdn).unwrap();
    assert_eq!(
        host.dn,
        format!("fqdn={fqdn},cn=computers,cn=accounts,{}", config.base)
    );
    assert_eq!(host.fqdn, fqdn);
    assert_eq!(host.principal.as_deref(), Some(principal.as_str()));
    assert!(!host.has_keys);
    assert_eq!(admin.join(&fqdn.to_ascii_uppercase()).unwrap(), host);

    let keys = admin.new_keys(&principal, &[AES256, AES128], None).unwrap();
    assert_eq!(keys.principal, principal);
    assert_eq!(lengths(&keys), BTreeMap::from([(17, 16), (18, 32)]));
    assert!(admin.host(fqdn).unwrap().unwrap().has_keys);

    let keytab = dir.join("host.keytab");
    keys.add_to(&Keytab::open(&format!("FILE:{}", keytab.display())).unwrap())
        .unwrap();
    let written = Keytab::open(&format!("FILE:{}", keytab.display())).unwrap();
    let entries: Vec<_> = written.entries().unwrap().map(Result::unwrap).collect();
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        assert_eq!(entry.vno, keys.vno);
        assert_eq!(entry.principal.components, ["host", fqdn]);
    }

    let err = admin.current_keys(&principal).unwrap_err();
    assert_eq!(
        err.ldap().and_then(truenas_ldap::Error::code),
        Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS),
        "{err}"
    );
    keytab
}

fn lengths(keys: &Keys) -> BTreeMap<i32, usize> {
    keys.keys
        .iter()
        .map(|key| (key.key.enctype, key.key.contents.len()))
        .collect()
}

fn services(config: &Config, dir: &Path, fqdn: &str, tag: &str, host: &IpaOn, admin: &IpaOn) {
    let host_dn = format!("fqdn={fqdn},cn=computers,cn=accounts,{}", config.base);
    let nfs = host.add_service("nfs", fqdn).unwrap();
    let principal = format!("nfs/{fqdn}@{}", config.realm);
    assert_eq!(nfs.principal, principal);
    assert_eq!(
        nfs.dn,
        format!(
            "krbprincipalname={principal},cn=services,cn=accounts,{}",
            config.base
        )
    );
    assert_eq!(nfs.managed_by, std::slice::from_ref(&host_dn));
    assert!(!nfs.has_keys);
    let err = host.add_service("nfs", fqdn).unwrap_err();
    assert_eq!(
        err.ldap().and_then(truenas_ldap::Error::code),
        Some(ResultCode::ENTRY_ALREADY_EXISTS),
        "{err}"
    );

    let keys = host.new_keys(&principal, &[AES256, AES128], None).unwrap();
    assert_eq!(lengths(&keys), BTreeMap::from([(17, 16), (18, 32)]));
    let keytab = format!("FILE:{}", dir.join("nfs.keytab").display());
    keys.add_to(&Keytab::open(&keytab).unwrap()).unwrap();
    kinit_keytab(&principal, Some(&keytab), Some("MEMORY:nfs"))
        .expect("a ticket with the NFS service's keys");
    let again = host.new_keys(&principal, &[AES256], None).unwrap();
    assert_eq!(again.vno, keys.vno + 1);
    assert_eq!(lengths(&again), BTreeMap::from([(18, 32)]));
    // RFC 8009.
    let sha2 = host
        .new_keys(&principal, &[AES256_SHA2, AES128_SHA2], None)
        .unwrap();
    assert_eq!(lengths(&sha2), BTreeMap::from([(19, 16), (20, 32)]));
    let keytab = format!("FILE:{}", dir.join("nfs-sha2.keytab").display());
    sha2.add_to(&Keytab::open(&keytab).unwrap()).unwrap();
    kinit_keytab(&principal, Some(&keytab), Some("MEMORY:nfs-sha2"))
        .expect("a ticket with the NFS service's AES-SHA2 keys");
    assert!(host.service(&principal).unwrap().unwrap().has_keys);

    let netbios = tag.replace('-', "").to_ascii_uppercase();
    let cifs = host.add_smb_service(fqdn, &netbios).unwrap();
    let principal = format!("cifs/{fqdn}@{}", config.realm);
    assert_eq!(cifs.principal, principal);
    assert_eq!(cifs.managed_by, [host_dn]);
    let password = password();
    let derivable = [AES256, AES128, AES256_SHA2, AES128_SHA2, RC4];
    let keys = host.new_keys(&principal, &derivable, Some(password)).unwrap();
    assert_eq!(
        lengths(&keys),
        BTreeMap::from([(17, 16), (18, 32), (19, 16), (20, 32), (23, 16)])
    );
    // RFC 3962, RFC 8009 and RFC 4757.
    let derived = Keytab::open(&format!("FILE:{}", dir.join("derived.keytab").display())).unwrap();
    for enctype in derivable {
        derived
            .add_entry(&principal, enctype, keys.vno, KeySpec::Password(password))
            .unwrap();
    }
    let expected: BTreeMap<i32, Vec<u8>> = derived
        .entries()
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.key.enctype, entry.key.contents.clone())
        })
        .collect();
    let returned: BTreeMap<i32, Vec<u8>> = keys
        .keys
        .iter()
        .map(|key| (key.key.enctype, key.key.contents.clone()))
        .collect();
    assert!(expected == returned, "the keys are not the password's");
    host.regenerate_nt_hash(&principal).unwrap();

    let domain = host.smb_domain().unwrap().expect("the domain is an SMB domain");
    assert_eq!(domain.dns_name, config.domain);
    assert!(domain.sid.starts_with("S-1-5-21-"), "{}", domain.sid);
    assert!(!domain.netbios_name.is_empty());

    let query = Query {
        attributes: &[
            "objectClass",
            "uid",
            "cn",
            "homeDirectory",
            "uidNumber",
            "gidNumber",
            "krbPrincipalName",
            "krbCanonicalName",
            "ipaKrbPrincipalAlias",
            "ipaNTSecurityIdentifier",
        ],
        ..Query::new(&cifs.dn, Scope::Base, "(objectClass=*)")
    };
    let found = admin.ldap().search(&query).unwrap();
    let entry = &found.entries[0];
    let set = |name: &str| -> BTreeSet<String> {
        entry
            .get(name)
            .map(|attribute| {
                attribute
                    .values
                    .iter()
                    .map(|v| String::from_utf8_lossy(v).to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default()
    };
    let lower =
        |names: &[&str]| -> BTreeSet<String> { names.iter().map(|name| name.to_ascii_lowercase()).collect() };
    let account = format!("{netbios}$");
    let account_principal = format!("{account}@{}", config.realm);
    assert_eq!(set("uid"), lower(&[&format!("cifs/{fqdn}"), &account]));
    assert_eq!(set("krbPrincipalName"), lower(&[&principal, &account_principal]));
    assert_eq!(set("krbCanonicalName"), lower(&[&principal]));
    assert_eq!(set("ipaKrbPrincipalAlias"), lower(&[&principal]));
    assert_eq!(entry.first("cn"), Some(netbios.as_str()));
    assert_eq!(entry.first("homeDirectory"), Some("/dev/null"));
    let classes = set("objectClass");
    for class in [
        "krbprincipal",
        "krbprincipalaux",
        "krbticketpolicyaux",
        "ipaobject",
        "ipaservice",
        "pkiuser",
        "ipakrbprincipal",
        "ipaidobject",
        "posixaccount",
    ] {
        assert!(classes.contains(class), "{class} not in {classes:?}");
    }
    let uid: u32 = entry.first("uidNumber").unwrap().parse().unwrap();
    let gid: u32 = entry.first("gidNumber").unwrap().parse().unwrap();
    assert!(domain.ids.contains(&uid), "{uid} not in {:?}", domain.ids);
    assert!(domain.ids.contains(&gid), "{gid} not in {:?}", domain.ids);
    let sid = entry.first("ipaNTSecurityIdentifier").unwrap();
    assert!(sid.starts_with(&format!("{}-", domain.sid)), "{sid}");
}

/// RFC 4120.
fn tickets(config: &Config, users: &Users, host_cc: &Ccache, admin: &IpaOn) {
    for user in [&users.alice, &users.stale] {
        let ticket = host_cc.s4u2self(user).unwrap();
        assert_eq!(&ticket.client.components, std::slice::from_ref(user));
        assert_eq!(ticket.client.realm, config.realm);
    }

    kinit_password(&users.alice, password(), Some("MEMORY:alice")).expect("alice's own ticket");
    let err = kinit_password(&users.stale, password(), Some("MEMORY:stale")).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_KEY_EXP), "{err}");

    let policy = format!("cn=global_policy,cn={},cn=kerberos,{}", config.realm, config.base);
    let query = Query {
        attributes: &["krbPwdMaxFailure"],
        ..Query::new(&policy, Scope::Base, "(objectClass=*)")
    };
    let found = admin.ldap().search(&query).unwrap();
    let failures: u32 = found.entries[0]
        .first("krbPwdMaxFailure")
        .unwrap()
        .parse()
        .unwrap();
    assert!(failures > 0, "the domain locks no account out");
    for _ in 0..failures {
        let err = kinit_password(&users.locked, "not the password", Some("MEMORY:x")).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED), "{err}");
    }
    let err = kinit_password(&users.locked, password(), Some("MEMORY:x")).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_CLIENT_REVOKED), "{err}");

    for (user, refusal) in [
        (&users.disabled, ErrCode::KRB5KDC_ERR_CLIENT_REVOKED),
        (&users.expired, ErrCode::KRB5KDC_ERR_NAME_EXP),
        (&users.locked, ErrCode::KRB5KDC_ERR_CLIENT_REVOKED),
    ] {
        let err = host_cc.s4u2self(user).unwrap_err();
        assert_eq!(err.kind(), Some(refusal), "{user}: {err}");
    }
    let unknown = format!("{PREFIX}nobody");
    let err = host_cc.s4u2self(&unknown).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN));
}

fn leave(config: &Config, fqdn: &str, keytab: &Path, host: &IpaOn, admin: &IpaOn) {
    for kind in ["cifs", "nfs"] {
        let principal = format!("{kind}/{fqdn}");
        host.delete_service(&principal).unwrap();
        assert_eq!(host.service(&principal).unwrap(), None);
        let err = host.delete_service(&principal).unwrap_err();
        assert!(matches!(err, Error::NotFound(_)), "{err}");
    }
    let err = host.disable_host(&config.server).unwrap_err();
    assert!(matches!(&err, Error::IpaServer(fqdn) if *fqdn == config.server));
    host.disable_host(fqdn).unwrap();
    let left = admin.host(fqdn).unwrap().unwrap();
    assert!(!left.has_keys);

    let principal = format!("host/{fqdn}@{}", config.realm);
    let table = format!("FILE:{}", keytab.display());
    let err = kinit_keytab(&principal, Some(&table), Some("MEMORY:left")).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            Some(ErrCode::KRB5_PREAUTH_FAILED | ErrCode::KRB5KDC_ERR_ETYPE_NOSUPP)
        ),
        "{err}"
    );
}

const SSSD_RIG: &str = r#"set -e
root=$1
state=$2
mount --make-rprivate /
mount -t tmpfs tmpfs "$state/layer"
mkdir "$state/layer/upper" "$state/layer/work" "$state/layer/merged"
mount -t overlay overlay \
    -o lowerdir="$root",upperdir="$state/layer/upper",workdir="$state/layer/work" \
    "$state/layer/merged"
r=$state/layer/merged
mount --bind /dev "$r/dev"
mount -t proc proc "$r/proc"
mount -t tmpfs -o mode=0755 tmpfs "$r/run"
mount -t tmpfs -o mode=0755 tmpfs "$r/var/lib/sss"
for dir in db mc pipes pubconf/krb5.include.d keytabs secrets gpo_cache; do
    mkdir -p "$r/var/lib/sss/$dir"
done
# Builds differ in where they keep the cache.
mkdir -p "$r/run/sssd-cache/db" "$r/run/sssd-cache/mc"
chmod 700 "$r/var/lib/sss/db" "$r/run/sssd-cache/db"
mount --bind "$state/pipes" "$r/var/lib/sss/pipes"
mkdir -p "$r/var/log/sssd" "$r/etc/ipa" "$r/etc/sssd/conf.d"
for file in hosts resolv.conf krb5.conf; do
    rm -f "$r/etc/$file"
    cp "$state/$file" "$r/etc/$file"
done
cp "$state/krb5.keytab" "$r/etc/krb5.keytab"
chmod 600 "$r/etc/krb5.keytab"
cp "$state/ca.crt" "$r/etc/ipa/ca.crt"
cp "$state/sssd.conf" "$r/etc/sssd/sssd.conf"
chmod 600 "$r/etc/sssd/sssd.conf"
exec chroot "$r" /usr/sbin/sssd -i --logger=stderr
"#;

struct Sssd {
    child: std::process::Child,
    state: PathBuf,
}

impl Sssd {
    fn log(&self) -> String {
        fs::read_to_string(self.state.join("sssd.out")).unwrap_or_default()
    }
}

impl Drop for Sssd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn sssd(config: &Config, dir: &Path, fqdn: &str, keytab: &Path, users: &Users, host: &IpaOn, admin: &IpaOn) {
    use truenas_ds_client::sss::{Account, Client, Pam, PamStatus};
    use truenas_ds_client::{Backend, IdKind, UnixId};

    let root = std::env::var_os(SSSD_ROOT)
        .map(PathBuf::from)
        .unwrap_or_else(|| "/".into());
    if let Err(why) = can_run_sssd(&root) {
        assert!(!required(), "{REQUIRE} is set and {why}");
        truenas_testkit::ignored!("sssd", why);
        return;
    }

    let state = dir.join("sssd");
    let pipes = state.join("pipes");
    fs::create_dir_all(pipes.join("private")).unwrap();
    fs::create_dir_all(state.join("layer")).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        let private = fs::Permissions::from_mode(0o750);
        fs::set_permissions(pipes.join("private"), private).unwrap();
    }
    let hosts = match &config.address {
        Some(address) => {
            format!("127.0.0.1 localhost\n{address} {}\n", config.server)
        }
        None => fs::read_to_string("/etc/hosts").unwrap_or_default(),
    };
    fs::write(state.join("hosts"), hosts).unwrap();
    fs::write(
        state.join("resolv.conf"),
        fs::read("/etc/resolv.conf").unwrap_or_default(),
    )
    .unwrap();
    fs::copy(dir.join("krb5.conf"), state.join("krb5.conf")).unwrap();
    fs::copy(keytab, state.join("krb5.keytab")).unwrap();
    fs::copy(dir.join("ca.pem"), state.join("ca.crt")).unwrap();
    fs::write(
        state.join("sssd.conf"),
        format!(
            "[sssd]\n\
             services = nss, pam\n\
             domains = {domain}\n\
             \n\
             [nss]\n\
             \n\
             [pam]\n\
             \n\
             [domain/{domain}]\n\
             id_provider = ipa\n\
             access_provider = ipa\n\
             ipa_domain = {domain}\n\
             ipa_server = {server}\n\
             ipa_hostname = {fqdn}\n\
             krb5_realm = {realm}\n\
             use_fully_qualified_names = false\n\
             cache_credentials = false\n\
             dyndns_update = false\n\
             default_shell = /usr/sbin/nologin\n\
             fallback_homedir = /var/empty\n",
            domain = config.domain,
            server = config.server,
            realm = config.realm,
        ),
    )
    .unwrap();
    fs::write(state.join("rig.sh"), SSSD_RIG).unwrap();
    let log = fs::File::create(state.join("sssd.out")).unwrap();
    let child = Command::new("unshare")
        .args(["--mount", "--pid", "--fork", "--kill-child", "sh"])
        .arg(state.join("rig.sh"))
        .arg(&root)
        .arg(&state)
        .env_remove("KRB5_CONFIG")
        .env_remove("KRB5CCNAME")
        .env_remove("LDAPNOINIT")
        .env_remove("TRUENAS_IPA_PASSWORD")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .expect("unshare, to run sssd");
    let mut rig = Sssd { child, state };

    let alice_dn = user_dn(config, &users.alice);
    let query = Query {
        attributes: &["uidNumber", "gidNumber", "ipaNTSecurityIdentifier"],
        ..Query::new(&alice_dn, Scope::Base, "(objectClass=*)")
    };
    let found = admin.ldap().search(&query).unwrap();
    let entry = &found.entries[0];
    let uid: u32 = entry.first("uidNumber").unwrap().parse().unwrap();
    let gid: u32 = entry.first("gidNumber").unwrap().parse().unwrap();
    let sid = entry.first("ipaNTSecurityIdentifier").map(str::to_owned);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let mut nss = loop {
        let served = Client::connect(&pipes)
            .and_then(|mut client| client.getpwnam(&users.alice).map(|found| (client, found)));
        if let Ok((client, Some(_))) = served {
            break client;
        }
        if let Some(status) = rig.child.try_wait().unwrap() {
            panic!("sssd ended ({status}):\n{}", rig.log());
        }
        assert!(
            std::time::Instant::now() < deadline,
            "sssd did not serve alice: {served:?}\n{}",
            rig.log()
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    };

    let alice = nss.getpwnam(&users.alice).unwrap().unwrap();
    assert_eq!(alice.name, users.alice);
    assert_eq!((alice.uid, alice.gid), (uid, gid));
    assert_eq!(gid, uid);
    assert_eq!(alice.gecos, format!("Suite {}", users.alice));
    assert_eq!(alice.dir, format!("/home/{}", users.alice));
    assert_eq!(alice.shell, "/bin/sh");
    assert_eq!(nss.getpwuid(uid).unwrap(), Some(alice.clone()));
    let group = nss.getgrnam(&users.alice).unwrap().unwrap();
    assert_eq!(group.gid, gid);
    assert!(group.members.is_empty(), "{group:?}");
    assert!(!nss.initgroups(&users.alice).unwrap().contains(&gid));
    assert!(nss.getpwnam(&users.disabled).unwrap().is_some());
    let unknown = format!("{PREFIX}nobody");
    assert_eq!(nss.getpwnam(&unknown).unwrap(), None);

    let smb = host.smb_domain().unwrap().expect("the domain is an SMB domain");
    let sid = sid.expect("a SID for alice in an SMB domain");
    assert!(sid.starts_with(&format!("{}-", smb.sid)), "{sid}");
    let (found, kind) = nss.sid_by_name(&users.alice).unwrap().unwrap();
    assert_eq!(found.to_string(), sid);
    assert_eq!(kind, IdKind::Uid);
    assert_eq!(nss.id_by_sid(&found).unwrap(), Some(UnixId::uid(uid)));

    let mut client = truenas_ds_client::Client::connect_at(Backend::Sss, &pipes).unwrap();
    assert_eq!(client.user_by_name(&users.alice).unwrap(), Some(alice));
    let groups = client.groups_of(&users.alice).unwrap().unwrap();
    assert!(groups.contains(&gid), "{groups:?}");

    let mut pam = Pam::connect(&pipes).unwrap();
    let domain = Some(config.domain.clone());
    for (user, status) in [
        (&users.alice, PamStatus::Success),
        (&users.disabled, PamStatus::PermissionDenied),
        (&users.expired, PamStatus::Success),
        (&users.locked, PamStatus::Success),
        (&users.stale, PamStatus::Success),
    ] {
        assert_eq!(
            pam.account(user, "login").unwrap(),
            Account {
                status,
                domain: domain.clone(),
            },
            "{user}"
        );
    }
    assert_eq!(
        pam.account(&unknown, "login").unwrap(),
        Account {
            status: PamStatus::UnknownUser,
            domain: None,
        }
    );
    cache_agrees(config, fqdn, keytab, users, &mut nss, &admin.ldap(), &pipes);
    drop(nss);
    drop(rig);
    let _ = fqdn;
}

fn cache_agrees(
    config: &Config,
    fqdn: &str,
    keytab: &Path,
    users: &Users,
    nss: &mut truenas_ds_client::sss::Client,
    admin: &Conn,
    pipes: &Path,
) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Identity, Page};
    use truenas_ds_client::{Error as DsError, Status};

    const EINVAL: u32 = 22;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache").display().to_string();
    let text = format!(
        "[cache]\npath = {path}\nverify = 0\n\n\
         [domain {domain}]\nkind = ipa\nrealm = {realm}\nservers = {server}\nbase = {base}\n\
         keytab = {keytab}\nprincipal = host/{fqdn}@{realm}\nunix_nss_info = yes\n",
        domain = config.domain,
        realm = config.realm,
        server = config.server,
        base = config.base,
        keytab = keytab.display(),
    );
    let settings = Settings::parse(&text).unwrap();
    kinit_password(&users.alice, password(), None).expect("alice's ticket in the default cache");
    let holder = || {
        Ccache::system_default()
            .unwrap()
            .principal()
            .unwrap()
            .unparse()
            .unwrap()
    };
    let before = holder();
    let secrets = Rc::new(Secrets::default());
    built(|lp, done| truenas_ds_cache::build(lp, &settings, secrets, done)).unwrap();
    assert_eq!(holder(), before);
    let cache = Cache::open(&settings.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let cached_users = cache.users(&all).unwrap();
    let cached_groups = cache.groups(&all).unwrap();
    let compared_users = truenas_testkit::live::compared(&cached_users, |user| user.name.as_str());
    let compared_groups = truenas_testkit::live::compared(&cached_groups, |group| group.name.as_str());
    let viewed = cached_users
        .iter()
        .find(|user| user.name == users.stale)
        .expect("the stale user, under the host's view");
    assert_eq!(
        (
            viewed.uid,
            viewed.gid,
            viewed.home.as_str(),
            viewed.shell.as_str(),
            viewed.gecos.as_str()
        ),
        (VIEW_UID, VIEW_GID, VIEW_HOME, VIEW_SHELL, VIEW_GECOS)
    );
    let renamed = format!("{}-renamed", users.alice.trim_end_matches("-alice"));
    let renamed = cached_groups
        .iter()
        .find(|group| group.name == renamed)
        .expect("the group that the view renames");
    assert_eq!(renamed.gid, VIEW_GROUP_GID);
    assert_eq!(renamed.members, std::slice::from_ref(&users.stale));
    for name in [
        &users.alice,
        &users.disabled,
        &users.expired,
        &users.locked,
        &users.stale,
    ] {
        let cached = cached_users.iter().find(|user| &user.name == name);
        let cached = cached.unwrap_or_else(|| panic!("{name} is not cached"));
        let found = admin
            .search(&Query {
                attributes: &["ipaUniqueID", "ipaNTSecurityIdentifier"],
                ..Query::new(&user_dn(config, name), Scope::Base, "(objectClass=*)")
            })
            .unwrap();
        let entry = &found.entries[0];
        let directory = Identity::Ipa {
            unique_id: entry.first("ipaUniqueID").map(str::to_owned),
            sid: entry
                .first("ipaNTSecurityIdentifier")
                .map(|sid| sid.parse().unwrap()),
        };
        assert_eq!(cached.identity, directory, "{name}");
        let Identity::Ipa {
            unique_id: Some(unique_id),
            ..
        } = &cached.identity
        else {
            panic!("{name} has no ipaUniqueID");
        };
        let by_uuid = cache.user_by_uuid(&unique_id.parse().unwrap()).unwrap();
        assert_eq!(by_uuid.map(|user| user.name).as_ref(), Some(name), "{name}");
    }
    assert!(
        cached_groups.iter().any(|group| group.name == "admins"),
        "admins is not cached"
    );
    let upper = users.alice.to_uppercase();
    assert_eq!(nss.getpwnam(&upper).unwrap(), None);
    assert_eq!(nss.getgrnam("ADMINS").unwrap(), None);
    assert_eq!(cache.user_by_name(&upper, Case::Daemon).unwrap(), None);
    assert_eq!(cache.group_by_name("ADMINS", Case::Daemon).unwrap(), None);
    let alice = cache.user_by_name(&upper, Case::Insensitive).unwrap();
    assert_eq!(alice.map(|user| user.name), Some(users.alice.clone()));

    let service = format!("cifs/{fqdn}");
    let machine = format!(
        "{}$",
        fqdn.split('.')
            .next()
            .unwrap()
            .replace('-', "")
            .to_ascii_uppercase()
    );
    for name in [&service, &machine] {
        let entry = nss.getpwnam(name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("sssd does not know {name}"));
        assert_eq!(
            (&*entry.name, &*entry.dir),
            (service.as_str(), "/dev/null"),
            "{name}"
        );
        let cached = cache.user_by_name(name, Case::Daemon).unwrap();
        let cached = cached.unwrap_or_else(|| panic!("{name} is not cached"));
        assert_eq!(
            (&*cached.name, cached.uid, cached.gid, &*cached.home),
            (&*entry.name, entry.uid, entry.gid, &*entry.dir),
            "{name}"
        );
    }

    for user in &compared_users {
        let entry = nss.getpwnam(&user.name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("sssd does not know {}", user.name));
        assert_eq!(
            (
                &*entry.name,
                entry.uid,
                entry.gid,
                &*entry.gecos,
                &*entry.dir,
                &*entry.shell
            ),
            (
                &*user.name,
                user.uid,
                user.gid,
                &*user.gecos,
                &*user.home,
                &*user.shell
            ),
            "{user:?}"
        );
    }
    for group in &compared_groups {
        let entry = nss.getgrnam(&group.name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("sssd does not know {}", group.name));
        let mut members = entry.members.clone();
        members.sort();
        members.dedup();
        assert_eq!(
            (&*entry.name, entry.gid, &members),
            (&*group.name, group.gid, &group.members),
            "{group:?}"
        );
    }

    let sssd_sid =
        |found: Result<Option<(truenas_ds_client::Sid, truenas_ds_client::IdKind)>, DsError>| match found {
            Ok(found) => found.map(|(sid, _)| sid.to_string()),
            Err(DsError::Status(Status::Errno(EINVAL))) => None,
            Err(err) => panic!("{err}"),
        };
    for user in &compared_users {
        let ours = user.identity.sid().map(ToString::to_string);
        assert_eq!(ours, sssd_sid(nss.sid_by_user_name(&user.name)), "{}", user.name);
    }
    for group in &compared_groups {
        let ours = group.identity.sid().map(ToString::to_string);
        assert_eq!(
            ours,
            sssd_sid(nss.sid_by_group_name(&group.name)),
            "{}",
            group.name
        );
    }

    truenas_testkit::check!("sssd::lookups_by_id_and_sid", || {
        let alice = cached_users.iter().find(|user| user.name == users.alice).unwrap();
        assert!(alice.identity.sid().is_some(), "{} has no SID", users.alice);
        let first = |dn: &str, name: &str| -> u32 {
            let query = Query {
                attributes: &[name],
                ..Query::new(dn, Scope::Base, "(objectClass=*)")
            };
            let found = admin.search(&query).unwrap();
            found.entries[0].first(name).unwrap().parse().unwrap()
        };
        let viewed_uid = first(&user_dn(config, &users.stale), "uidNumber");
        let tag = users.alice.trim_end_matches("-alice");
        let viewed_group = format!("cn={tag}-viewed,cn=groups,cn=accounts,{}", config.base);
        let viewed_gid = first(&viewed_group, "gidNumber");
        for user in &compared_users {
            let name = Some(user.name.as_str());
            let by_uid = cache.user_by_uid(user.uid).unwrap();
            assert_eq!(
                by_uid.as_ref().map(|found| found.name.as_str()),
                name,
                "{}",
                user.name
            );
            let entry = nss.getpwuid(user.uid).unwrap();
            assert_eq!(
                entry.as_ref().map(|entry| entry.name.as_str()),
                name,
                "{}",
                user.name
            );
            if let Some(sid) = user.identity.sid() {
                let by_sid = cache.user_by_sid(sid).unwrap();
                assert_eq!(
                    by_sid.as_ref().map(|found| found.name.as_str()),
                    name,
                    "{}",
                    user.name
                );
                let theirs = sid.clone();
                let mapped = nss.id_by_sid(&theirs).unwrap();
                let held = if user.name == users.stale {
                    viewed_uid
                } else {
                    user.uid
                };
                assert_eq!(mapped.map(|mapped| mapped.id), Some(held), "{}", user.name);
            }
        }
        for group in &compared_groups {
            let name = Some(group.name.as_str());
            let by_gid = cache.group_by_gid(group.gid).unwrap();
            assert_eq!(
                by_gid.as_ref().map(|found| found.name.as_str()),
                name,
                "{}",
                group.name
            );
            let entry = nss.getgrgid(group.gid).unwrap();
            assert_eq!(
                entry.as_ref().map(|entry| entry.name.as_str()),
                name,
                "{}",
                group.name
            );
            if let Some(sid) = group.identity.sid() {
                let by_sid = cache.group_by_sid(sid).unwrap();
                assert_eq!(
                    by_sid.as_ref().map(|found| found.name.as_str()),
                    name,
                    "{}",
                    group.name
                );
                let theirs = sid.clone();
                let mapped = nss.id_by_sid(&theirs).unwrap();
                let held = if group.gid == VIEW_GROUP_GID {
                    viewed_gid
                } else {
                    group.gid
                };
                assert_eq!(mapped.map(|mapped| mapped.id), Some(held), "{}", group.name);
            }
        }
    });
    truenas_testkit::check!("sssd::verify", || {
        let other = tempfile::tempdir().unwrap();
        let checked = text
            .replace(&path, &other.path().join("cache").display().to_string())
            .replace("verify = 0\n", &format!("verify = {}\n", verify_count()));
        assert_eq!(verified(&checked, pipes), "ok");
    });
    truenas_testkit::check!("sssd::verify_needs_the_daemon", || {
        let other = tempfile::tempdir().unwrap();
        let empty = other.path().join("pipes");
        fs::create_dir(&empty).unwrap();
        let checked = text
            .replace(&path, &other.path().join("cache").display().to_string())
            .replace("verify = 0\n", &format!("verify = {}\n", verify_count()));
        let outcome = verified(&checked, &empty);
        assert!(
            outcome.contains("the cache and the daemon differ in"),
            "{outcome}"
        );
    });

    refresh_agrees(&text, users, admin, config);
    certificate_maps(&text, users, admin, config, nss);
}

/// sss-certmap(5): the run's rules map certificates as sssd maps them, by their priority and domains, and in
/// place of the default rule.
fn certificate_maps(
    text: &str,
    users: &Users,
    admin: &Conn,
    config: &Config,
    nss: &mut truenas_ds_client::sss::Client,
) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Confirm, Confirmed, Mapping};
    use truenas_ds_client::{Error as DsError, Status};

    const ENOENT: u32 = 2;

    let tag = users.alice.trim_end_matches("-alice");
    let issued = |ca: &str, subject: &[(&str, &str)], email: Option<&str>| {
        mapped_certificate(&[("CN", &format!("{tag} {ca}"))], subject, email)
    };
    let alice_cn = [("CN", users.alice.as_str())];
    let published = issued("CA0", &alice_cn, None);
    let by_data = issued("CA1", &alice_cn, None);
    let stale_mail = format!("{}@{}", users.stale, config.domain);
    let by_mail = issued("CA2", &[("CN", "mail")], Some(&stale_mail));
    let outranked = issued("CA1", &[("CN", users.locked.as_str())], None);
    let elsewhere = issued("CA3", &alice_cn, None);
    let twin = format!("{tag}-twin");
    let shared = issued("CA1", &[("CN", twin.as_str())], None);
    let by_uid = issued("CA4", &[("UID", users.stale.as_str()), ("CN", "uid")], None);
    let unmatched = mapped_certificate(&[("CN", "unrelated")], &alice_cn, None);
    let other = client_certificate("nobody");
    let data = |subject: &str| format!("X509:<I>CN={tag} CA1<S>CN={subject}");
    let modify = |name: &str, changes: Vec<Modification>| {
        admin.modify(&user_dn(config, name), &changes).unwrap();
    };
    let certmap_data = |name: &str, subject: &str| {
        modify(
            name,
            vec![
                Modification::Add(value("objectClass", "ipaCertMapObject")),
                Modification::Add(value("ipaCertMapData", &data(subject))),
            ],
        );
    };
    certmap_data(&users.alice, &users.alice);
    certmap_data(&users.locked, &users.locked);
    certmap_data(&users.disabled, &twin);
    certmap_data(&users.expired, &twin);
    modify(
        &users.stale,
        vec![Modification::Replace(value("mail", &stale_mail))],
    );
    let certificate = |der: &[u8]| {
        vec![Modification::Add(Attribute {
            name: "userCertificate;binary".into(),
            values: vec![der.to_vec()],
        })]
    };
    modify(&users.alice, certificate(&published));
    modify(&users.stale, certificate(&unmatched));
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings::parse(&format!(
        "{}certificates = yes\n",
        text.replace(
            &text
                .lines()
                .find(|line| line.starts_with("path = "))
                .unwrap()
                .to_owned(),
            &format!("path = {}", dir.path().join("cache").display()),
        )
    ))
    .unwrap();
    let secrets = Rc::new(Secrets::default());
    built(|lp, done| truenas_ds_cache::build(lp, &settings, secrets, done)).unwrap();
    let cache = Cache::open(&settings.cache.path).unwrap();
    let suffix = format!("@{}", config.domain);
    let mut sssd = |der: &[u8]| -> Vec<String> {
        match nss.names_by_certificate(der) {
            Ok(names) => names
                .into_iter()
                .map(|(name, _)| name.strip_suffix(&suffix).map_or(name.clone(), str::to_owned))
                .collect(),
            Err(DsError::Status(Status::Errno(ENOENT))) => Vec::new(),
            Err(err) => panic!("{err}"),
        }
    };
    for (what, der, expected) in [
        ("published", &published, Some(&users.alice)),
        ("ipaCertMapData", &by_data, Some(&users.alice)),
        ("mail", &by_mail, Some(&users.stale)),
        ("priority", &outranked, None),
        ("domains", &elsewhere, None),
        ("two users", &shared, None),
        ("LDAPU1", &by_uid, Some(&users.stale)),
        ("no rule", &unmatched, None),
        ("no rule", &other, None),
    ] {
        let ours = cache.user_by_certificate(der).unwrap().map(|mapped| {
            assert_eq!(mapped.by, Mapping::Rule, "{what}");
            mapped.user.name
        });
        assert_eq!(ours.as_ref(), expected, "{what}: the cache");
        let theirs = sssd(der);
        match expected {
            Some(name) => assert_eq!(theirs, std::slice::from_ref(name), "{what}: sssd"),
            None if what == "two users" => assert_eq!(theirs.len(), 2, "{what}: sssd gives {theirs:?}"),
            None => assert_eq!(theirs, Vec::<String>::new(), "{what}: sssd"),
        }
    }

    let mut confirm = Confirm::new(&settings);
    for (name, expected) in [
        (&users.alice, Confirmed::Usable),
        (&users.disabled, Confirmed::Refused),
        (&users.expired, Confirmed::Refused),
    ] {
        let user = cache.user_by_name(name, Case::Sensitive).unwrap().unwrap();
        assert_eq!(confirm.check(&user).unwrap(), expected, "{name}");
    }
    let cas = cache.trusted_cas(&config.domain).unwrap().unwrap();
    assert!(!cas.is_empty(), "the host read no CA of the certificate store");
}

fn pac_names_the_user(config: &Config, fqdn: &str, keytab: &Path, users: &Users, admin: &IpaOn) {
    use truenas_gssapi::{Acceptor, AcceptorCred, Initiator, InitiatorCred, Name, Oid, Step};
    use truenas_pac::{Origin, Pac, Sid};

    let cred = AcceptorCred::from_keytab(&format!("FILE:{}", keytab.display()), None).unwrap();
    let _ticket = kinit_password(&users.alice, password(), Some("MEMORY:pac")).expect("alice's ticket");
    let principal = format!("host/{fqdn}@{}", config.realm);
    let target = Name::import(&principal, &Oid::nt_krb5_principal()).unwrap();
    let mut initiator = Initiator::new(target, &Oid::krb5())
        .with_credential(InitiatorCred::from_ccache("MEMORY:pac").unwrap());
    let mut acceptor = Acceptor::new(&cred);
    let (Step::Continue { token } | Step::Complete { token }) = initiator.step(&[]).unwrap();
    let (Step::Continue { token } | Step::Complete { token }) = acceptor.step(&token).unwrap();
    assert!(acceptor.is_established());
    initiator.step(&token).unwrap();
    let pac = acceptor.source_pac().unwrap().expect("a PAC in alice's ticket");
    let pac = Pac::decode(&pac).unwrap();
    let sids = pac.sids().expect("a logon information");

    let dn = user_dn(config, &users.alice);
    let query = Query {
        attributes: &["ipaNTSecurityIdentifier"],
        ..Query::new(&dn, Scope::Base, "(objectClass=*)")
    };
    let found = admin.ldap().search(&query).unwrap();
    let sid: Sid = found.entries[0]
        .first("ipaNTSecurityIdentifier")
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!((&sids[0].sid, sids[0].origin), (&sid, Origin::User));
    let client = pac.client().expect("a client information");
    assert!(client.name.eq_ignore_ascii_case(&users.alice), "{client:?}");
}

fn refresh_agrees(text: &str, users: &Users, admin: &Conn, config: &Config) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Page, Pass};

    let settings = Settings::parse(text).unwrap();
    let refresh = |settings: &Settings| {
        let secrets = Rc::new(Secrets::default());
        built(|lp, done| truenas_ds_cache::refresh(lp, settings, secrets, done)).unwrap()
    };
    let again = refresh(&settings);
    let held = &again.domains[0];
    assert_eq!(
        (held.pass, held.changed, again.derived),
        (Pass::Changes, 0, false)
    );

    let gecos = format!("Suite {} changed", users.alice);
    admin
        .modify(
            &user_dn(config, &users.alice),
            &[Modification::Replace(value("gecos", &gecos))],
        )
        .unwrap();
    let changed = refresh(&settings);
    assert_eq!(
        (
            changed.domains[0].pass,
            changed.domains[0].changed,
            changed.derived
        ),
        (Pass::Changes, 1, true)
    );
    let cache = Cache::open(&settings.cache.path).unwrap();
    let alice = cache.user_by_name(&users.alice, Case::Daemon).unwrap().unwrap();
    assert_eq!(alice.gecos, gecos);

    let checking = Settings::parse(&text.replacen("verify = 0\n", "verify = 0\npresence = 0\n", 1)).unwrap();
    let checked = refresh(&checking);
    assert_eq!(
        (
            checked.domains[0].pass,
            checked.domains[0].changed,
            checked.derived
        ),
        (Pass::ChangesAndPresence, 0, false)
    );

    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh = Settings::parse(&text.replace(
        &settings.cache.path.display().to_string(),
        &fresh_dir.path().join("cache").display().to_string(),
    ))
    .unwrap();
    let secrets = Rc::new(Secrets::default());
    built(|lp, done| truenas_ds_cache::build(lp, &fresh, secrets, done)).unwrap();
    let rebuilt = Cache::open(&fresh.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    assert_eq!(cache.users(&all).unwrap(), rebuilt.users(&all).unwrap());
    assert_eq!(cache.groups(&all).unwrap(), rebuilt.groups(&all).unwrap());
}

fn can_run_sssd(root: &Path) -> Result<(), String> {
    if fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid() != 0 {
        return Err("it needs root".into());
    }
    let provider = root.join("usr/lib/x86_64-linux-gnu/sssd/libsss_ipa.so");
    if !root.join("usr/sbin/sssd").is_file() || !provider.is_file() {
        return Err(format!("no sssd with its IPA provider under {}", root.display()));
    }
    for tool in ["unshare", "mount", "chroot"] {
        let found = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .iter()
            .any(|dir| Path::new(dir).join(tool).is_file());
        if !found {
            return Err(format!("no {tool} found"));
        }
    }
    let made = Command::new("unshare")
        .args(["--mount", "--pid", "--fork", "--kill-child", "true"])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("unshare: {e}"))?;
    if !made.status.success() {
        return Err(format!(
            "no namespaces here: {}",
            String::from_utf8_lossy(&made.stderr).trim()
        ));
    }
    Ok(())
}
