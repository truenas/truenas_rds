// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The crate against a real FreeIPA server.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::Answer;
use truenas_ipa::client::Ipa;
use truenas_ipa::{Error, Host, Keys, Service, SmbDomain};
use truenas_krb5::{Ccache, EncType, ErrCode, KeySpec, Keytab, kinit_keytab, kinit_password};
use truenas_ldap::client::{Attribute, Connector, Found, Ldap, Loop, Modification, Query, Resolver, Url};
use truenas_ldap::{Protection, ResultCode, Scope};

const CHILD: &str = "TRUENAS_IPA_SUITE_CHILD";
const SSSD_ROOT: &str = "TRUENAS_IPA_SSSD_ROOT";
const DIR: &str = "TRUENAS_IPA_SUITE_DIR";
const REQUIRE: &str = "TRUENAS_IPA_REQUIRE_SERVER";
const VERIFY: &str = "TRUENAS_IPA_SUITE_VERIFY";

const PASSED: &str = "passed";

const PREFIX: &str = "tnipa-";

const STALE: u64 = 3600;

fn password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(|| {
        let mut bytes = [0; 16];
        fs::File::open("/dev/urandom")
            .and_then(|mut random| random.read_exact(&mut bytes))
            .unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("Tn-{hex}-0")
    })
}

const AES256: EncType = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
const AES128: EncType = EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96;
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

fn skip(why: &str) {
    assert!(!required(), "{REQUIRE} is set and the suite cannot run: {why}");
    truenas_testkit::ignored!(why);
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
    let outcome = match sync(|lp, done| truenas_ds_cache::build(lp, &settings, secrets, done)) {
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
        return skip("no server named by TRUENAS_IPA_SERVER and TRUENAS_IPA_PASSWORD");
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
                return skip("a server named by its address needs root");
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
    static LOOP: Shared = Rc::new(RefCell::new(common::new_loop().expect("a loop, which needs io_uring")));
}

fn sync<T: 'static>(start: impl FnOnce(&mut Loop, Answer<T>)) -> T {
    let lp = LOOP.with(Rc::clone);
    let mut lp = lp.borrow_mut();
    common::wait(&mut lp, start)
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
    let tag = format!("{PREFIX}{}", std::process::id());

    let admin = administrator(&config).unwrap_or_else(|err| panic!("binding as the administrator: {err}"));
    assert_eq!(
        bound_as(&admin.ldap()),
        format!("uid={},cn=users,cn=accounts,{}", config.admin, config.base)
    );
    assert_eq!(admin.ldap().protection(), Protection::Confidentiality);

    let stale = generalized_time(now() - STALE);
    sweep(&admin, |run, created| {
        run == tag || created.is_some_and(|created| created < stale.as_str())
    });
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        run(&config, &dir, &tag, &admin);
    }));
    let swept = catch_unwind(AssertUnwindSafe(|| {
        let admin = administrator(&config).unwrap();
        sweep(&admin, |run, _| run == tag);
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

    truenas_testkit::check!("services", || services(config, dir, &fqdn, tag, &host, admin));
    truenas_testkit::check!("tickets", || tickets(config, &users, &host_cc, admin));
    truenas_testkit::check!("sssd", || sssd(config, dir, &fqdn, &keytab, &users, &host, admin));
    truenas_testkit::check!("pac", || pac_names_the_user(
        config, &fqdn, &keytab, &users, admin
    ));
    truenas_testkit::check!("leave", || leave(config, &fqdn, &keytab, &host, admin));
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
    is_run(run).then_some(run)
}

fn run_of_user(uid: &str) -> Option<&str> {
    let (run, user) = uid.rsplit_once('-')?;
    let ours = ["alice", "disabled", "expired", "locked", "stale"];
    (is_run(run) && ours.contains(&user)).then_some(run)
}

fn is_run(name: &str) -> bool {
    name.strip_prefix(PREFIX)
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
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
fn schema_table(ldap: &Conn) {
    let query = Query {
        attributes: &["attributeTypes"],
        ..Query::new("cn=schema", Scope::Base, "(objectClass=*)")
    };
    let found = ldap.search(&query).unwrap();
    let definitions: Vec<Vec<String>> = found.entries[0]
        .get("attributeTypes")
        .unwrap()
        .values
        .iter()
        .map(|value| tokens(&String::from_utf8_lossy(value)))
        .collect();
    let syntax_of = |name: &str| -> Option<String> {
        let mut name = name.to_ascii_lowercase();
        for _ in 0..8 {
            let definition = definitions.iter().find(|tokens| names(tokens).contains(&name))?;
            if let Some(syntax) = after(definition, "SYNTAX") {
                return Some(syntax.split('{').next().unwrap().to_owned());
            }
            name = after(definition, "SUP")?.to_ascii_lowercase();
        }
        None
    };
    for (name, syntax) in truenas_ipa::schema::ATTRIBUTES {
        let attribute = name.split(';').next().unwrap();
        assert_eq!(syntax_of(attribute).as_deref(), Some(*syntax), "{name}");
    }
}

fn under_memcheck() -> bool {
    fs::read_to_string("/proc/self/maps").is_ok_and(|maps| maps.contains("vgpreload"))
}

/// RFC 4512 §4.1.
fn tokens(definition: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut rest = definition;
    while let Some(first) = rest.chars().next() {
        match first {
            ' ' => rest = &rest[1..],
            '(' | ')' => {
                tokens.push(first.to_string());
                rest = &rest[1..];
            }
            '\'' => {
                let end = rest[1..].find('\'').map_or(rest.len(), |at| at + 1);
                tokens.push(rest[1..end].to_owned());
                rest = rest.get(end + 1..).unwrap_or("");
            }
            _ => {
                let end = rest.find([' ', '(', ')', '\'']).unwrap_or(rest.len());
                tokens.push(rest[..end].to_owned());
                rest = &rest[end..];
            }
        }
    }
    tokens
}

fn names(tokens: &[String]) -> Vec<String> {
    let Some(at) = tokens.iter().position(|token| token == "NAME") else {
        return Vec::new();
    };
    match tokens.get(at + 1).map(String::as_str) {
        Some("(") => tokens[at + 2..]
            .iter()
            .take_while(|token| *token != ")")
            .map(|name| name.to_ascii_lowercase())
            .collect(),
        Some(name) => vec![name.to_ascii_lowercase()],
        None => Vec::new(),
    }
}

fn after<'t>(tokens: &'t [String], keyword: &str) -> Option<&'t str> {
    let at = tokens.iter().position(|token| token == keyword)?;
    tokens.get(at + 1).map(String::as_str)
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
    let days = i64::try_from(secs / 86_400).unwrap();
    let rest = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[test]
fn generalized_times() {
    assert_eq!(generalized_time(0), "19700101000000Z");
    assert_eq!(generalized_time(951_782_400 + 3_723), "20000229010203Z");
    assert_eq!(generalized_time(4_102_444_799), "20991231235959Z");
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
    assert!(host.service(&principal).unwrap().unwrap().has_keys);

    let netbios = tag.replace('-', "").to_ascii_uppercase();
    let cifs = host.add_smb_service(fqdn, &netbios).unwrap();
    let principal = format!("cifs/{fqdn}@{}", config.realm);
    assert_eq!(cifs.principal, principal);
    assert_eq!(cifs.managed_by, [host_dn]);
    let password = password();
    let keys = host
        .new_keys(&principal, &[AES256, AES128, RC4], Some(password))
        .unwrap();
    assert_eq!(lengths(&keys), BTreeMap::from([(17, 16), (18, 32), (23, 16)]));
    // RFC 3962 and RFC 4757.
    let derived = Keytab::open(&format!("FILE:{}", dir.join("derived.keytab").display())).unwrap();
    for enctype in [AES256, AES128, RC4] {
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
             dyndns_update = false\n",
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
    assert_eq!(found.as_str(), sid);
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
         keytab = {keytab}\nprincipal = host/{fqdn}@{realm}\n",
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
    sync(|lp, done| truenas_ds_cache::build(lp, &settings, secrets, done)).unwrap();
    assert_eq!(holder(), before);
    let cache = Cache::open(&settings.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let cached_users = cache.users(&all).unwrap();
    let cached_groups = cache.groups(&all).unwrap();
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

    for user in &cached_users {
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
    for group in &cached_groups {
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
    for user in &cached_users {
        let ours = user.identity.sid().map(ToString::to_string);
        assert_eq!(ours, sssd_sid(nss.sid_by_user_name(&user.name)), "{}", user.name);
    }
    for group in &cached_groups {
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
        for user in &cached_users {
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
                let theirs: truenas_ds_client::Sid = sid.to_string().parse().unwrap();
                let mapped = nss.id_by_sid(&theirs).unwrap();
                assert_eq!(mapped.map(|mapped| mapped.id), Some(user.uid), "{}", user.name);
            }
        }
        for group in &cached_groups {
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
                let theirs: truenas_ds_client::Sid = sid.to_string().parse().unwrap();
                let mapped = nss.id_by_sid(&theirs).unwrap();
                assert_eq!(mapped.map(|mapped| mapped.id), Some(group.gid), "{}", group.name);
            }
        }
    });
    truenas_testkit::check!("sssd::verify", || {
        let other = tempfile::tempdir().unwrap();
        let checked = text
            .replace(&path, &other.path().join("cache").display().to_string())
            .replace("verify = 0\n", "verify = 100000\n");
        assert_eq!(verified(&checked, pipes), "ok");
    });
    truenas_testkit::check!("sssd::verify_needs_the_daemon", || {
        let other = tempfile::tempdir().unwrap();
        let empty = other.path().join("pipes");
        fs::create_dir(&empty).unwrap();
        let checked = text
            .replace(&path, &other.path().join("cache").display().to_string())
            .replace("verify = 0\n", "verify = 100000\n");
        let outcome = verified(&checked, &empty);
        assert!(
            outcome.contains("the cache and the daemon differ in"),
            "{outcome}"
        );
    });

    refresh_agrees(&text, users, admin, config);
    certificate_maps(&text, users, admin, config);
}

fn certificate_maps(text: &str, users: &Users, admin: &Conn, config: &Config) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Mapping};

    let published = client_certificate(&users.alice);
    let other = client_certificate("nobody");
    admin
        .modify(
            &user_dn(config, &users.alice),
            &[Modification::Add(Attribute {
                name: "userCertificate;binary".into(),
                values: vec![published.clone()],
            })],
        )
        .unwrap();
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
    sync(|lp, done| truenas_ds_cache::build(lp, &settings, secrets, done)).unwrap();
    let cache = Cache::open(&settings.cache.path).unwrap();
    let mapped = cache.user_by_certificate(&published).unwrap().unwrap();
    assert_eq!(
        (mapped.user.name.as_str(), mapped.by),
        (users.alice.as_str(), Mapping::Published)
    );
    assert_eq!(cache.user_by_certificate(&other).unwrap(), None);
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

fn client_certificate(name: &str) -> Vec<u8> {
    use openssl::asn1::{Asn1Integer, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};
    use openssl::x509::{X509Builder, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(7).unwrap()).unwrap())
        .unwrap();
    builder.set_issuer_name(&subject).unwrap();
    builder.set_subject_name(&subject).unwrap();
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
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

fn refresh_agrees(text: &str, users: &Users, admin: &Conn, config: &Config) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Page, Pass};

    let settings = Settings::parse(text).unwrap();
    let refresh = |settings: &Settings| {
        let secrets = Rc::new(Secrets::default());
        sync(|lp, done| truenas_ds_cache::refresh(lp, settings, secrets, done)).unwrap()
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
    sync(|lp, done| truenas_ds_cache::build(lp, &fresh, secrets, done)).unwrap();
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
