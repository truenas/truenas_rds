// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The directory, the KDC and winbindd of a real Active Directory domain.

mod on_loop;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use truenas_testkit::live::{generalized_time, is_run, random_hex, run_tag, verify_count};

use on_loop::Conn;
use truenas_ds_client::winbind::{self, SidType, TrustKind};
use truenas_ds_client::{Backend, Error, IdKind, Sid, UnixId};
use truenas_krb5::{
    Armor, EncType, ErrCode, InitOptions, KeySpec, Keytab, change_password_with, kinit_keytab,
    kinit_keytab_with, kinit_password, kinit_password_with,
};
use truenas_ldap::client::{Attribute, Entry, Modification, Query};
use truenas_ldap::{Protection, ResultCode, Scope};

const CHILD: &str = "TRUENAS_DS_AD_SUITE_CHILD";
const DIR: &str = "TRUENAS_DS_AD_SUITE_DIR";
const REQUIRE: &str = "TRUENAS_DS_REQUIRE_AD";
const REQUIRE_TRUST: &str = "TRUENAS_DS_REQUIRE_AD_TRUST";
const BIN_DIR: &str = "TRUENAS_DS_SAMBA_BIN";
const VERIFY: &str = "TRUENAS_DS_AD_SUITE_VERIFY";
const DNS: &str = "TRUENAS_DS_AD_DNS";
const SAM_LDB: &str = "TRUENAS_DS_AD_SAM_LDB";

const PASSED: &str = "passed";

const PREFIX: &str = "tnad";

const STALE: i64 = 3600;

fn password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(|| format!("Pw-{}-X7", random_hex(16)))
}

/// `idmap_rid(8)`.
const RID_RANGE_LOW: u32 = 200_000;
const RID_RANGE_HIGH: u32 = 2_199_999;

const AD_RANGE_LOW: u32 = 3_000_000;
const AD_RANGE_HIGH: u32 = 3_999_999;

const TRUSTED_RANGE_LOW: u32 = 4_000_000;
const TRUSTED_RANGE_HIGH: u32 = 5_999_999;

const EXPAND_GROUPS: u32 = 16;

#[derive(Clone)]
struct Config {
    server: String,
    address: Option<String>,
    domain: String,
    realm: String,
    base: String,
    admin: String,
    password: String,
    trusted: Option<Trusted>,
}

#[derive(Clone, Debug)]
struct Trusted {
    server: String,
    address: Option<String>,
    domain: String,
    realm: String,
}

impl Config {
    fn from_env() -> Option<Config> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let server = var("TRUENAS_DS_AD_SERVER")?.to_ascii_lowercase();
        let password = var("TRUENAS_DS_AD_PASSWORD")?;
        let domain = var("TRUENAS_DS_AD_DOMAIN")
            .unwrap_or_else(|| server.split_once('.').map_or(&*server, |(_, d)| d).to_owned());
        let realm = var("TRUENAS_DS_AD_REALM").unwrap_or_else(|| domain.to_ascii_uppercase());
        let base = var("TRUENAS_DS_AD_BASE").unwrap_or_else(|| {
            domain
                .split('.')
                .map(|label| format!("dc={label}"))
                .collect::<Vec<_>>()
                .join(",")
        });
        let trusted = var("TRUENAS_DS_AD_TRUSTED_SERVER").map(|server| {
            let server = server.to_ascii_lowercase();
            let domain = server.split_once('.').map_or(&*server, |(_, d)| d).to_owned();
            Trusted {
                address: var("TRUENAS_DS_AD_TRUSTED_ADDRESS"),
                realm: domain.to_ascii_uppercase(),
                server,
                domain,
            }
        });
        Some(Config {
            server,
            address: var("TRUENAS_DS_AD_ADDRESS"),
            domain,
            realm,
            base,
            admin: var("TRUENAS_DS_AD_ADMIN").unwrap_or_else(|| "Administrator".into()),
            password,
            trusted,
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
            .field("trusted", &self.trusted)
            .finish_non_exhaustive()
    }
}

fn required() -> bool {
    std::env::var_os(REQUIRE).is_some_and(|v| v == "1")
}

fn trust_required() -> bool {
    std::env::var_os(REQUIRE_TRUST).is_some_and(|v| v == "1")
}

const NAMESPACE: &str = r#"set -e
mount --make-rprivate /
mount --bind "$1/hosts" /etc/hosts
exec "$2" --exact active_directory --nocapture --test-threads=1
"#;

const VERIFY_NAMESPACE: &str = r#"set -e
mount --make-rprivate /
mkdir -p /var/run/samba/winbindd
mount --bind "$1" /var/run/samba/winbindd
exec "$2" --exact active_directory --nocapture --test-threads=1
"#;

fn build_for_verify(path: &Path) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    let settings = Settings::parse(&fs::read_to_string(path).unwrap()).unwrap();
    let outcome = match on_loop::build(&settings, Secrets::default()) {
        Ok(_) => "ok".to_owned(),
        Err(err) => err.to_string(),
    };
    fs::write(path.with_extension("outcome"), outcome).unwrap();
}

fn verified(text: &str, sockets: &Path) -> String {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("verify.conf");
    fs::write(&settings, text).unwrap();
    fs::write(dir.path().join("verify.sh"), VERIFY_NAMESPACE).unwrap();
    let status = Command::new("unshare")
        .args(["--mount", "sh"])
        .arg(dir.path().join("verify.sh"))
        .arg(sockets)
        .arg(std::env::current_exe().unwrap())
        .env(VERIFY, &settings)
        .status()
        .unwrap();
    assert!(status.success(), "the build in its own namespace: {status}");
    fs::read_to_string(settings.with_extension("outcome")).unwrap()
}

#[test]
fn active_directory() {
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
            "no controller named by TRUENAS_DS_AD_SERVER and \
             TRUENAS_DS_AD_PASSWORD",
        );
    };
    if config.trusted.is_none() {
        let why = "no trusted domain's controller is named by TRUENAS_DS_AD_TRUSTED_SERVER";
        assert!(!trust_required(), "{REQUIRE_TRUST} is set and {why}");
        truenas_testkit::ignored!("trusted_domain", why);
    }
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path();
    let mut realms = vec![(&config.realm, &config.server, &config.domain)];
    if let Some(trusted) = &config.trusted {
        realms.push((&trusted.realm, &trusted.server, &trusted.domain));
    }
    let mut krb5 = format!(
        "[libdefaults]\n\
         \x20   default_realm = {realm}\n\
         \x20   dns_lookup_realm = false\n\
         \x20   dns_lookup_kdc = false\n\
         \x20   rdns = false\n\
         \x20   dns_canonicalize_hostname = false\n\
         \x20   qualify_shortname = \"\"\n\
         \x20   udp_preference_limit = 1\n\
         [realms]\n",
        realm = config.realm,
    );
    for (realm, server, _) in &realms {
        krb5.push_str(&format!("    {realm} = {{\n        kdc = {server}\n    }}\n"));
    }
    krb5.push_str("[domain_realm]\n");
    for (realm, _, domain) in &realms {
        krb5.push_str(&format!("    .{domain} = {realm}\n    {domain} = {realm}\n"));
    }
    fs::write(t.join("krb5.conf"), krb5).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut command = match &config.address {
        None => {
            let mut command = Command::new(&exe);
            command.args(["--exact", "active_directory", "--nocapture", "--test-threads=1"]);
            command
        }
        Some(address) => {
            if fs::metadata("/proc/self").unwrap().uid() != 0 {
                return truenas_testkit::skip!(REQUIRE, "a controller named by its address needs root");
            }
            let mut hosts = format!("127.0.0.1 localhost\n{address} {}\n", config.server);
            if let Some(Trusted {
                address: Some(address),
                server,
                ..
            }) = &config.trusted
            {
                hosts.push_str(&format!("{address} {server}\n"));
            }
            fs::write(t.join("hosts"), hosts).unwrap();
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

struct Domain {
    samba: bool,
    netbios: String,
    sid: Sid,
}

fn child() {
    let config = Config::from_env().unwrap();
    let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
    let tag = format!("{PREFIX}{}", run_tag());

    let admin = administrator(&config).unwrap_or_else(|err| panic!("binding as the administrator: {err}"));
    assert_eq!(admin.protection(), Protection::Confidentiality);
    let domain = domain(&config, &admin);

    let stale = stale_before();
    truenas_testkit::check!("sweep", || {
        sweep(&config, &admin, |_, created| {
            created.is_some_and(|created| created < stale.as_str())
        });
    });
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        run(&config, &dir, &tag, &domain, &admin);
    }));
    let swept = catch_unwind(AssertUnwindSafe(|| {
        truenas_testkit::check!("swept", || {
            let admin = administrator(&config).unwrap();
            sweep(&config, &admin, |run, _| run == tag);
            let computer = format!("CN={},CN=Computers,{}", tag.to_ascii_uppercase(), config.base);
            delete_tree(&admin, &computer);
        });
    }));
    if let Err(panic) = outcome.and(swept) {
        resume_unwind(panic);
    }
    fs::write(dir.join(PASSED), b"").unwrap();
}

fn administrator(config: &Config) -> Result<Conn, truenas_ldap::Error> {
    let config = config.clone();
    Conn::lasting(move || {
        kinit_password(&config.admin, &config.password, None).expect("a ticket as the administrator");
        let admin = Conn::open(&format!("ldap://{}", config.server))?;
        admin.bind_gssapi()?;
        Ok(admin)
    })
}

fn run(config: &Config, dir: &Path, tag: &str, domain: &Domain, admin: &Conn) {
    let users = truenas_testkit::check!("users", || Users::add(config, tag, admin));
    truenas_testkit::check!("directory", || directory(config, domain, &users, admin));
    if std::env::var_os(DNS).is_none_or(|v| v != "1") {
        truenas_testkit::ignored!(
            "generic_dns_discovery",
            format!("{DNS} does not say that this host's DNS serves the domain")
        );
    } else {
        truenas_testkit::check!("generic_dns_discovery", || generic_dns_discovery(
            config, &users, admin
        ));
    }
    truenas_testkit::check!("dns_update", || dns_update(config, tag));
    truenas_testkit::check!("tickets", || tickets(config, domain, &users, admin));
    truenas_testkit::check!("upn_logons", || upn_logons(config, &users, admin));
    truenas_testkit::check!("armour", || armour(config, domain, &users, admin));
    truenas_testkit::check!("machine_keys", || machine_keys(config, tag, &users, admin));
    member(config, dir, tag, domain, &users, admin);
    truenas_testkit::check!("refresh", || refresh(config, tag, domain, &users, admin));
    truenas_testkit::check!("certificates", || certificates(
        config, tag, domain, &users, admin
    ));
    truenas_testkit::check!("pac", || pac_holds_the_token(config, tag, &users, admin));
    truenas_testkit::check!("netlogon", || dc_checks_the_pac(
        config, tag, domain, &users, admin
    ));
    truenas_testkit::check!("delegation", || delegation_names_the_user(
        config, tag, &users, admin
    ));
    truenas_testkit::check!("salts", || salts(config, tag, &users, admin));
    match std::env::var_os(SAM_LDB) {
        Some(sam) => truenas_testkit::check!("sid_history", || sid_history(
            config,
            domain,
            &users,
            Path::new(&sam)
        )),
        None => truenas_testkit::ignored!(
            "sid_history",
            format!("{SAM_LDB} names no database of the domain controller")
        ),
    }
}

/// [MS-LSAT] 3.1.1.1.7: a SID of an account's history finds the account in a cache built from the domain,
/// and one of a group's finds the group. Samba takes `sIDHistory` only through its database, as root.
fn sid_history(config: &Config, domain: &Domain, users: &Users, sam: &Path) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Sid as CachedSid};

    let old_user: CachedSid = "S-1-5-21-1111-2222-3333-1104".parse().unwrap();
    let old_group: CachedSid = "S-1-5-21-1111-2222-3333-1201".parse().unwrap();
    for (dn, sid) in [
        (users.dn(&users.alice), &old_user),
        (users.dn(&users.group), &old_group),
    ] {
        let mut child = Command::new("ldbmodify")
            .arg("-H")
            .arg(sam)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let ldif = format!("dn: {dn}\nchangetype: modify\nadd: sIDHistory\nsIDHistory: {sid}\n");
        child.stdin.take().unwrap().write_all(ldif.as_bytes()).unwrap();
        let said = child.wait_with_output().unwrap();
        assert!(
            said.status.success(),
            "ldbmodify: {}",
            String::from_utf8_lossy(&said.stderr)
        );
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache");
    let settings = Settings::parse(&format!(
        "[cache]\npath = {path}\nverify = 0\n\n\
         [domain {name}]\nkind = ad\nrealm = {realm}\nnetbios_name = {netbios}\nservers = {server}\n\
         timeout = {limit}\nidmap = rid\nrange = {RID_RANGE_LOW}-{RID_RANGE_HIGH}\nhomedir = /home/%D/%U\n\
         shell = /bin/sh\n",
        path = path.display(),
        name = config.domain,
        realm = config.realm,
        netbios = domain.netbios,
        server = config.server,
        limit = truenas_testkit::live::build_limit().as_secs(),
    ))
    .unwrap();
    on_loop::build(&settings, Secrets::default()).unwrap();
    let cache = Cache::open(&path).unwrap();
    let alice = cache
        .user_by_sid(&old_user)
        .unwrap()
        .expect("alice by her old SID");
    assert!(
        alice.name.ends_with(&users.alice.to_ascii_lowercase()),
        "{}",
        alice.name
    );
    assert_eq!(alice.identity.history(), std::slice::from_ref(&old_user));
    assert_ne!(alice.identity.sid(), Some(&old_user));
    let group = cache
        .group_by_sid(&old_group)
        .unwrap()
        .expect("the group by its old SID");
    assert!(
        group.name.ends_with(&users.group.to_ascii_lowercase()),
        "{}",
        group.name
    );
    assert_eq!(group.identity.history(), std::slice::from_ref(&old_group));
}

/// RFC 2782 and RFC 2307: a generic LDAP domain that names no servers finds a DC through the domain's
/// `_ldap._tcp` records, and bound with the administrator's ticket reads the suite's own user and group,
/// which the step gives RFC 2307 ids, as entries of Active Directory's classes. The search bases are the
/// suite's OU, under which a DC gives no continuation reference.
fn generic_dns_discovery(config: &Config, users: &Users, admin: &Conn) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case};

    let set = |name: &str, attributes: &[(&str, &str)]| {
        let changes: Vec<Modification> = attributes
            .iter()
            .map(|(attribute, text)| Modification::Replace(value(attribute, text)))
            .collect();
        admin.modify(&users.dn(name), &changes).unwrap();
    };
    set(
        &users.alice,
        &[("uidNumber", "7000001"), ("gidNumber", "7000010")],
    );
    set(&users.group, &[("gidNumber", "7000010")]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cache");
    let settings = Settings::parse(&format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain {}]\nkind = ldap\nbase = {}\nuser_base = {ou}\ngroup_base = {ou}\nbind = gssapi\n\
         schema = rfc2307bis\nuser_object_class = user\nuser_name = sAMAccountName\n\
         group_object_class = group\n",
        path.display(),
        config.domain,
        config.base,
        ou = users.ou,
    ))
    .unwrap();
    let report =
        on_loop::build(&settings, Secrets::default()).unwrap_or_else(|err| panic!("the build: {err}"));
    let built: Vec<(&str, usize, usize)> = report
        .domains
        .iter()
        .map(|built| (built.domain.as_str(), built.users, built.groups))
        .collect();
    assert_eq!(built, [(config.domain.as_str(), 1, 1)], "{report:?}");
    let cache = Cache::open(&path).unwrap();
    let alice = cache
        .user_by_name(&users.alice, Case::Sensitive)
        .unwrap()
        .expect("alice");
    assert_eq!(
        (alice.uid, alice.gid, alice.gecos.as_str()),
        (7_000_001, 7_000_010, users.alice.as_str())
    );
    let group = cache
        .group_by_name(&users.group, Case::Sensitive)
        .unwrap()
        .expect("the group");
    assert_eq!(
        (group.gid, &group.members[..]),
        (7_000_010, std::slice::from_ref(&users.alice))
    );
    let unset = |name: &str, attributes: &[&str]| {
        let changes: Vec<Modification> = attributes
            .iter()
            .map(|attribute| {
                Modification::Delete(Attribute {
                    name: (*attribute).to_owned(),
                    values: Vec::new(),
                })
            })
            .collect();
        admin.modify(&users.dn(name), &changes).unwrap();
    };
    unset(&users.alice, &["uidNumber", "gidNumber"]);
    unset(&users.group, &["gidNumber"]);
}

/// [MS-KILE] 3.1.1.2 and RFC 4120 §5.2.7.5: the salt that the KDC gives a user account is the name of its UPN
/// where it has one and its sAMAccountName where it has none, after the realm, and the keys under it get the
/// user a ticket.
fn salts(config: &Config, tag: &str, users: &Users, admin: &Conn) {
    use truenas_krb5::{EncType, InitOptions, KeySpec, Keytab, etype_info, kinit_keytab};

    for (account, upn) in [
        (
            format!("{tag}-salt"),
            Some(format!("{tag}-by-upn@{}", config.domain)),
        ),
        (format!("{tag}-plain"), None),
    ] {
        let mut attributes = vec![
            value("objectClass", "user"),
            value("cn", &account),
            value("sAMAccountName", &account),
            unicode_password(password()),
            value("userAccountControl", "512"),
        ];
        if let Some(upn) = &upn {
            attributes.push(value("userPrincipalName", upn));
        }
        admin.add(&users.dn(&account), &attributes).unwrap();
        let principal = format!("{account}@{}", config.realm);
        let info = etype_info(&principal, &InitOptions::default()).unwrap();
        let salt = truenas_ad::computer::user_salt(&config.domain, &account, upn.as_deref());
        assert_eq!(String::from_utf8_lossy(&info.salt), salt, "{account}");
        let kt = Keytab::from_bytes(&[]).unwrap();
        let spec = KeySpec::Salted {
            password: password(),
            salt: salt.as_bytes(),
            iterations: None,
        };
        kt.add_entry(&principal, EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96, 1, spec)
            .unwrap();
        kinit_keytab(&principal, Some(&kt.name().unwrap()), Some("MEMORY:salted"))
            .unwrap_or_else(|err| panic!("a ticket with the keys of {account}'s salt: {err}"));
    }
}

/// The suite's service, which takes only AES keys, as an acceptor of a key table made from its password, and
/// the principal of that key table.
fn service_acceptor(
    config: &Config,
    users: &Users,
    admin: &Conn,
) -> (tempfile::TempDir, truenas_gssapi::AcceptorCred, String) {
    use truenas_krb5::{EncType, KeySpec, Keytab};

    admin
        .modify(
            &users.dn(&users.service),
            &[Modification::Replace(value(
                "msDS-SupportedEncryptionTypes",
                "24",
            ))],
        )
        .unwrap();
    let dn = users.dn(&users.service);
    let query = Query {
        attributes: &["msDS-KeyVersionNumber"],
        ..Query::new(&dn, Scope::Base, "(objectClass=*)")
    };
    let service = admin.search(&query).unwrap().entries.remove(0);
    let vno: u32 = service.first("msDS-KeyVersionNumber").unwrap().parse().unwrap();
    let principal = format!("host/{}.{}@{}", users.service, config.domain, config.realm);
    let salt = format!("{}{}", config.realm, users.service);
    let keytab = Keytab::from_bytes(&[]).unwrap();
    for enctype in [
        EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
        EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
    ] {
        let key = KeySpec::Salted {
            password: password(),
            salt: salt.as_bytes(),
            iterations: None,
        };
        keytab.add_entry(&principal, enctype, vno, key).unwrap();
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service.keytab");
    fs::write(&path, keytab.as_bytes().unwrap()).unwrap();
    let cred = truenas_gssapi::AcceptorCred::from_keytab(&format!("FILE:{}", path.display()), None).unwrap();
    (dir, cred, principal)
}

/// [MS-SFU] 3.2.5.1.2 and 3.2.5.2.4, a front end's ticket to the suite's service in alice's name, which it
/// gets by protocol transition and constrained delegation. The ticket names alice, and its PAC carries the
/// SERVICE_ASSERTED_IDENTITY of [MS-DTYP] 2.4.2.4 in place of AUTHENTICATION_AUTHORITY_ASSERTED_IDENTITY.
fn delegation_names_the_user(config: &Config, tag: &str, users: &Users, admin: &Conn) {
    use truenas_gssapi::{Acceptor, Initiator, InitiatorCred, Name, Oid, Step};
    use truenas_pac::{Origin, Pac, Sid};

    let (_dir, cred, principal) = service_acceptor(config, users, admin);
    let front = format!("{tag}-front");
    // [MS-ADTS] 2.2.16, NORMAL_ACCOUNT and TRUSTED_TO_AUTH_FOR_DELEGATION.
    let trusted_to_authenticate = (0x0000_0200 | 0x0100_0000).to_string();
    admin
        .add(
            &users.dn(&front),
            &[
                value("objectClass", "user"),
                value("cn", &front),
                value("sAMAccountName", &front),
                value("servicePrincipalName", &format!("HTTP/{front}.{}", config.domain)),
                value(
                    "msDS-AllowedToDelegateTo",
                    &format!("host/{}.{}", users.service, config.domain),
                ),
                unicode_password(password()),
                value("userAccountControl", &trusted_to_authenticate),
            ],
        )
        .unwrap();

    let forwardable = truenas_krb5::InitOptions {
        forwardable: Some(true),
        ..truenas_krb5::InitOptions::default()
    };
    let _front = truenas_krb5::kinit_password_with(&front, password(), Some("MEMORY:front"), &forwardable)
        .expect("the front end's own ticket");
    let own = InitiatorCred::from_ccache("MEMORY:front").unwrap();
    let alice = Name::import(
        format!("{}@{}", users.alice, config.realm),
        &Oid::nt_krb5_principal(),
    )
    .unwrap();
    let acting = own.impersonate(&alice).unwrap();
    let target = Name::import(&principal, &Oid::nt_krb5_principal()).unwrap();
    let mut initiator = Initiator::new(target, &Oid::krb5()).with_credential(acting);
    let mut acceptor = Acceptor::new(&cred);
    let (Step::Continue { token } | Step::Complete { token }) = initiator.step(&[]).unwrap();
    let (Step::Continue { token } | Step::Complete { token }) = acceptor.step(&token).unwrap();
    assert!(acceptor.is_established());
    initiator.step(&token).unwrap();
    let source = acceptor.source_name().unwrap().display().unwrap();
    assert!(
        source.eq_ignore_ascii_case(&format!("{}@{}", users.alice, config.realm)),
        "{source}"
    );

    let pac = acceptor
        .source_pac()
        .unwrap()
        .expect("a PAC in the delegated ticket");
    let pac = Pac::decode(&pac).unwrap();
    let sids = pac.sids().expect("a logon information");
    let dn = users.dn(&users.alice);
    let query = Query {
        attributes: &["objectSid"],
        ..Query::new(&dn, Scope::Base, "(objectClass=*)")
    };
    let entry = admin.search(&query).unwrap().entries.remove(0);
    let sid = Sid::from_bytes(&entry.get("objectSid").unwrap().values[0]).unwrap();
    assert_eq!((&sids[0].sid, sids[0].origin), (&sid, Origin::User));
    let service_asserted: Sid = "S-1-18-2".parse().unwrap();
    let authority_asserted: Sid = "S-1-18-1".parse().unwrap();
    assert!(
        sids.iter()
            .any(|token| token.origin == Origin::ExtraSid && token.sid == service_asserted),
        "{sids:?}"
    );
    assert!(
        !sids.iter().any(|token| token.sid == authority_asserted),
        "{sids:?}"
    );
    // [MS-PAC] 2.9 and [MS-SFU] 3.2.5.2.4.
    let delegation = pac.delegation().expect("the delegation information");
    let target = format!("host/{}.{}", users.service, config.domain).to_ascii_lowercase();
    assert!(
        delegation.proxy_target.to_ascii_lowercase().starts_with(&target),
        "{delegation:?}"
    );
    assert!(
        delegation.transited.len() == 1
            && delegation.transited[0]
                .to_ascii_lowercase()
                .contains(&front.to_ascii_lowercase()),
        "{delegation:?}"
    );
}

/// RFC 2136 §1, §2.4 and §2.5, RFC 3645 and RFC 1035 §3.3.13.
fn dns_update(config: &Config, tag: &str) {
    use std::net::{Ipv4Addr, Ipv6Addr, ToSocketAddrs, UdpSocket};
    use truenas_dns::Data;
    use truenas_dns::message::{RCODE_REFUSED, TYPE_A, TYPE_AAAA, TYPE_SOA, parse};
    use truenas_dns::update::{Change, Prerequisite, message};
    use truenas_dns::updater::Update;

    let server = (config.server.as_str(), truenas_dns::PORT)
        .to_socket_addrs()
        .unwrap()
        .next()
        .unwrap();
    let name = format!("{tag}.{}", config.domain);
    let address = Ipv4Addr::new(192, 0, 2, 77);
    let add = Change::Add {
        name: name.clone(),
        ttl: 300,
        data: Data::A(address),
    };

    let unsigned = message(0x5151, &config.domain, &[], std::slice::from_ref(&add)).unwrap();
    let socket = UdpSocket::bind(if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    socket.send_to(&unsigned, server).unwrap();
    let mut buf = [0; 512];
    let size = socket.recv(&mut buf).unwrap();
    let refused = parse(&buf[..size]).unwrap();
    assert_eq!(refused.id, 0x5151);
    assert_eq!(refused.rcode, RCODE_REFUSED, "an unsigned update was not refused");

    let zone = on_loop::dns_resolve(server, &config.domain, TYPE_SOA).unwrap();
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
        credential: None,
        timeout: Duration::from_secs(30),
    };
    let address6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x77);
    let add6 = Change::Add {
        name: name.clone(),
        ttl: 300,
        data: Data::Aaaa(address6),
    };
    on_loop::dns_update(update(
        vec![Prerequisite::NameNotInUse(name.clone())],
        vec![add, add6],
    ))
    .unwrap();
    for (rtype, data) in [(TYPE_A, Data::A(address)), (TYPE_AAAA, Data::Aaaa(address6))] {
        let answer = on_loop::dns_resolve(server, &name, rtype).unwrap();
        let held: Vec<&Data> = answer.records.iter().map(|record| &record.data).collect();
        assert_eq!(held, [&data], "{name} {rtype}");
    }

    on_loop::dns_update(update(
        vec![Prerequisite::NameInUse(name.clone())],
        vec![Change::DeleteName(name.clone())],
    ))
    .unwrap();
    for rtype in [TYPE_A, TYPE_AAAA] {
        let gone = on_loop::dns_resolve(server, &name, rtype);
        assert!(
            matches!(gone, Err(truenas_dns::Error::NxDomain { .. })),
            "{name} {rtype}: {gone:?}"
        );
    }
}

fn alices_pac(config: &Config, users: &Users, admin: &Conn) -> Vec<u8> {
    use truenas_gssapi::{Acceptor, Initiator, InitiatorCred, Name, Oid, Step};

    let (_dir, cred, principal) = service_acceptor(config, users, admin);
    let _ticket = kinit_password(&users.alice, password(), Some("MEMORY:pac")).expect("alice's ticket");
    let target = Name::import(&principal, &Oid::nt_krb5_principal()).unwrap();
    let mut initiator = Initiator::new(target, &Oid::krb5())
        .with_credential(InitiatorCred::from_ccache("MEMORY:pac").unwrap());
    let mut acceptor = Acceptor::new(&cred);
    let (Step::Continue { token } | Step::Complete { token }) = initiator.step(&[]).unwrap();
    let (Step::Continue { token } | Step::Complete { token }) = acceptor.step(&token).unwrap();
    assert!(acceptor.is_established());
    initiator.step(&token).unwrap();
    acceptor.source_pac().unwrap().expect("a PAC in alice's ticket")
}

/// [MS-NRPC] 3.1.4 and 3.3, and [MS-APDS] 3.2.5.5 and 3.2.5.6: a computer of the suite's own opens a secure
/// channel to the DC, which it names by the NetBIOS name of the DC's ping ([MS-ADTS] 6.3.1.9), and has the DC
/// check the KDC signature of alice's PAC, which the DC holds to be its own. The KDC signature of a PAC whose
/// server signature changed does not check.
fn dc_checks_the_pac(config: &Config, tag: &str, domain: &Domain, users: &Users, admin: &Conn) {
    use truenas_netlogon::client::{Dc, Machine};
    use truenas_netlogon::schannel::nt_hash;
    use truenas_pac::{Pac, Signed};

    let name = format!("{}NL", tag.to_ascii_uppercase());
    admin
        .add(
            &users.dn(&name),
            &[
                value("objectClass", "computer"),
                value("cn", &name),
                value("sAMAccountName", &format!("{name}$")),
                value("userAccountControl", "4096"),
                unicode_password(password()),
            ],
        )
        .unwrap();

    let pac = alices_pac(config, users, admin);
    let decoded = Pac::decode(&pac).unwrap();
    let client = decoded.client().expect("a client information");
    // [MS-DTYP] 2.3.3.
    let auth_time = u32::try_from(client.auth_time / 10_000_000 - 11_644_473_600).unwrap();
    let signed = Signed::check(&pac, &client.name, auth_time).unwrap();
    let at = pac
        .windows(signed.signature().len())
        .position(|window| window == signed.signature())
        .unwrap();
    let mut forged = pac.clone();
    forged[at] ^= 1;
    let forged = Signed::check(&forged, &client.name, auth_time).unwrap();

    let name_of_dc = on_loop::netbios_host(&config.server, &config.domain).expect("the DC's ping");
    let dc = Dc::new(&config.server, &name_of_dc);
    let machine = Machine {
        domain: domain.netbios.clone(),
        computer: name,
        nt_hash: nt_hash(password()).unwrap(),
    };
    let channel = on_loop::open_channel(dc, machine).expect("a secure channel to the DC");
    let held = on_loop::verify_pac(&channel, &signed);
    let refused = on_loop::verify_pac(&channel, &forged);
    on_loop::close_channel(channel);
    assert!(matches!(held, Ok(true)), "{held:?}");
    assert!(matches!(refused, Ok(false)), "{refused:?}");
}

/// [MS-ADTS] 3.1.1.4.5.19.
fn pac_holds_the_token(config: &Config, tag: &str, users: &Users, admin: &Conn) {
    use std::collections::BTreeSet;
    use truenas_pac::{Origin, Pac, Sid};

    let outer = format!("{tag}-outer");
    let local = format!("{tag}-local");
    for (name, group_type, member) in [
        (&outer, "-2147483646", users.dn(&users.group)),
        (&local, "-2147483644", users.dn(&users.alice)),
    ] {
        admin
            .add(
                &users.dn(name),
                &[
                    value("objectClass", "group"),
                    value("cn", name),
                    value("sAMAccountName", name),
                    value("groupType", group_type),
                    value("member", &member),
                ],
            )
            .unwrap();
    }

    let read = |dn: &str, attributes: &[&str]| {
        let query = Query {
            attributes,
            ..Query::new(dn, Scope::Base, "(objectClass=*)")
        };
        admin.search(&query).unwrap().entries.remove(0)
    };
    let pac = Pac::decode(&alices_pac(config, users, admin)).unwrap();
    let sids = pac.sids().expect("a logon information");

    let alice = read(
        &users.dn(&users.alice),
        &["objectSid", "tokenGroups", "primaryGroupID"],
    );
    let sid = Sid::from_bytes(&alice.get("objectSid").unwrap().values[0]).unwrap();
    let domain = Sid::new(
        sid.authority(),
        &sid.sub_authorities()[..sid.sub_authorities().len() - 1],
    )
    .unwrap();
    let primary = domain
        .with_rid(alice.first("primaryGroupID").unwrap().parse().unwrap())
        .unwrap();
    assert_eq!((&sids[0].sid, sids[0].origin), (&sid, Origin::User));
    assert_eq!((&sids[1].sid, sids[1].origin), (&primary, Origin::PrimaryGroup));
    let of_domain = |held: &Sid| {
        held.authority() == domain.authority()
            && held.sub_authorities().len() == domain.sub_authorities().len() + 1
            && held.sub_authorities().starts_with(domain.sub_authorities())
    };
    let held: BTreeSet<Sid> = sids[1..]
        .iter()
        .map(|token| token.sid.clone())
        .filter(of_domain)
        .collect();
    let token_groups: BTreeSet<Sid> = alice
        .get("tokenGroups")
        .unwrap()
        .values
        .iter()
        .map(|value| Sid::from_bytes(value).unwrap())
        .filter(of_domain)
        .collect();
    assert_eq!(held, token_groups);
    // [MS-DTYP] 2.4.2.4.
    let asserted: Sid = "S-1-18-1".parse().unwrap();
    assert!(
        sids.iter()
            .any(|token| token.origin == Origin::ExtraSid && token.sid == asserted),
        "{sids:?}"
    );
    for name in [&users.group, &outer, &local] {
        let group = read(&users.dn(name), &["objectSid"]);
        let group = Sid::from_bytes(&group.get("objectSid").unwrap().values[0]).unwrap();
        assert!(held.contains(&group), "{name}");
    }

    let upn = pac.upn_dns().expect("a UPN and DNS information");
    assert!(upn.dns_domain.eq_ignore_ascii_case(&config.domain), "{upn:?}");
    if let Some(sam_name) = &upn.sam_name {
        assert!(sam_name.eq_ignore_ascii_case(&users.alice), "{upn:?}");
        assert_eq!(upn.sid.as_ref(), Some(&sid));
    }
    let client = pac.client().expect("a client information");
    assert!(client.name.eq_ignore_ascii_case(&users.alice), "{client:?}");
}

/// [MS-WCCE] 2.2.2.7.7.4.
fn client_certificate(
    ca: &(openssl::x509::X509, openssl::pkey::PKey<openssl::pkey::Private>),
    serial: &[u8],
    name: &str,
    sid: Option<&str>,
) -> Vec<u8> {
    use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier};
    use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_slice(serial).unwrap()).unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_issuer_name(ca.0.subject_name()).unwrap();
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
    let ski = SubjectKeyIdentifier::new()
        .build(&builder.x509v3_context(Some(&ca.0), None))
        .unwrap();
    builder.append_extension(ski).unwrap();
    if let Some(sid) = sid {
        // A GeneralNames of one otherName [0], whose type is 1.3.6.1.4.1.311.25.2.1 and whose [0] holds an
        // OCTET STRING of the SID's text.
        let text = sid.as_bytes();
        let octets = [&[0x04, text.len() as u8][..], text].concat();
        let explicit = [&[0xa0, octets.len() as u8][..], &octets].concat();
        let type_id: &[u8] = &[
            0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02, 0x01,
        ];
        let other = [
            &[0xa0, (type_id.len() + explicit.len()) as u8][..],
            type_id,
            &explicit,
        ]
        .concat();
        let names = [&[0x30, other.len() as u8][..], &other].concat();
        let oid = Asn1Object::from_str("1.3.6.1.4.1.311.25.2").unwrap();
        let value = Asn1OctetString::new_from_bytes(&names).unwrap();
        builder
            .append_extension(X509Extension::new_from_der(&oid, false, &value).unwrap())
            .unwrap();
    }
    builder.sign(&ca.1, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

fn suite_ca(name: &str) -> (openssl::x509::X509, openssl::pkey::PKey<openssl::pkey::Private>) {
    use openssl::asn1::{Asn1Integer, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{BasicConstraints, KeyUsage};
    use openssl::x509::{X509Builder, X509NameBuilder};

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_text("DC", "test").unwrap();
    subject.append_entry_by_text("DC", "ci").unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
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
        .append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    builder
        .append_extension(KeyUsage::new().key_cert_sign().build().unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (builder.build(), key)
}

fn certificates(config: &Config, tag: &str, domain: &Domain, users: &Users, admin: &Conn) {
    let ca = suite_ca(&format!("{tag}-ca"));
    let configuration = admin
        .search(&Query {
            attributes: &["configurationNamingContext"],
            ..Query::new("", Scope::Base, "(objectClass=*)")
        })
        .unwrap()
        .entries[0]
        .first("configurationNamingContext")
        .unwrap()
        .to_owned();
    let store = format!("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,{configuration}");
    let der = ca.0.to_der().unwrap();
    let made = trust_ca(admin, &store, &der);
    let mapped = catch_unwind(AssertUnwindSafe(|| {
        map_certificates(config, tag, domain, users, admin, &ca, &store);
    }));
    distrust_ca(admin, &store, &der, made);
    if let Err(panic) = mapped {
        resume_unwind(panic);
    }
}

fn trust_ca(admin: &Conn, store: &str, der: &[u8]) -> bool {
    let ca = Attribute {
        name: "cACertificate".to_owned(),
        values: vec![der.to_vec()],
    };
    match admin.modify(store, &[Modification::Add(ca.clone())]) {
        Ok(()) => false,
        Err(truenas_ldap::Error::Server {
            code: ResultCode::NO_SUCH_OBJECT,
            ..
        }) => {
            let empty = |name: &str| Attribute {
                name: name.to_owned(),
                values: vec![vec![0]],
            };
            let attributes = [
                value("objectClass", "certificationAuthority"),
                ca,
                empty("authorityRevocationList"),
                empty("certificateRevocationList"),
            ];
            admin.add(store, &attributes).unwrap();
            true
        }
        Err(err) => panic!("{store}: {err}"),
    }
}

fn distrust_ca(admin: &Conn, store: &str, der: &[u8], made: bool) {
    if made {
        admin.delete(store).unwrap();
        return;
    }
    let ca = Attribute {
        name: "cACertificate".to_owned(),
        values: vec![der.to_vec()],
    };
    admin.modify(store, &[Modification::Delete(ca)]).unwrap();
}

fn map_certificates(
    config: &Config,
    tag: &str,
    domain: &Domain,
    users: &Users,
    admin: &Conn,
    ca: &(openssl::x509::X509, openssl::pkey::PKey<openssl::pkey::Private>),
    store: &str,
) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Confirm, Confirmed, Mapping};

    let issuer = format!("DC=test,DC=ci,CN={tag}-ca");
    let sid_of = |name: &str| -> String {
        let dn = users.dn(name);
        let query = Query {
            attributes: &["objectSid"],
            ..Query::new(&dn, Scope::Base, "(objectClass=*)")
        };
        let found = admin.search(&query).unwrap();
        sid_text(&found.entries[0].get("objectSid").unwrap().values[0]).to_string()
    };
    let published = client_certificate(ca, &[0x11], &users.alice, None);
    let serial = client_certificate(ca, &[0x12, 0x34], &users.disabled, None);
    let ski = client_certificate(ca, &[0x13], &users.stale, None);
    let by_sid = client_certificate(ca, &[0x14], &users.expired, Some(&sid_of(&users.expired)));
    let weak = client_certificate(ca, &[0x15], &users.locked, None);
    let service_sid = sid_of(&users.service);
    let by_issuer_sid = client_certificate(ca, &[0x16], &users.service, Some(&service_sid));
    let ski_hex = {
        let parsed = openssl::x509::X509::from_der(&ski).unwrap();
        let id = parsed.subject_key_id().unwrap().as_slice().to_vec();
        id.iter().map(|byte| format!("{byte:02X}")).collect::<String>()
    };
    let add = |name: &str, attribute: Attribute| {
        admin
            .modify(&users.dn(name), &[Modification::Add(attribute)])
            .unwrap();
    };
    add(
        &users.alice,
        Attribute {
            name: "userCertificate".to_owned(),
            values: vec![published.clone(), serial.clone()],
        },
    );
    add(
        &users.disabled,
        value("altSecurityIdentities", &format!("X509:<I>{issuer}<SR>3412")),
    );
    add(
        &users.stale,
        value("altSecurityIdentities", &format!("X509:<SKI>{ski_hex}")),
    );
    add(
        &users.locked,
        value("altSecurityIdentities", &format!("X509:<S>CN={}", users.locked)),
    );
    add(
        &users.service,
        value(
            "altSecurityIdentities",
            &format!("X509:<I>{issuer}<SID>{service_sid}"),
        ),
    );
    add(
        &users.locked,
        value(
            "altSecurityIdentities",
            &format!("X509:<I>{issuer}<SID>{}", sid_of(&users.expired)),
        ),
    );

    let dir = tempfile::tempdir().unwrap();
    let settings = Settings::parse(&format!(
        "[cache]\npath = {path}\nverify = 0\n\n\
         [domain {name}]\nkind = ad\nrealm = {realm}\nnetbios_name = {netbios}\nservers = {server}\n\
         timeout = {limit}\nidmap = rid\nrange = {RID_RANGE_LOW}-{RID_RANGE_HIGH}\nhomedir = /home/%D/%U\n\
         shell = /bin/sh\ncertificates = yes\n",
        path = dir.path().join("cache").display(),
        name = config.domain,
        realm = config.realm,
        netbios = domain.netbios,
        server = config.server,
        limit = truenas_testkit::live::build_limit().as_secs(),
    ))
    .unwrap();
    on_loop::build(&settings, Secrets::default()).unwrap();
    let cache = Cache::open(&settings.cache.path).unwrap();
    let netbios = &domain.netbios;
    let mapped = |der: &[u8]| {
        cache
            .user_by_certificate(der)
            .unwrap()
            .map(|mapped| (mapped.user.name, mapped.by))
    };
    let named = |name: &str| format!("{netbios}\\{name}");
    assert_eq!(
        mapped(&published),
        Some((named(&users.alice), Mapping::Published))
    );
    assert_eq!(
        mapped(&serial),
        Some((named(&users.disabled), Mapping::IssuerSerial))
    );
    assert_eq!(
        mapped(&ski),
        Some((named(&users.stale), Mapping::SubjectKeyIdentifier))
    );
    assert_eq!(mapped(&by_sid), Some((named(&users.expired), Mapping::Sid)));
    assert_eq!(mapped(&weak), None);
    assert_eq!(
        mapped(&by_issuer_sid),
        Some((named(&users.service), Mapping::IssuerSid))
    );

    let held = admin
        .search(&Query {
            attributes: &["cACertificate"],
            ..Query::new(store, Scope::Base, "(objectClass=*)")
        })
        .map(|found| {
            found
                .entries
                .first()
                .and_then(|entry| entry.get("cACertificate"))
                .map(|cas| cas.values.clone())
                .unwrap_or_default()
        })
        .unwrap_or_default();
    assert_eq!(cache.trusted_cas(&config.domain).unwrap(), Some(held));

    kinit_password(&users.service, password(), None).expect("the service's own ticket");
    let mut confirm = Confirm::new(&settings);
    let user = |der: &[u8]| cache.user_by_certificate(der).unwrap().unwrap().user;
    assert_eq!(confirm.check(&user(&published)).unwrap(), Confirmed::Usable);
    assert_eq!(confirm.check(&user(&serial)).unwrap(), Confirmed::Refused);
    assert_eq!(confirm.check(&user(&by_sid)).unwrap(), Confirmed::Refused);
    let stefan = cache
        .user_by_name(&named(&users.stefan_small), Case::Sensitive)
        .unwrap()
        .unwrap();
    assert_eq!(confirm.check(&stefan).unwrap(), Confirmed::Usable);
    assert_eq!(
        stefan.principal,
        Some(format!("{}@{}", users.stefan, config.realm))
    );
    administrator(config).expect("the administrator's ticket again");
}

fn refresh(config: &Config, tag: &str, domain: &Domain, users: &Users, admin: &Conn) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Page, Pass};

    let moved = format!("{tag}-mv");
    let holder = format!("{tag}-mvg");
    let renamed = format!("{tag}-rn");
    let gone = format!("{tag}-gone");
    let added = format!("{tag}-new");
    let account = |name: &str| {
        vec![
            value("objectClass", "user"),
            value("cn", name),
            value("sAMAccountName", name),
            value("userAccountControl", "514"),
        ]
    };
    for name in [&moved, &renamed, &gone] {
        admin.add(&users.dn(name), &account(name)).unwrap();
    }
    let group_dn = users.dn(&users.group);
    admin
        .add(
            &users.dn(&holder),
            &[
                value("objectClass", "group"),
                value("cn", &holder),
                value("sAMAccountName", &holder),
                value("groupType", "-2147483646"),
                Attribute {
                    name: "member".into(),
                    values: vec![users.dn(&moved).into_bytes(), users.dn(&gone).into_bytes()],
                },
            ],
        )
        .unwrap();

    let settings = |path: &Path, presence: u32| {
        Settings::parse(&format!(
            "[cache]\npath = {path}\nverify = 0\npresence = {presence}\n\n\
             [domain {name}]\nkind = ad\nrealm = {realm}\nnetbios_name = {netbios}\nservers = {server}\n\
             timeout = {limit}\nidmap = rid\nrange = {RID_RANGE_LOW}-{RID_RANGE_HIGH}\n\
             homedir = /home/%D/%U\nshell = /bin/sh\n",
            path = path.display(),
            name = config.domain,
            realm = config.realm,
            netbios = domain.netbios,
            server = config.server,
            limit = truenas_testkit::live::build_limit().as_secs(),
        ))
        .unwrap()
    };
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let kept = settings(&dir.path().join("cache"), 3600);
    let built = on_loop::build(&kept, Secrets::default()).unwrap();
    assert_eq!((built.domains[0].pass, built.derived), (Pass::Whole, true));
    let again = on_loop::refresh(&kept, Secrets::default()).unwrap();
    let held = &again.domains[0];
    assert_eq!(
        (held.pass, held.changed, again.derived),
        (Pass::Changes, 0, false)
    );
    assert_eq!(
        (held.users, held.groups),
        (built.domains[0].users, built.domains[0].groups)
    );

    let code = admin.rename(&users.dn(&moved), &format!("CN={moved}-x")).unwrap();
    assert_eq!(code, ResultCode::SUCCESS);
    admin
        .modify(
            &users.dn(&renamed),
            &[Modification::Replace(value(
                "sAMAccountName",
                &format!("{renamed}x"),
            ))],
        )
        .unwrap();
    admin.add(&users.dn(&added), &account(&added)).unwrap();
    admin
        .modify(
            &group_dn,
            &[Modification::Add(value("member", &users.dn(&added)))],
        )
        .unwrap();
    admin.delete(&users.dn(&gone)).unwrap();

    let netbios = &domain.netbios;
    let qualified = |name: &str| format!("{netbios}\\{name}");
    let changes = on_loop::refresh(&kept, Secrets::default()).unwrap();
    assert_eq!((changes.domains[0].pass, changes.derived), (Pass::Changes, true));
    let cache = Cache::open(&kept.cache.path).unwrap();
    assert!(
        cache
            .user_by_name(&qualified(&gone), Case::Daemon)
            .unwrap()
            .is_some()
    );
    let checking = settings(&dir.path().join("cache"), 0);
    let checked = on_loop::refresh(&checking, Secrets::default()).unwrap();
    assert_eq!(
        (checked.domains[0].pass, checked.derived),
        (Pass::ChangesAndPresence, true)
    );
    assert!(checked.domains[0].changed >= 1, "{checked:?}");
    assert_eq!(cache.user_by_name(&qualified(&gone), Case::Daemon).unwrap(), None);
    assert!(
        cache
            .user_by_name(&qualified(&format!("{renamed}x")), Case::Daemon)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        cache.user_by_name(&qualified(&renamed), Case::Daemon).unwrap(),
        None
    );
    let group = cache
        .group_by_name(&qualified(&users.group), Case::Daemon)
        .unwrap()
        .unwrap();
    assert!(
        group.members.contains(&qualified(&added)),
        "{added} not in {group:?}"
    );
    let held = cache
        .group_by_name(&qualified(&holder), Case::Daemon)
        .unwrap()
        .unwrap();
    assert_eq!(held.members, [qualified(&moved)]);

    let taker = |name: &str, cn: &str| {
        vec![
            value("objectClass", "user"),
            value("cn", cn),
            value("sAMAccountName", name),
            value("userAccountControl", "514"),
        ]
    };
    admin
        .add(&users.dn(&moved), &taker(&format!("{tag}-tm"), &moved))
        .unwrap();
    admin
        .add(&users.dn(&gone), &taker(&format!("{tag}-tg"), &gone))
        .unwrap();
    let taken = on_loop::refresh(&kept, Secrets::default()).unwrap();
    assert_eq!((taken.domains[0].pass, taken.derived), (Pass::Changes, true));
    let held = cache
        .group_by_name(&qualified(&holder), Case::Daemon)
        .unwrap()
        .unwrap();
    assert_eq!(held.members, [qualified(&moved)]);

    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh = settings(&fresh_dir.path().join("cache"), 3600);
    on_loop::build(&fresh, Secrets::default()).unwrap();
    let rebuilt = Cache::open(&fresh.cache.path).unwrap();
    assert_eq!(cache.users(&all).unwrap(), rebuilt.users(&all).unwrap());
    assert_eq!(cache.groups(&all).unwrap(), rebuilt.groups(&all).unwrap());
}

fn domain(config: &Config, admin: &Conn) -> Domain {
    let query = Query {
        attributes: &["vendorName"],
        ..Query::new("", Scope::Base, "(objectClass=*)")
    };
    let found = admin.search(&query).unwrap();
    let samba = found.entries[0]
        .first("vendorName")
        .is_some_and(|vendor| vendor.starts_with("Samba"));

    let partitions = format!("CN=Partitions,CN=Configuration,{}", config.base);
    let filter = format!("(&(objectClass=crossRef)(nCName={}))", config.base);
    let query = Query {
        attributes: &["nETBIOSName"],
        ..Query::new(&partitions, Scope::OneLevel, &filter)
    };
    let found = admin.search(&query).unwrap();
    let netbios = found.entries[0].first("nETBIOSName").unwrap().to_owned();

    let query = Query {
        attributes: &["objectSid"],
        ..Query::new(&config.base, Scope::Base, "(objectClass=*)")
    };
    let found = admin.search(&query).unwrap();
    let sid = sid_text(&found.entries[0].get("objectSid").unwrap().values[0]);

    let identity = admin.whoami().unwrap();
    let expected = format!("u:{netbios}\\{}", config.admin);
    assert!(identity.eq_ignore_ascii_case(&expected), "{identity}");
    Domain { samba, netbios, sid }
}

/// [MS-DTYP] 2.4.2.2 and 2.4.2.1.
fn sid_text(bytes: &[u8]) -> Sid {
    assert!(bytes.len() >= 8, "{bytes:?}");
    let count = usize::from(bytes[1]);
    assert_eq!(bytes.len(), 8 + 4 * count, "{bytes:?}");
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut text = format!("S-{}-{authority}", bytes[0]);
    for sub in bytes[8..].chunks(4) {
        let sub = u32::from_le_bytes(sub.try_into().unwrap());
        text.push_str(&format!("-{sub}"));
    }
    text.parse().unwrap()
}

/// [MS-DTYP] 2.4.2.2.
#[test]
fn sid_texts() {
    let bytes = [
        0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
    ];
    assert_eq!(sid_text(&bytes).to_string(), "S-1-5-32-544");
}

fn rid(sid: &Sid) -> u32 {
    sid.to_string().rsplit('-').next().unwrap().parse().unwrap()
}

fn delete_tree(admin: &Conn, dn: &str) {
    let query = Query {
        attributes: &["1.1"],
        ..Query::new(dn, Scope::Subtree, "(objectClass=*)")
    };
    let mut entries: Vec<String> = match admin.search(&query) {
        Ok(found) => found.entries.into_iter().map(|entry| entry.dn).collect(),
        Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => {
            return;
        }
        Err(err) => panic!("{dn}: {err}"),
    };
    entries.sort_by_key(|dn| std::cmp::Reverse(dn.matches(',').count()));
    for entry in entries {
        admin.delete(&entry).unwrap();
    }
}

fn sweep(config: &Config, admin: &Conn, take: impl Fn(&str, Option<&str>) -> bool) {
    let base = &config.base;
    for (within, filter, name, suffix) in [
        (
            format!("CN=Password Settings Container,CN=System,{base}"),
            format!("(cn={PREFIX}*)"),
            "cn",
            "-lockout",
        ),
        (base.clone(), format!("(ou={PREFIX}*)"), "ou", ""),
        (
            format!("DC={},CN=MicrosoftDNS,DC=DomainDnsZones,{base}", config.domain),
            format!("(dc={PREFIX}*)"),
            "dc",
            "",
        ),
    ] {
        let query = Query {
            attributes: &[name, "whenCreated"],
            ..Query::new(&within, Scope::OneLevel, &filter)
        };
        let found = match admin.search(&query) {
            Ok(found) => found,
            Err(truenas_ldap::Error::Server {
                code: ResultCode::NO_SUCH_OBJECT,
                ..
            }) => continue,
            Err(err) => panic!("{within}: {err}"),
        };
        for entry in found.entries {
            let run = entry
                .first(name)
                .and_then(|value| value.strip_suffix(suffix))
                .filter(|run| is_run(run, PREFIX));
            if let Some(run) = run
                && take(run, entry.first("whenCreated"))
            {
                delete_tree(admin, &entry.dn);
            }
        }
    }
}

fn stale_before() -> String {
    generalized_time(now() - STALE)
}

fn value(name: &str, value: &str) -> Attribute {
    Attribute {
        name: name.into(),
        values: vec![value.as_bytes().to_vec()],
    }
}

/// [MS-ADTS] 3.1.1.3.1.5.1.
fn unicode_password(password: &str) -> Attribute {
    let quoted = format!("\"{password}\"");
    Attribute {
        name: "unicodePwd".into(),
        values: vec![quoted.encode_utf16().flat_map(u16::to_le_bytes).collect()],
    }
}

struct Users {
    ou: String,
    alice: String,
    disabled: String,
    expired: String,
    locked: String,
    stale: String,
    service: String,
    group: String,
    stefan: String,
    stefan_small: String,
    chiefs: String,
    chiefs_small: String,
}

impl Users {
    fn dn(&self, name: &str) -> String {
        format!("CN={name},{}", self.ou)
    }

    fn add(config: &Config, tag: &str, admin: &Conn) -> Users {
        let users = Users {
            ou: format!("OU={tag},{}", config.base),
            alice: format!("{tag}-alice"),
            disabled: format!("{tag}-off"),
            expired: format!("{tag}-old"),
            locked: format!("{tag}-lock"),
            stale: format!("{tag}-stale"),
            service: format!("{tag}-svc"),
            group: format!("{tag}-ops"),
            stefan: format!("{tag}-Ștefan"),
            stefan_small: format!("{tag}-ștefan"),
            chiefs: format!("{tag}-Șefi"),
            chiefs_small: format!("{tag}-șefi"),
        };
        admin
            .add(
                &users.ou,
                &[value("objectClass", "organizationalUnit"), value("ou", tag)],
            )
            .unwrap();

        const NORMAL: &str = "512";
        const DISABLED: &str = "514";
        const PAST: &str = "116444736000000000";
        let mut extra = BTreeMap::<&str, Vec<Attribute>>::new();
        extra.insert(&users.disabled, vec![value("userAccountControl", DISABLED)]);
        extra.insert(&users.expired, vec![value("accountExpires", PAST)]);
        extra.insert(
            &users.service,
            vec![value(
                "servicePrincipalName",
                &format!("host/{}.{}", users.service, config.domain),
            )],
        );
        for name in [
            &users.alice,
            &users.disabled,
            &users.expired,
            &users.locked,
            &users.stale,
            &users.service,
            &users.stefan,
        ] {
            let mut attributes = vec![
                value("objectClass", "user"),
                value("cn", name),
                value("sAMAccountName", name),
                value("userPrincipalName", &format!("{name}@{}", config.domain)),
                value("displayName", &format!("Fixture {name}")),
                unicode_password(password()),
            ];
            let mut more = extra.remove(name.as_str()).unwrap_or_default();
            if !more.iter().any(|a| a.name == "userAccountControl") {
                more.push(value("userAccountControl", NORMAL));
            }
            attributes.extend(more);
            admin.add(&users.dn(name), &attributes).unwrap();
        }
        let must_change = [Modification::Replace(value("pwdLastSet", "0"))];
        admin.modify(&users.dn(&users.stale), &must_change).unwrap();

        admin
            .add(
                &users.dn(&users.group),
                &[
                    value("objectClass", "group"),
                    value("cn", &users.group),
                    value("sAMAccountName", &users.group),
                    value("groupType", "-2147483646"),
                    value("member", &users.dn(&users.alice)),
                ],
            )
            .unwrap();
        admin
            .add(
                &users.dn(&users.chiefs),
                &[
                    value("objectClass", "group"),
                    value("cn", &users.chiefs),
                    value("sAMAccountName", &users.chiefs),
                    value("groupType", "-2147483646"),
                ],
            )
            .unwrap();

        // [MS-ADSC] 2.144 and [MS-ADTS] 3.1.1.4.5.36.
        let half_hour = "-18000000000";
        let pso = format!(
            "CN={tag}-lockout,CN=Password Settings Container,CN=System,{}",
            config.base
        );
        admin
            .add(
                &pso,
                &[
                    value("objectClass", "msDS-PasswordSettings"),
                    value("msDS-PasswordSettingsPrecedence", "1"),
                    value("msDS-PasswordReversibleEncryptionEnabled", "FALSE"),
                    value("msDS-PasswordHistoryLength", "0"),
                    value("msDS-PasswordComplexityEnabled", "TRUE"),
                    value("msDS-MinimumPasswordLength", "7"),
                    value("msDS-MinimumPasswordAge", "0"),
                    value("msDS-MaximumPasswordAge", "-36288000000000"),
                    value("msDS-LockoutThreshold", "1"),
                    value("msDS-LockoutObservationWindow", half_hour),
                    value("msDS-LockoutDuration", half_hour),
                    value("msDS-PSOAppliesTo", &users.dn(&users.locked)),
                ],
            )
            .unwrap();
        users
    }
}

fn directory(config: &Config, domain: &Domain, users: &Users, admin: &Conn) {
    const WHO_AM_I: &str = "1.3.6.1.4.1.4203.1.11.3";
    let answer = admin.extended(WHO_AM_I, None).unwrap();
    // RFC 4532 §2.
    let named = answer.oid.as_deref();
    assert!(named.is_none() || named == Some(WHO_AM_I), "{named:?}");
    let identity = String::from_utf8(answer.value.unwrap()).unwrap();
    assert!(
        identity.eq_ignore_ascii_case(&format!("u:{}\\{}", domain.netbios, config.admin)),
        "{identity}"
    );

    let query = Query {
        attributes: &[
            "sAMAccountName",
            "userAccountControl",
            "accountExpires",
            "pwdLastSet",
            "unicodePwd",
        ],
        ..Query::new(
            &users.ou,
            Scope::OneLevel,
            "(&(objectCategory=person)(objectClass=user))",
        )
    };
    let found = admin.search(&query).unwrap();
    assert_eq!(found.entries.len(), 7);
    let accounts: BTreeMap<String, &Entry> = found
        .entries
        .iter()
        .map(|entry| (entry.first("sAMAccountName").unwrap().to_owned(), entry))
        .collect();
    let number = |user: &str, attribute: &str| -> i64 {
        let entry = accounts.get(user).unwrap_or_else(|| panic!("{user}"));
        entry.first(attribute).map_or(0, |v| v.parse().unwrap())
    };
    const ACCOUNTDISABLE: i64 = 0x2;
    assert_eq!(number(&users.alice, "userAccountControl") & ACCOUNTDISABLE, 0);
    assert_ne!(number(&users.disabled, "userAccountControl") & ACCOUNTDISABLE, 0);
    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = (since_1970.as_secs() as i64 + 11_644_473_600) * 10_000_000;
    let expires = number(&users.expired, "accountExpires");
    assert!(expires > 0 && expires < now, "{expires} against {now}");
    assert_ne!(number(&users.alice, "pwdLastSet"), 0);
    assert_eq!(number(&users.stale, "pwdLastSet"), 0);
    for entry in &found.entries {
        assert!(entry.get("unicodePwd").is_none(), "{}", entry.dn);
    }

    let pages: Vec<Vec<Entry>> = admin.pages(&query, 2, 5).unwrap();
    let sizes: Vec<usize> = pages.iter().map(Vec::len).collect();
    assert_eq!(sizes, [2, 2, 2, 1]);
    let mut paged: Vec<&str> = pages
        .iter()
        .flatten()
        .map(|entry| entry.first("sAMAccountName").unwrap())
        .collect();
    paged.sort_unstable();
    let mut whole: Vec<&str> = accounts.keys().map(String::as_str).collect();
    whole.sort_unstable();
    assert_eq!(paged, whole);

    let alice = users.dn(&users.alice);
    let err = admin.add(&alice, &[value("objectClass", "user")]).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::ENTRY_ALREADY_EXISTS), "{err}");
    let note = [Modification::Add(value("description", "a note"))];
    admin.modify(&alice, &note).unwrap();
    let err = admin.modify(&alice, &note).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::ATTRIBUTE_OR_VALUE_EXISTS), "{err}");
    let removed = [Modification::Delete(value("description", "a note"))];
    admin.modify(&alice, &removed).unwrap();
    let err = admin.modify(&alice, &removed).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NO_SUCH_ATTRIBUTE), "{err}");
    let err = admin.delete(&users.ou).unwrap_err();
    assert_eq!(err.code(), Some(ResultCode::NOT_ALLOWED_ON_NON_LEAF), "{err}");
}

/// [MS-KILE] 3.3.5.6.3, [MS-SFU] 3.2.5.1 and [MS-KILE] 3.3.5.7.1.
fn tickets(config: &Config, domain: &Domain, users: &Users, admin: &Conn) {
    kinit_password(&users.alice, password(), Some("MEMORY:alice")).expect("alice's own ticket");
    let own = |user: &str| kinit_password(user, password(), Some("MEMORY:own")).unwrap_err();
    for (user, refusal) in [
        (&users.disabled, ErrCode::KRB5KDC_ERR_CLIENT_REVOKED),
        (&users.expired, ErrCode::KRB5KDC_ERR_CLIENT_REVOKED),
        (&users.stale, ErrCode::KRB5KDC_ERR_KEY_EXP),
    ] {
        let err = own(user);
        assert_eq!(err.kind(), Some(refusal), "{user}: {err}");
    }

    let err = kinit_password(&users.locked, "Not-the-0ne!", Some("MEMORY:x")).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED), "{err}");
    let err = own(&users.locked);
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_CLIENT_REVOKED), "{err}");
    let locked = users.dn(&users.locked);
    let query = Query {
        attributes: &["lockoutTime"],
        ..Query::new(&locked, Scope::Base, "(objectClass=*)")
    };
    let found = admin.search(&query).unwrap();
    let locked_at: i64 = found.entries[0]
        .first("lockoutTime")
        .map_or(0, |v| v.parse().unwrap());
    assert_ne!(locked_at, 0);

    let service =
        kinit_password(&users.service, password(), Some("MEMORY:service")).expect("the service's own ticket");
    for user in [&users.alice, &users.stale] {
        let ticket = service.s4u2self(user).unwrap();
        assert_eq!(&ticket.client.components, std::slice::from_ref(user));
        assert_eq!(ticket.client.realm, config.realm);
    }
    let refusals = match domain.samba {
        false => [
            ErrCode::KRB5KDC_ERR_CLIENT_REVOKED,
            ErrCode::KRB5KDC_ERR_CLIENT_REVOKED,
            ErrCode::KRB5KDC_ERR_CLIENT_REVOKED,
        ],
        true => [
            ErrCode::KRB5KDC_ERR_POLICY,
            ErrCode::KRB5KDC_ERR_NAME_EXP,
            ErrCode::KRB5KDC_ERR_CLIENT_REVOKED,
        ],
    };
    for (user, refusal) in [&users.disabled, &users.expired, &users.locked]
        .into_iter()
        .zip(refusals)
    {
        let err = service.s4u2self(user).unwrap_err();
        assert_eq!(err.kind(), Some(refusal), "{user}: {err}");
    }
    let err = service.s4u2self(&format!("{PREFIX}-nobody")).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN));
}

/// RFC 6806 §5 and [MS-KILE] 3.3.5.6.1: a user principal name whose suffix is not the realm gets a ticket as
/// an enterprise name, and the KDC answers with the account's own name. [MS-SFU] 3.1.5.1.1.2 and 3.2.5.1.2:
/// S4U2self takes the same name, and the ticket names the user as asked.
fn upn_logons(config: &Config, users: &Users, admin: &Conn) {
    let upn = format!("{}@contoso.example", users.alice);
    let set = |upn: &str| {
        let change = [Modification::Replace(value("userPrincipalName", upn))];
        admin.modify(&users.dn(&users.alice), &change).unwrap();
    };
    set(&upn);
    let enterprise = InitOptions {
        enterprise: true,
        ..InitOptions::default()
    };
    let cache = kinit_password_with(&upn, password(), Some("MEMORY:upn"), &enterprise).unwrap();
    let principal = cache.principal().unwrap();
    assert_eq!(principal.components, std::slice::from_ref(&users.alice));
    assert_eq!(principal.realm, config.realm);
    kinit_password(&upn, password(), Some("MEMORY:upn-plain")).unwrap_err();

    let service = kinit_password(&users.service, password(), Some("MEMORY:upn-service")).unwrap();
    let ticket = service.s4u2self_enterprise(&upn).unwrap();
    assert_eq!(ticket.client.components, std::slice::from_ref(&upn));
    assert_eq!(ticket.client.realm, config.realm);
    let err = service
        .s4u2self_enterprise(&format!("{PREFIX}-nobody@contoso.example"))
        .unwrap_err();
    assert_eq!(
        err.kind(),
        Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN),
        "{err}"
    );
    set(&format!("{}@{}", users.alice, config.domain));
}

/// RFC 6113 §5.4.1.1 and [MS-KILE] 3.2.5.4: a request armoured with a ticket-granting ticket gets a ticket
/// and changes a password. Samba's KDC offers FAST, and a Windows KDC offers it only where its policy says
/// so.
fn armour(config: &Config, domain: &Domain, users: &Users, admin: &Conn) {
    let armour = "MEMORY:armour".to_string();
    kinit_password(&users.service, password(), Some(&armour)).unwrap();
    let options = InitOptions {
        armor: Some(match domain.samba {
            true => Armor::Demand(armour.clone()),
            false => Armor::Try(armour.clone()),
        }),
        ..InitOptions::default()
    };
    let cache = kinit_password_with(&users.alice, password(), Some("MEMORY:armoured"), &options).unwrap();
    assert_eq!(
        cache.principal().unwrap().components,
        std::slice::from_ref(&users.alice)
    );

    let changer = users.alice.replace("-alice", "-fast");
    admin
        .add(
            &users.dn(&changer),
            &[
                value("objectClass", "user"),
                value("cn", &changer),
                value("sAMAccountName", &changer),
                value("userPrincipalName", &format!("{changer}@{}", config.domain)),
                unicode_password(password()),
                value("userAccountControl", "512"),
                value("pwdLastSet", "0"),
            ],
        )
        .unwrap();
    let changed = "Chang3d-by-FAST!";
    let at_dc = InitOptions {
        kdc: Some(config.server.clone()),
        ..options.clone()
    };
    change_password_with(&changer, password(), changed, &at_dc).unwrap();
    kinit_password_with(&changer, changed, Some("MEMORY:changed"), &options).unwrap();
}

struct Samba {
    net: PathBuf,
    winbindd: PathBuf,
}

impl Samba {
    fn find() -> Result<Samba, String> {
        if fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid() != 0 {
            return Err("winbindd needs root".into());
        }
        for tool in ["setpriv", "unshare"] {
            let found = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
                .iter()
                .any(|dir| Path::new(dir).join(tool).is_file());
            if !found {
                return Err(format!("no {tool} found"));
            }
        }
        let find = |name: &str| -> Result<PathBuf, String> {
            let dirs: Vec<PathBuf> = match std::env::var_os(BIN_DIR) {
                Some(dir) => vec![dir.into()],
                None => ["/usr/sbin", "/usr/bin", "/sbin", "/bin"]
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
            };
            dirs.iter()
                .map(|dir| dir.join(name))
                .find(|tool| tool.is_file())
                .ok_or_else(|| format!("no {name} found"))
        };
        Ok(Samba {
            net: find("net")?,
            winbindd: find("winbindd")?,
        })
    }
}

struct Member {
    root: PathBuf,
    child: Option<Child>,
}

impl Member {
    fn conf(&self) -> String {
        self.root.join("smb.conf").display().to_string()
    }

    fn sockets(&self) -> PathBuf {
        self.root.join("winbindd")
    }

    fn log(&self) -> String {
        let mut log = fs::read_to_string(self.root.join("winbindd.out")).unwrap_or_default();
        let mut logs: Vec<PathBuf> = fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with("log."))
            })
            .collect();
        logs.sort();
        for path in logs {
            let text = fs::read_to_string(&path).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            let tail = lines[lines.len().saturating_sub(60)..].join("\n");
            log.push_str(&format!("\n== {}\n{tail}", path.display()));
        }
        log
    }

    fn tool(&self, config: &Config, tool: &Path, args: &[&str]) -> (bool, String) {
        let output = Command::new(tool)
            .args(args)
            .args(["-s", &self.conf()])
            .env("_NO_WINBINDD", "1")
            .env_remove("KRB5_CONFIG")
            .env_remove("TRUENAS_DS_AD_PASSWORD")
            .env("PASSWD", &config.password)
            .env("KRB5CCNAME", "MEMORY:samba")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output.status.success(), text)
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while !started_under(&self.root).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let left = started_under(&self.root);
        if !left.is_empty() && !std::thread::panicking() {
            panic!("processes of the member outlived it: {left:?}");
        }
    }
}

fn spawn_winbindd(winbindd: &Path, conf: &str, log: &Path) -> Child {
    let log = fs::File::create(log).unwrap();
    Command::new("setpriv")
        .args(["--pdeathsig", "KILL", "--", "unshare"])
        .args(["--pid", "--fork", "--kill-child", "--"])
        .args(["sh", "-c", "\"$@\" & wait", "sh"])
        .arg(winbindd)
        .args(["-s", conf, "-F", "--no-process-group", "-d", "1"])
        .env_remove("KRB5_CONFIG")
        .env_remove("TRUENAS_DS_AD_PASSWORD")
        .env("KRB5CCNAME", "MEMORY:winbindd")
        .stdin(Stdio::null())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap()
}

fn started_under(dir: &Path) -> Vec<String> {
    let needle = dir.as_os_str().as_encoded_bytes();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|pid| pid.bytes().all(|b| b.is_ascii_digit()))
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|cmdline| cmdline.windows(needle.len()).any(|part| part == needle))
        })
        .collect()
}

fn member(config: &Config, dir: &Path, tag: &str, domain: &Domain, users: &Users, admin: &Conn) {
    let samba = match Samba::find() {
        Ok(samba) => samba,
        Err(why) => {
            assert!(!required(), "{REQUIRE} is set and {why}");
            truenas_testkit::ignored!("member", why);
            return;
        }
    };
    let host = tag.to_ascii_uppercase();
    let root = dir.join("member");
    for sub in ["state", "cache", "lock", "private", "pid", "ncalrpc"] {
        fs::create_dir_all(root.join(sub)).unwrap();
    }
    let sockets = root.join("winbindd");
    fs::create_dir_all(&sockets).unwrap();
    fs::set_permissions(&sockets, fs::Permissions::from_mode(0o755)).unwrap();
    let netbios = &domain.netbios;
    let user = format!("{netbios}\\{}", config.admin);
    let mut member = Member { root, child: None };
    let trusted = truenas_testkit::check!("member::join", || {
        let filter = format!("(sAMAccountName={host}$)");
        let query = Query {
            attributes: &["1.1"],
            ..Query::new(&config.base, Scope::Subtree, &filter)
        };
        let found = admin.search(&query).unwrap();
        assert!(found.entries.is_empty(), "{host}$ is already in the domain");
        let mut rid = format!(
            "idmap config {netbios} : backend = rid\n\
             idmap config {netbios} : range = {RID_RANGE_LOW}-{RID_RANGE_HIGH}\n"
        );
        let trusted = config.trusted.as_ref().map(|trusted| TrustedDomain {
            domain: trusted.domain.clone(),
            netbios: trusted_netbios(config, trusted, admin),
        });
        if let Some(trusted) = &trusted {
            rid.push_str(&format!(
                "allow trusted domains = yes\n\
                 winbind scan trusted domains = yes\n\
                 idmap config {netbios} : backend = rid\n\
                 idmap config {netbios} : range = {TRUSTED_RANGE_LOW}-{TRUSTED_RANGE_HIGH}\n",
                netbios = trusted.netbios,
            ));
        }
        fs::write(
            member.root.join("smb.conf"),
            member_conf(config, domain, &host, &member.root, "cache", &rid),
        )
        .unwrap();
        let (joined, said) = member.tool(
            config,
            &samba.net,
            &[
                "ads",
                "join",
                "-U",
                &user,
                "-S",
                &config.server,
                "--no-dns-updates",
                &format!("createcomputer={tag}"),
            ],
        );
        assert!(joined, "net ads join: {said}");
        let computer = format!("CN={host},{}", users.ou);
        let query = Query {
            attributes: &["1.1"],
            ..Query::new(&computer, Scope::Base, "(objectClass=computer)")
        };
        assert_eq!(admin.search(&query).unwrap().entries.len(), 1, "{computer}");
        trusted
    });
    truenas_testkit::check!("member::keytab", || {
        let keytab =
            truenas_krb5::Keytab::open(&format!("FILE:{}", member.root.join("krb5.keytab").display()))
                .unwrap();
        let principal = format!("{host}$@{}", config.realm);
        let held: Vec<String> = keytab
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().principal.unparse().unwrap())
            .collect();
        assert!(held.contains(&principal), "{principal} not in {held:?}");
    });
    member.child = Some(spawn_winbindd(
        &samba.winbindd,
        &member.conf(),
        &member.root.join("winbindd.out"),
    ));

    let outcome = catch_unwind(AssertUnwindSafe(|| {
        truenas_testkit::check!("member::winbindd", || {
            winbindd(config, &host, domain, trusted.as_ref(), users, &member, admin)
        });
        truenas_testkit::check!("member::idmap_ad", || idmap_ad(
            config,
            &host,
            domain,
            users,
            &mut member,
            &samba,
            admin
        ));
    }));
    let left = catch_unwind(AssertUnwindSafe(|| {
        truenas_testkit::check!("member::leave", || {
            let (left, said) = member.tool(
                config,
                &samba.net,
                &["ads", "leave", "-U", &user, "-S", &config.server],
            );
            assert!(left, "net ads leave: {said}");
        });
    }));
    drop(member);
    if let Err(panic) = outcome {
        resume_unwind(panic);
    }
    if let Err(panic) = left {
        resume_unwind(panic);
    }
}

struct TrustedDomain {
    domain: String,
    netbios: String,
}

fn trusted_netbios(config: &Config, trusted: &Trusted, admin: &Conn) -> String {
    let base = format!("CN=System,{}", config.base);
    let filter = format!(
        "(&(objectClass=trustedDomain)(trustPartner={}))",
        truenas_ldap::filter::escape(trusted.domain.as_bytes())
    );
    let query = Query {
        attributes: &["flatName"],
        ..Query::new(&base, Scope::OneLevel, &filter)
    };
    let found = admin.search(&query).unwrap();
    let flat = found.entries.first().and_then(|entry| entry.first("flatName"));
    flat.unwrap_or_else(|| panic!("the joined domain has no trust of {}", trusted.domain))
        .to_owned()
}

fn member_conf(
    config: &Config,
    domain: &Domain,
    host: &str,
    root: &Path,
    cache: &str,
    idmap: &str,
) -> String {
    let at = |sub: &str| root.join(sub).display().to_string();
    format!(
        "[global]\n\
         security = ads\n\
         realm = {realm}\n\
         workgroup = {netbios}\n\
         netbios name = {host}\n\
         password server = {server}\n\
         name resolve order = host\n\
         kerberos method = dedicated keytab\n\
         dedicated keytab file = FILE:{keytab}\n\
         state directory = {state}\n\
         cache directory = {cache}\n\
         lock directory = {lock}\n\
         private dir = {private}\n\
         pid directory = {pid}\n\
         ncalrpc dir = {ncalrpc}\n\
         winbindd socket directory = {sockets}\n\
         log file = {log}\n\
         idmap config * : backend = tdb\n\
         idmap config * : range = 100000-199999\n\
         idmap cache time = 0\n\
         idmap negative cache time = 0\n\
         {idmap}\
         template shell = /bin/sh\n\
         template homedir = /home/%D/%U\n\
         winbind use default domain = no\n\
         winbind expand groups = {EXPAND_GROUPS}\n\
         winbind request timeout = {limit}\n\
         ldap timeout = {limit}\n",
        limit = truenas_testkit::live::build_limit().as_secs(),
        realm = config.realm,
        netbios = domain.netbios,
        server = config.server,
        state = at("state"),
        cache = at(cache),
        lock = at("lock"),
        private = at("private"),
        pid = at("pid"),
        ncalrpc = at("ncalrpc"),
        sockets = at("winbindd"),
        keytab = at("krb5.keytab"),
        log = at("log.%m"),
    )
}

fn winbindd(
    config: &Config,
    host: &str,
    domain: &Domain,
    trusted: Option<&TrustedDomain>,
    users: &Users,
    member: &Member,
    admin: &Conn,
) {
    let netbios = &domain.netbios;
    let mut sids = BTreeMap::new();
    for name in [
        &users.alice,
        &users.disabled,
        &users.expired,
        &users.locked,
        &users.stale,
        &users.group,
    ] {
        let dn = users.dn(name);
        let query = Query {
            attributes: &["objectSid"],
            ..Query::new(&dn, Scope::Base, "(objectClass=*)")
        };
        let found = admin.search(&query).unwrap();
        let bytes = &found.entries[0].get("objectSid").unwrap().values[0];
        sids.insert(name.clone(), sid_text(bytes));
    }
    let alice = sids[&users.alice].clone();
    let group = sids[&users.group].clone();
    let domain_users: Sid = format!("{}-513", domain.sid).parse().unwrap();

    let deadline = Instant::now() + Duration::from_secs(90);
    let mut client = loop {
        let asked = winbind::Client::connect(member.sockets()).and_then(|mut client| {
            client
                .lookup_name(netbios, &users.alice)
                .map(|found| (client, found))
        });
        match asked {
            Ok((client, Some(_))) => break client,
            Err(Error::Version(version)) => {
                let why = format!("winbindd speaks interface version {version}");
                assert!(!required(), "{REQUIRE} is set and {why}");
                truenas_testkit::ignored!("member::answers", why);
                return;
            }
            other => assert!(
                Instant::now() < deadline,
                "winbindd did not read alice: {other:?}\n{}",
                member.log()
            ),
        }
        std::thread::sleep(Duration::from_millis(500));
    };

    client.ping().unwrap();
    assert_eq!(client.info().unwrap().separator, '\\');
    assert_eq!(client.domain_name().unwrap(), *netbios);
    assert_eq!(client.netbios_name().unwrap(), host);
    let domains = client.domains().unwrap();
    let builtin = domains.iter().find(|d| d.name == "BUILTIN").unwrap();
    assert_eq!(builtin.kind, TrustKind::Local);
    let own = domains.iter().find(|d| d.name == host).unwrap();
    assert_eq!(own.kind, TrustKind::Local);
    let joined = domains.iter().find(|d| d.name == *netbios).unwrap();
    assert!(joined.dns_name.eq_ignore_ascii_case(&config.domain));
    assert_eq!(joined.sid.as_ref(), Some(&domain.sid));
    assert_eq!(joined.kind, TrustKind::Workstation);
    assert!(joined.online);
    let info = client.domain_info(netbios).unwrap().unwrap();
    assert!(info.dns_name.eq_ignore_ascii_case(&config.domain));
    assert_eq!(info.sid.as_ref(), Some(&domain.sid));
    assert!(info.active_directory && info.native_mode && info.primary);

    let label = config.server.split('.').next().unwrap().to_ascii_uppercase();
    let dc = client.ping_dc(netbios).unwrap();
    assert!(
        dc.trim_start_matches('\\')
            .to_ascii_uppercase()
            .starts_with(&label),
        "{dc}"
    );
    let dcs = client.dcs(netbios).unwrap().unwrap();
    assert!(
        dcs.iter()
            .any(|dc| dc.name.to_ascii_uppercase().starts_with(&label)),
        "{dcs:?}"
    );
    if let Some(address) = &config.address {
        assert!(dcs.iter().any(|dc| &dc.address == address), "{dcs:?}");
    }

    let (sid, kind) = client.lookup_name(netbios, &users.alice).unwrap().unwrap();
    assert_eq!((sid, kind), (alice.clone(), SidType::User));
    let named = client.lookup_sid(&alice).unwrap().unwrap();
    assert!(named.domain.eq_ignore_ascii_case(netbios));
    assert_eq!(named.name, users.alice);
    assert_eq!(named.kind, SidType::User);
    let (sid, kind) = client.lookup_name(netbios, &users.group).unwrap().unwrap();
    assert_eq!((sid, kind), (group.clone(), SidType::DomainGroup));

    let qualified = format!("{netbios}\\{}", users.alice);
    let passwd = client.getpwnam(&qualified).unwrap().unwrap();
    assert_eq!(passwd.name, qualified);
    assert_eq!(passwd.uid, RID_RANGE_LOW + rid(&alice));
    assert_eq!(passwd.gid, RID_RANGE_LOW + 513);
    assert_eq!(passwd.dir, format!("/home/{netbios}/{}", users.alice));
    assert_eq!(passwd.shell, "/bin/sh");
    assert_eq!(client.getpwuid(passwd.uid).unwrap(), Some(passwd.clone()));
    assert_eq!(client.getpwsid(&alice).unwrap(), Some(passwd.clone()));

    let group_name = format!("{netbios}\\{}", users.group);
    let entry = client.getgrnam(&group_name).unwrap().unwrap();
    assert_eq!(entry.gid, RID_RANGE_LOW + rid(&group));
    assert!(entry.members.contains(&qualified), "{entry:?}");
    assert_eq!(client.getgrgid(entry.gid).unwrap(), Some(entry.clone()));

    let both = |id| UnixId {
        kind: IdKind::Both,
        id,
    };
    let ids: Vec<Option<UnixId>> = client
        .sids_to_ids(&[alice.clone(), group.clone(), domain_users.clone()])
        .unwrap();
    assert_eq!(
        ids,
        [
            Some(both(passwd.uid)),
            Some(both(entry.gid)),
            Some(both(RID_RANGE_LOW + 513)),
        ]
    );
    let back = client
        .ids_to_sids(&[UnixId::uid(passwd.uid), UnixId::gid(entry.gid)])
        .unwrap();
    assert_eq!(back, [Some(alice.clone()), Some(group.clone())]);

    let gids = client.getgrouplist(&qualified).unwrap().unwrap();
    for gid in [passwd.gid, entry.gid] {
        assert!(gids.contains(&gid), "{gid} not in {gids:?}");
    }
    let held = client.user_sids(&alice).unwrap().unwrap();
    for sid in [&alice, &group, &domain_users] {
        assert!(held.contains(sid), "{sid} not in {held:?}");
    }

    for name in [&users.disabled, &users.expired, &users.locked, &users.stale] {
        let qualified = format!("{netbios}\\{name}");
        let entry = client.getpwnam(&qualified).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("{qualified}"));
        assert_eq!(entry.uid, RID_RANGE_LOW + rid(&sids[name]));
    }

    let mut handle = truenas_ds_client::Client::connect_at(Backend::Winbind, member.sockets()).unwrap();
    assert_eq!(handle.user_by_name(&qualified).unwrap(), Some(passwd.clone()));
    let groups = handle.groups_of(&qualified).unwrap().unwrap();
    assert!(groups.contains(&passwd.gid), "{groups:?}");
    assert!(handle.domains().unwrap().is_some());

    if let Some(trusted) = trusted {
        let deadline = Instant::now() + Duration::from_secs(90);
        while !client
            .domains()
            .unwrap()
            .iter()
            .any(|listed| listed.name.eq_ignore_ascii_case(&trusted.netbios))
        {
            assert!(
                Instant::now() < deadline,
                "winbindd did not add {}\n{}",
                trusted.netbios,
                member.log()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    cache_agrees(
        config,
        domain,
        trusted,
        users,
        &mut client,
        admin,
        Mapping::Rid,
        Some((member, host)),
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mapping {
    Rid,
    Ad { base: u32 },
}

fn idmap_ad(
    config: &Config,
    host: &str,
    domain: &Domain,
    users: &Users,
    member: &mut Member,
    samba: &Samba,
    admin: &Conn,
) {
    let base = AD_RANGE_LOW + 100_000 + (run_tag().parse::<u32>().unwrap() % 50_000) * 16;
    let set = |name: &str, attributes: &[(&str, String)]| {
        let changes: Vec<Modification> = attributes
            .iter()
            .map(|(attribute, text)| Modification::Replace(value(attribute, text)))
            .collect();
        admin.modify(&users.dn(name), &changes).unwrap();
    };
    set(
        &users.alice,
        &[
            ("uidNumber", (base + 1).to_string()),
            ("gidNumber", (base + 10).to_string()),
            ("unixHomeDirectory", "/home/rfc2307/alice".to_owned()),
            ("loginShell", "/bin/zsh".to_owned()),
            ("gecos", "Alice of the suite".to_owned()),
        ],
    );
    for (at, name) in (2..).zip([&users.disabled, &users.expired, &users.locked, &users.stale]) {
        set(name, &[("uidNumber", (base + at).to_string())]);
    }
    set(&users.group, &[("gidNumber", (base + 10).to_string())]);
    set(
        &users.stefan,
        &[
            ("uidNumber", (base + 6).to_string()),
            ("gidNumber", (base + 10).to_string()),
        ],
    );
    set(&users.chiefs, &[("gidNumber", (base + 11).to_string())]);
    let service = [Modification::Add(value("member", &users.dn(&users.service)))];
    admin.modify(&users.dn(&users.group), &service).unwrap();

    if let Some(mut child) = member.child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !started_under(&member.root).is_empty() {
        assert!(Instant::now() < deadline, "the member's winbindd did not end");
        std::thread::sleep(Duration::from_millis(50));
    }
    let netbios = &domain.netbios;
    let ad = format!(
        "log level = 1 idmap:10\n\
         idmap config {netbios} : backend = ad\n\
         idmap config {netbios} : range = {AD_RANGE_LOW}-{AD_RANGE_HIGH}\n\
         idmap config {netbios} : schema_mode = rfc2307\n\
         idmap config {netbios} : unix_primary_group = yes\n\
         idmap config {netbios} : unix_nss_info = yes\n"
    );
    fs::create_dir_all(member.root.join("cache-ad")).unwrap();
    let conf = member_conf(config, domain, host, &member.root, "cache-ad", &ad);
    fs::write(member.root.join("smb.conf"), conf).unwrap();
    member.child = Some(spawn_winbindd(
        &samba.winbindd,
        &member.conf(),
        &member.root.join("winbindd.out"),
    ));

    let deadline = Instant::now() + Duration::from_secs(90);
    let mut client = loop {
        let asked = winbind::Client::connect(member.sockets()).and_then(|mut client| {
            client
                .lookup_name(netbios, &users.alice)
                .map(|found| (client, found))
        });
        match asked {
            Ok((client, Some(_))) => break client,
            other => assert!(
                Instant::now() < deadline,
                "winbindd did not read alice: {other:?}\n{}",
                member.log()
            ),
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    let alice = format!("{netbios}\\{}", users.alice);
    loop {
        let entry = client.getpwnam(&alice).unwrap();
        if entry.as_ref().is_some_and(|entry| entry.uid == base + 1) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "winbindd gives alice as {entry:?}\n{}",
            member.log()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    cache_agrees(
        config,
        domain,
        None,
        users,
        &mut client,
        admin,
        Mapping::Ad { base },
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn cache_agrees(
    config: &Config,
    domain: &Domain,
    trusted: Option<&TrustedDomain>,
    users: &Users,
    client: &mut winbind::Client,
    admin: &Conn,
    mapping: Mapping,
    joined: Option<(&Member, &str)>,
) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Identity, NameMatch, Page};

    client
        .set_timeout(Some(truenas_testkit::live::build_limit()))
        .unwrap();
    let label = match mapping {
        Mapping::Rid => "rid",
        Mapping::Ad { .. } => "idmap_ad",
    };
    let dir = tempfile::tempdir().unwrap();
    let idmap = match mapping {
        Mapping::Rid => format!("idmap = rid\nrange = {RID_RANGE_LOW}-{RID_RANGE_HIGH}\n"),
        Mapping::Ad { .. } => format!(
            "idmap = ad\nrange = {AD_RANGE_LOW}-{AD_RANGE_HIGH}\nschema_mode = rfc2307\n\
             unix_primary_group = yes\nunix_nss_info = yes\n"
        ),
    };
    let lookups = dir.path().join("lookups");
    let resolve = match trusted {
        Some(_) => format!("resolve_cache = {}\n", lookups.display()),
        None => String::new(),
    };
    let trusts = match trusted {
        Some(trusted) => format!(
            "trusted_domains = yes\n\n[trusted {}]\nidmap = rid\n\
             range = {TRUSTED_RANGE_LOW}-{TRUSTED_RANGE_HIGH}\n",
            trusted.netbios
        ),
        None => String::new(),
    };
    let keytab = joined.map(|(member, _)| member.root.join("krb5.keytab").display().to_string());
    let bind = match joined {
        Some((_, host)) => format!(
            "keytab = {}\nprincipal = {host}$@{}\n",
            keytab.as_deref().unwrap(),
            config.realm
        ),
        None => String::new(),
    };
    let path = dir.path().join("cache").display().to_string();
    let text = format!(
        "[cache]\npath = {path}\nverify = 0\n{resolve}\n\
         [domain {name}]\nkind = ad\nrealm = {realm}\nnetbios_name = {netbios}\nservers = {server}\n\
         timeout = {limit}\n{bind}{idmap}homedir = /home/%D/%U\nshell = /bin/sh\n{trusts}",
        name = config.domain,
        realm = config.realm,
        netbios = domain.netbios,
        server = config.server,
        limit = truenas_testkit::live::build_limit().as_secs(),
    );
    let settings = Settings::parse(&text).unwrap();
    let report = truenas_testkit::check!(format!("member::{label}::build"), || {
        on_loop::build(&settings, Secrets::default()).unwrap()
    });
    let built = SystemTime::now();
    let elsewhere = |text: &str| {
        let other = tempfile::tempdir().unwrap();
        let moved = text.replace(&path, &other.path().join("cache").display().to_string());
        (other, moved)
    };
    if let Some(keytab) = &keytab {
        truenas_testkit::check!(format!("member::{label}::machine_keys_required"), || {
            let (other, moved) = elsewhere(&text);
            let absent = moved.replace(
                keytab.as_str(),
                &other.path().join("absent.keytab").display().to_string(),
            );
            let settings = Settings::parse(&absent).unwrap();
            assert!(on_loop::build(&settings, Secrets::default()).is_err());
        });
    }
    let cache = Cache::open(&settings.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let mut read = vec![settings.domains[0].name.clone()];
    read.extend(trusted.map(|trusted| trusted.domain.clone()));
    assert_eq!(cache.domains().unwrap(), read);
    assert_eq!(report.passed_over, Vec::<String>::new());
    let cached_users = cache.users(&all).unwrap();
    let cached_groups = cache.groups(&all).unwrap();
    let held: usize = report.domains.iter().map(|built| built.users).sum();
    assert_eq!(held, cached_users.len());
    let held: usize = report.domains.iter().map(|built| built.groups).sum();
    assert_eq!(held, cached_groups.len());
    let compared_users = truenas_testkit::live::compared(&cached_users, |user| user.name.as_str());
    let compared_groups = truenas_testkit::live::compared(&cached_groups, |group| group.name.as_str());

    let netbios = &domain.netbios;
    let respelled = [
        (
            format!("{netbios}\\{}", users.stefan_small),
            format!("{netbios}\\{}", users.stefan),
        ),
        (
            format!("{netbios}\\{}", users.chiefs_small),
            format!("{netbios}\\{}", users.chiefs),
        ),
    ];
    let asked = |ours: &str| -> String {
        respelled
            .iter()
            .find(|(small, _)| small == ours)
            .map_or_else(|| ours.to_owned(), |(_, capital)| capital.clone())
    };
    let spelled = |theirs: &str| -> String {
        respelled
            .iter()
            .find(|(_, capital)| capital == theirs)
            .map_or_else(|| theirs.to_owned(), |(small, _)| small.clone())
    };
    for (name, is_group) in [
        (&users.alice, false),
        (&users.disabled, false),
        (&users.expired, false),
        (&users.locked, false),
        (&users.stale, false),
        (&users.group, true),
    ] {
        let qualified = format!("{netbios}\\{name}");
        let identity = if is_group {
            cached_groups
                .iter()
                .find(|group| group.name == qualified)
                .map(|group| &group.identity)
        } else {
            cached_users
                .iter()
                .find(|user| user.name == qualified)
                .map(|user| &user.identity)
        };
        let known = if is_group {
            client.getgrnam(&qualified).unwrap().is_some()
        } else {
            client.getpwnam(&qualified).unwrap().is_some()
        };
        assert_eq!(
            identity.is_some(),
            known,
            "{qualified}: cached against known to winbindd"
        );
        let Some(identity) = identity else {
            assert!(
                name != &users.alice && name != &users.group,
                "{qualified} is not cached"
            );
            continue;
        };
        let found = admin
            .search(&Query {
                attributes: &["objectSid", "objectGUID"],
                ..Query::new(&users.dn(name), Scope::Base, "(objectClass=*)")
            })
            .unwrap();
        let value = |attribute: &str| found.entries[0].get(attribute).unwrap().values[0].clone();
        let guid: [u8; 16] = value("objectGUID").try_into().unwrap();
        let directory = Identity::Ad {
            sid: truenas_ds_cache::Sid::from_bytes(&value("objectSid")).unwrap(),
            guid,
            history: Vec::new(),
        };
        assert_eq!(identity, &directory, "{qualified}");
        // [MS-ADTS] 3.1.1.3.1.2.4.
        let uuid = truenas_ds_cache::Uuid::from_guid(guid);
        let by_uuid = if is_group {
            cache.group_by_uuid(&uuid).unwrap().map(|group| group.name)
        } else {
            cache.user_by_uuid(&uuid).unwrap().map(|user| user.name)
        };
        assert_eq!(by_uuid.as_deref(), Some(qualified.as_str()), "{qualified}");
        let base = format!("<GUID={uuid}>");
        let by_guid = admin
            .search(&Query {
                attributes: &["sAMAccountName"],
                ..Query::new(&base, Scope::Base, "(objectClass=*)")
            })
            .unwrap();
        assert_eq!(
            by_guid.entries[0].first("sAMAccountName"),
            Some(name.as_str()),
            "{qualified}"
        );
    }

    for user in &compared_users {
        let entry = client.getpwnam(&asked(&user.name)).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("winbindd does not know {}", user.name));
        let dir = entry.dir.replace(&users.stefan, &users.stefan_small);
        assert_eq!(
            (
                &*spelled(&entry.name),
                entry.uid,
                entry.gid,
                &*entry.gecos,
                &*dir,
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
        let entry = client.getgrnam(&asked(&group.name)).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("winbindd does not know {}", group.name));
        assert_eq!(
            (&*spelled(&entry.name), entry.gid),
            (&*group.name, group.gid),
            "{group:?}"
        );
        let members: Vec<String> = entry.members.iter().map(|member| spelled(member)).collect();
        let mut expected: Vec<&str> = members
            .iter()
            .map(String::as_str)
            .filter(|member| !member.ends_with('$'))
            .collect();
        expected.sort_unstable();
        expected.dedup();
        let mut cached: Vec<&str> = group.members.iter().map(String::as_str).collect();
        cached.sort_unstable();
        assert_eq!(cached, expected, "{}", group.name);
    }

    if let Some(trusted) = trusted {
        let name = format!("{}\\administrator", trusted.netbios);
        let entry = client.getpwnam(&name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("winbindd does not know {name}"));
        assert!(
            cached_users.iter().any(|user| user.name == entry.name),
            "{} is not cached",
            entry.name
        );
        let name = format!("{}\\domain admins", trusted.netbios);
        let entry = client.getgrnam(&name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("winbindd does not know {name}"));
        assert!(
            cached_groups.iter().any(|group| group.name == entry.name),
            "{} is not cached",
            entry.name
        );

        let kept = truenas_dns::cache::Cache::open(&lookups).unwrap();
        let dcs = truenas_ad::cache::DcCache::new(&kept).unwrap();
        let found = dcs.located(&trusted.domain, built).unwrap();
        let found = found.unwrap_or_else(|| panic!("no DC of {} is kept", trusted.domain));
        let mut expected = vec![1];
        match found.address {
            SocketAddr::V4(v4) => {
                expected.push(4);
                expected.extend_from_slice(&v4.ip().octets());
                expected.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                expected.push(6);
                expected.extend_from_slice(&v6.ip().octets());
                expected.extend_from_slice(&v6.port().to_be_bytes());
                expected.extend_from_slice(&v6.scope_id().to_be_bytes());
            }
        }
        let used = kept.table(truenas_ad::cache::AFFINITY_TABLE).unwrap();
        let used = used
            .get(format!("used:{}", trusted.domain).as_bytes(), built)
            .unwrap();
        assert_eq!(used, Some(expected));

        let other = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache").display().to_string();
        let text =
            text.replace(&path, &other.path().join("cache").display().to_string()) + "enumerate = no\n";
        let settings = Settings::parse(&text).unwrap();
        let report = on_loop::build(&settings, Secrets::default()).unwrap();
        assert_eq!(report.passed_over, Vec::<String>::new());
        let cache = Cache::open(&settings.cache.path).unwrap();
        assert_eq!(cache.domains().unwrap(), [settings.domains[0].name.clone()]);
    }

    if mapping == Mapping::Rid {
        let mut user_forms = vec![
            format!("{}\\{}", config.domain, users.alice),
            format!("{}@{}", users.alice, config.domain),
            format!("{}@{}", users.alice, config.realm),
            users.alice.clone(),
        ];
        let mut group_forms = vec![
            format!("{}\\{}", config.domain.to_ascii_uppercase(), users.group),
            format!("{}@{}", users.group, config.domain),
            users.group.clone(),
        ];
        if let Some(trusted) = trusted {
            user_forms.push(format!("{}\\administrator", trusted.domain));
            user_forms.push(format!("administrator@{}", trusted.domain));
            group_forms.push(format!("{}\\domain admins", trusted.domain));
        }
        for form in &user_forms {
            let entry = client.getpwnam(form).unwrap();
            let cached = cache.user_by_name(form, Case::Daemon).unwrap();
            assert_eq!(
                cached.map(|user| (user.name, user.uid)),
                entry.map(|entry| (entry.name, entry.uid)),
                "{form}"
            );
        }
        for form in &group_forms {
            let entry = client.getgrnam(form).unwrap();
            let cached = cache.group_by_name(form, Case::Daemon).unwrap();
            assert_eq!(
                cached.map(|group| (group.name, group.gid)),
                entry.map(|entry| (entry.name, entry.gid)),
                "{form}"
            );
        }
    }

    if let Mapping::Ad { base } = mapping {
        let qualified = format!("{netbios}\\{}", users.alice);
        let alice = cached_users.iter().find(|user| user.name == qualified).unwrap();
        assert_eq!(
            (alice.uid, alice.gid, &*alice.home, &*alice.shell, &*alice.gecos),
            (
                base + 1,
                base + 10,
                "/home/rfc2307/alice",
                "/bin/zsh",
                "Alice of the suite"
            )
        );
        let sid: truenas_ds_cache::Sid = format!("{}-513", domain.sid).parse().unwrap();
        let filter = format!("(objectSid={})", truenas_ldap::filter::escape(&sid.to_bytes()));
        let found = admin
            .search(&Query {
                attributes: &["gidNumber"],
                ..Query::new(&config.base, Scope::Subtree, &filter)
            })
            .unwrap();
        let primary = found
            .entries
            .first()
            .and_then(|entry| entry.first("gidNumber"))
            .and_then(|gid| gid.parse::<u32>().ok())
            .filter(|gid| (AD_RANGE_LOW..=AD_RANGE_HIGH).contains(gid));
        for name in [&users.disabled, &users.expired, &users.locked, &users.stale] {
            let qualified = format!("{netbios}\\{name}");
            let cached = cached_users.iter().find(|user| user.name == qualified);
            assert_eq!(cached.map(|user| user.gid), primary, "{qualified}");
        }
    }

    let odd = |name: &str| format!("{}\\{}", netbios.to_lowercase(), name.to_uppercase());
    let alice = odd(&users.alice);
    let entry = client.getpwnam(&alice).unwrap();
    let entry = entry.unwrap_or_else(|| panic!("winbindd does not know {alice}"));
    let cached = cache.user_by_name(&alice, Case::Daemon).unwrap();
    let cached = cached.unwrap_or_else(|| panic!("the cache does not know {alice}"));
    assert_eq!((&*cached.name, cached.uid), (&*entry.name, entry.uid), "{alice}");
    assert_eq!(cache.user_by_name(&alice, Case::Sensitive).unwrap(), None);
    let ops = odd(&users.group);
    let entry = client.getgrnam(&ops).unwrap();
    let entry = entry.unwrap_or_else(|| panic!("winbindd does not know {ops}"));
    let cached = cache.group_by_name(&ops, Case::Daemon).unwrap();
    let cached = cached.unwrap_or_else(|| panic!("the cache does not know {ops}"));
    assert_eq!((&*cached.name, cached.gid), (&*entry.name, entry.gid), "{ops}");

    for (capital, small, is_group) in [
        (&users.stefan, &users.stefan_small, false),
        (&users.chiefs, &users.chiefs_small, true),
    ] {
        let theirs = format!("{netbios}\\{capital}");
        let ours = format!("{netbios}\\{small}");
        let (known, found, exact) = if is_group {
            let entry = client.getgrnam(&theirs).unwrap().map(|entry| entry.gid);
            let matched = |name: &str| {
                let found = cache.group_by_name_matched(name, Case::Daemon).unwrap();
                found.map(|(group, by)| (group.name, group.gid, by))
            };
            (entry, matched(&theirs), matched(&ours))
        } else {
            let entry = client.getpwnam(&theirs).unwrap().map(|entry| entry.uid);
            let matched = |name: &str| {
                let found = cache.user_by_name_matched(name, Case::Daemon).unwrap();
                found.map(|(user, by)| (user.name, user.uid, by))
            };
            (entry, matched(&theirs), matched(&ours))
        };
        let id = known.unwrap_or_else(|| panic!("winbindd does not know {theirs}"));
        assert_eq!(found, Some((ours.clone(), id, NameMatch::Folded)), "{theirs}");
        assert_eq!(exact, Some((ours.clone(), id, NameMatch::Exact)), "{ours}");
    }
    let stefan = format!("{netbios}\\{}", users.stefan_small);
    let held = cached_users.iter().find(|user| user.name == stefan).unwrap();
    assert_eq!(held.home, format!("/home/{netbios}/{}", users.stefan_small));

    let (user_kind, group_kind) = match mapping {
        Mapping::Rid => (IdKind::Both, IdKind::Both),
        Mapping::Ad { .. } => (IdKind::Uid, IdKind::Gid),
    };
    let entries: Vec<(&str, &Identity, u32, IdKind)> = compared_users
        .iter()
        .map(|user| (user.name.as_str(), &user.identity, user.uid, user_kind))
        .chain(
            compared_groups
                .iter()
                .map(|group| (group.name.as_str(), &group.identity, group.gid, group_kind)),
        )
        .collect();
    let sids: Vec<Sid> = entries
        .iter()
        .map(|(name, identity, _, _)| {
            identity
                .sid()
                .unwrap_or_else(|| panic!("{name} has no SID"))
                .clone()
        })
        .collect();
    let ids: Vec<_> = sids
        .chunks(1000)
        .flat_map(|sids| client.sids_to_ids(sids).unwrap())
        .collect();
    assert_eq!(ids.len(), entries.len());
    for ((name, _, id, kind), mapped) in entries.iter().zip(ids) {
        let expected = UnixId { kind: *kind, id: *id };
        assert_eq!(mapped, Some(expected), "{name}");
    }

    truenas_testkit::check!(format!("member::{label}::lookups_by_id_and_sid"), || {
        for user in &compared_users {
            let name = Some(user.name.as_str());
            let sid = user
                .identity
                .sid()
                .unwrap_or_else(|| panic!("{} has no SID", user.name));
            let theirs = sid.clone();
            let by_uid = cache.user_by_uid(user.uid).unwrap();
            assert_eq!(
                by_uid.as_ref().map(|found| found.name.as_str()),
                name,
                "{}",
                user.name
            );
            let by_sid = cache.user_by_sid(sid).unwrap();
            assert_eq!(
                by_sid.as_ref().map(|found| found.name.as_str()),
                name,
                "{}",
                user.name
            );
            let entry = client.getpwuid(user.uid).unwrap();
            assert_eq!(
                entry.map(|entry| spelled(&entry.name)).as_deref(),
                name,
                "{}",
                user.name
            );
            let entry = client.getpwsid(&theirs).unwrap();
            assert_eq!(
                entry.map(|entry| spelled(&entry.name)).as_deref(),
                name,
                "{}",
                user.name
            );
        }
        for group in &compared_groups {
            let name = Some(group.name.as_str());
            let sid = group
                .identity
                .sid()
                .unwrap_or_else(|| panic!("{} has no SID", group.name));
            let by_gid = cache.group_by_gid(group.gid).unwrap();
            assert_eq!(
                by_gid.as_ref().map(|found| found.name.as_str()),
                name,
                "{}",
                group.name
            );
            let by_sid = cache.group_by_sid(sid).unwrap();
            assert_eq!(
                by_sid.as_ref().map(|found| found.name.as_str()),
                name,
                "{}",
                group.name
            );
            let entry = client.getgrgid(group.gid).unwrap();
            assert_eq!(
                entry.map(|entry| spelled(&entry.name)).as_deref(),
                name,
                "{}",
                group.name
            );
        }
    });

    if mapping == Mapping::Rid {
        if std::env::var_os(DNS).is_none_or(|v| v != "1") {
            truenas_testkit::ignored!(
                "member::rid::dns_discovery",
                format!("{DNS} does not say that this host's DNS serves the domain")
            );
        } else {
            truenas_testkit::check!("member::rid::dns_discovery", || {
                let (other, moved) = elsewhere(&text);
                let lookups = other.path().join("lookups");
                let found = moved
                    .replace(&format!("servers = {}\n", config.server), "")
                    .replace(&resolve, "")
                    .replacen(
                        "verify = 0\n",
                        &format!("verify = 0\nresolve_cache = {}\n", lookups.display()),
                        1,
                    );
                let settings = Settings::parse(&found).unwrap();
                on_loop::build(&settings, Secrets::default()).unwrap();
                let rebuilt = Cache::open(&settings.cache.path).unwrap();
                let names = |users: Vec<truenas_ds_cache::User>| -> Vec<(String, u32)> {
                    users.into_iter().map(|user| (user.name, user.uid)).collect()
                };
                assert_eq!(
                    names(rebuilt.users(&all).unwrap()),
                    names(cache.users(&all).unwrap())
                );
                let kept = truenas_dns::cache::Cache::open(&lookups).unwrap();
                let dcs = truenas_ad::cache::DcCache::new(&kept).unwrap();
                let located = dcs.located(&config.domain, SystemTime::now()).unwrap();
                assert!(located.is_some(), "no DC of {} is kept", config.domain);
            });
        }
    }

    if let Some((member, _)) = joined {
        truenas_testkit::check!(format!("member::{label}::verify"), || {
            let (_other, moved) = elsewhere(&text);
            let checked = moved.replace("verify = 0\n", &format!("verify = {}\n", verify_count()));
            assert_eq!(verified(&checked, &member.sockets()), "ok");
        });
        truenas_testkit::check!(format!("member::{label}::verify_compares"), || {
            let (_other, moved) = elsewhere(&text);
            let range = format!("range = {RID_RANGE_LOW}-{RID_RANGE_HIGH}\n");
            let shifted = format!("range = {}-{}\n", RID_RANGE_LOW + 1, RID_RANGE_HIGH + 1);
            assert!(moved.contains(&range), "{moved}");
            let differs = moved
                .replace("verify = 0\n", &format!("verify = {}\n", verify_count()))
                .replace(&range, &shifted);
            let outcome = verified(&differs, &member.sockets());
            assert!(
                outcome.contains("the cache and the daemon differ in uid"),
                "{outcome}"
            );
        });
    }
}

/// [MS-KILE] 3.1.1.2.
fn machine_keys(config: &Config, tag: &str, users: &Users, admin: &Conn) {
    let name = format!("{}PC", tag.to_ascii_uppercase());
    let account = format!("{name}$");
    let dn = users.dn(&name);
    admin
        .add(
            &dn,
            &[
                value("objectClass", "computer"),
                value("cn", &name),
                value("sAMAccountName", &account),
                value("userAccountControl", "4096"),
                unicode_password(password()),
            ],
        )
        .unwrap();
    let query = Query {
        attributes: &["msDS-KeyVersionNumber"],
        ..Query::new(&dn, Scope::Base, "(objectClass=*)")
    };
    let found = admin.search(&query).unwrap();
    let vno: u32 = found.entries[0]
        .first("msDS-KeyVersionNumber")
        .unwrap()
        .parse()
        .unwrap();

    let principal = format!("{account}@{}", config.realm);
    let salt = format!(
        "{}host{}.{}",
        config.domain.to_ascii_uppercase(),
        name.to_ascii_lowercase(),
        config.domain.to_ascii_lowercase()
    );
    let keytab = Keytab::from_bytes(&[]).unwrap();
    let default_salted = Keytab::from_bytes(&[]).unwrap();
    for enctype in [
        EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
        EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
    ] {
        let salted = KeySpec::Salted {
            password: password(),
            salt: salt.as_bytes(),
            iterations: None,
        };
        keytab.add_entry(&principal, enctype, vno, salted).unwrap();
        default_salted
            .add_entry(&principal, enctype, vno, KeySpec::Password(password()))
            .unwrap();
    }

    let half_hour = InitOptions {
        lifetime: Some(Duration::from_secs(1800)),
        ..InitOptions::default()
    };
    let before = now();
    let cc = kinit_keytab_with(
        &principal,
        Some(&keytab.name().unwrap()),
        Some("MEMORY:machine"),
        &half_hour,
    )
    .expect("a ticket with the computer's keys");
    let after = now();
    let client = cc.principal().unwrap();
    assert_eq!(client.realm, config.realm);
    assert!(client.components[0].eq_ignore_ascii_case(&account));
    let tgt = cc
        .credentials()
        .unwrap()
        .map(Result::unwrap)
        .find(|c| c.server.components.first().is_some_and(|c| c == "krbtgt"))
        .expect("no TGT in the cache");
    let lifetime = tgt.times.endtime - tgt.times.authtime;
    assert!(
        (1800 - (after - before) - 1..=1800).contains(&lifetime),
        "{:?} from {before} to {after}",
        tgt.times
    );

    let err = kinit_keytab(
        &principal,
        Some(&default_salted.name().unwrap()),
        Some("MEMORY:default"),
    )
    .unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED), "{err}");
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_secs()).unwrap()
}
