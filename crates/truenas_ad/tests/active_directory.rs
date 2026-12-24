// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The locator and the directory against a domain controller that the environment names.

mod join;

use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use truenas_ad::client::{Directory, Locator, MachinePassword};
use truenas_ad::computer::{Computer, ComputerAccount};
use truenas_ad::{Account, DcFlags, Group, Sid, Wanted, control, schema};
use truenas_dns::client::Resolver;
use truenas_krb5::kinit_password;
use truenas_ldap::client::{Connector, Found, Ldap, Loop, Query, Url};
use truenas_ldap::schema::{RootDse, Subschema};
use truenas_ldap::{Attribute, Scope};
use truenas_testkit::event_loop::wait;
use truenas_testkit::live::run_tag;

const TEST: &str = "active_directory";
const CHILD: &str = "TRUENAS_AD_SUITE_CHILD";
const DIR: &str = "TRUENAS_AD_SUITE_DIR";
const REQUIRE: &str = "TRUENAS_AD_REQUIRE_AD";
const CA: &str = "TRUENAS_DS_AD_CA";
const SAM_LDB: &str = "TRUENAS_DS_AD_SAM_LDB";

const PASSED: &str = "passed";

const ADMINISTRATOR: &str = "Administrator";

const MEMBER_PREFIX: &str = "TN";

const ROOT: u32 = 0;

/// RFC 1035 §4.2.
const DNS_PORT: u16 = 53;

/// [MS-ADTS] 6.3.2.3.
const LDAP_PORT: u16 = 389;

/// [MS-ADTS] 6.1.1.6.
const KRBTGT: &str = "krbtgt";
const DOMAIN_USERS: &str = "Domain Users";

/// [MS-SAMR] 2.2.1.14.
const DOMAIN_USER_RID_ADMIN: u32 = 0x1f4;
const DOMAIN_USER_RID_KRBTGT: u32 = 0x1f6;
const DOMAIN_GROUP_RID_USERS: u32 = 0x201;
const DOMAIN_GROUP_RID_CONTROLLERS: u32 = 0x204;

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
        Some(Config {
            server,
            address: var("TRUENAS_DS_AD_ADDRESS"),
            domain,
            realm,
            base,
            admin: var("TRUENAS_DS_AD_ADMIN").unwrap_or_else(|| ADMINISTRATOR.into()),
            password,
        })
    }

    fn krb5_conf(&self) -> String {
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
            realm = self.realm,
            server = self.server,
            domain = self.domain,
        )
    }

    fn controller(&self) -> IpAddr {
        match &self.address {
            Some(address) => address.parse().unwrap(),
            None => (self.server.as_str(), DNS_PORT)
                .to_socket_addrs()
                .unwrap()
                .next()
                .unwrap()
                .ip(),
        }
    }
}

const NAMESPACE: &str = r#"set -e
mount --make-rprivate /
mount --bind "$1/hosts" /etc/hosts
exec "$2" --exact "$3" --nocapture --test-threads=1
"#;

#[test]
fn active_directory() {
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
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path();
    fs::write(t.join("krb5.conf"), config.krb5_conf()).unwrap();

    let exe = std::env::current_exe().unwrap();
    let mut command = match &config.address {
        None => {
            let mut command = Command::new(&exe);
            command.args(["--exact", TEST, "--nocapture", "--test-threads=1"]);
            command
        }
        Some(address) => {
            if fs::metadata("/proc/self").unwrap().uid() != ROOT {
                return truenas_testkit::skip!(REQUIRE, "a controller named by its address needs root");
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
                .arg(&exe)
                .arg(TEST);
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

fn child() {
    let config = Config::from_env().unwrap();
    let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
    let mut lp = truenas_testkit::event_loop::new_loop().expect("a loop, which needs io_uring");
    let controller = truenas_testkit::check!("locate", || locate(&mut lp, &config));
    let ldap = truenas_testkit::check!("administrator_binds", || {
        administrator(&mut lp, &config).unwrap_or_else(|err| panic!("binding as the administrator: {err}"))
    });
    let directory = Directory::new(ldap, &config.base);
    truenas_testkit::check!("read", || read(&mut lp, &config, &controller, &directory));
    let authority = std::env::var_os(CA).map(PathBuf::from).or_else(|| {
        let database = PathBuf::from(std::env::var_os(SAM_LDB)?);
        Some(database.parent()?.join("tls/ca.pem"))
    });
    match authority {
        Some(ca) => truenas_testkit::check!("bound_over_tls", || bound_over_tls(&mut lp, &config, &ca)),
        None => truenas_testkit::ignored!(
            "bound_over_tls",
            format!("neither {CA} nor {SAM_LDB} names the authority of the controller's certificate")
        ),
    }
    truenas_testkit::check!("schema_table", || schema_table(&mut lp, ldap));
    if truenas_testkit::under_memcheck() {
        truenas_testkit::ignored!("subschema", "under memcheck");
    } else {
        truenas_testkit::check!("subschema", || subschema(&mut lp, ldap));
    }
    truenas_testkit::check!("join", || {
        let dc = join::Dc {
            server: &config.server,
            domain: &config.domain,
            realm: &config.realm,
            base: &config.base,
        };
        join::sweep(&mut lp, &directory, MEMBER_PREFIX);
        let member = format!("{MEMBER_PREFIX}{}", run_tag());
        join::join(&mut lp, &dc, &member, join::Rotation::ByAnAdministrator);
    });
    truenas_testkit::check!("clock", || clock(&mut lp, &directory));
    truenas_testkit::check!("ou_path", || ou_path(&mut lp, &config, &directory));
    fs::write(dir.join(PASSED), b"").unwrap();
}

/// [MS-ADTS] 3.1.1.3.2.2: the DC's clock is within the skew that Kerberos allows of this host's, since the
/// suite's tickets would be refused otherwise.
fn clock(lp: &mut Loop, directory: &Directory) {
    let offset: truenas_ad::Result<i64> = wait(lp, |lp, done| directory.clock_offset(lp, done));
    let offset = offset.unwrap();
    assert!(offset.abs() < 300, "{offset}");
}

/// RFC 4511 §4.9: an account made in the Computers container moves into the organizational unit that a path
/// names, stays there when it is asked to move there again, and moves back. The inner unit's name holds a
/// `?`, which RFC 4514 §2.4 leaves plain and a DC may write escaped, a form that RFC 4514 §3 lets a reader
/// take. The account moves on from the DN that the DC gives for it.
fn ou_path(lp: &mut Loop, config: &Config, directory: &Directory) {
    let unit = format!("{MEMBER_PREFIX}OU{}", run_tag());
    let sub = "Sub?";
    let outer = format!("OU={unit},{}", config.base);
    let inner = format!("OU={sub},{outer}");
    let ou = |name: &str| {
        [
            Attribute {
                name: "objectClass".into(),
                values: vec![b"organizationalUnit".to_vec()],
            },
            Attribute {
                name: "ou".into(),
                values: vec![name.as_bytes().to_vec()],
            },
        ]
    };
    for (dn, name) in [(&outer, unit.as_str()), (&inner, sub)] {
        let added: truenas_ldap::Result<()> =
            wait(lp, |lp, done| directory.ldap().add(lp, dn, &ou(name), done));
        added.unwrap();
    }
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let container = truenas_ad::computer::container(&format!("{unit}/{sub}"), &config.base).unwrap();
        assert_eq!(container, inner);
        let computers: truenas_ad::Result<String> =
            wait(lp, |lp, done| directory.computers_container(lp, done));
        let computers = computers.unwrap();
        let member = format!("{MEMBER_PREFIX}M{}", run_tag());
        let computer = Computer::new(&member, &config.domain, &computers).unwrap();
        let password = MachinePassword::new().unwrap();
        let joined: truenas_ad::Result<ComputerAccount> = wait(lp, |lp, done| {
            directory.join(lp, &computer, password.as_str(), done)
        });
        let joined = joined.unwrap();
        let moved: truenas_ad::Result<String> = wait(lp, |lp, done| {
            directory.move_computer(lp, &joined.dn, &container, done)
        });
        let moved = moved.unwrap();
        assert!(moved.ends_with(&inner), "{moved}");
        let read: truenas_ad::Result<ComputerAccount> =
            wait(lp, |lp, done| directory.computer_at(lp, &moved, done));
        let read = read.unwrap();
        assert_eq!(read.account, computer.account());
        let held = read.dn;
        let stayed: truenas_ad::Result<String> = wait(lp, |lp, done| {
            directory.move_computer(lp, &held, &container.to_ascii_lowercase(), done)
        });
        assert_eq!(stayed.unwrap(), held);
        let back: truenas_ad::Result<String> = wait(lp, |lp, done| {
            directory.move_computer(lp, &held, &computers, done)
        });
        let back = back.unwrap();
        let left: truenas_ad::Result<()> = wait(lp, |lp, done| directory.leave(lp, &back, done));
        left.unwrap();
    }));
    let removed: truenas_ad::Result<()> = wait(lp, |lp, done| directory.leave(lp, &outer, done));
    if outcome.is_ok() {
        removed.unwrap();
    }
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

fn search(lp: &mut Loop, ldap: Ldap, query: &Query<'_>) -> Found {
    let found: truenas_ldap::Result<Found> = wait(lp, |lp, done| ldap.search(lp, query, done));
    found.unwrap()
}

/// [MS-ADTS] 3.1.1.2.2.2.
fn schema_table(lp: &mut Loop, ldap: Ldap) {
    let root = Query {
        attributes: &["schemaNamingContext"],
        ..Query::new("", Scope::Base, "(objectClass=*)")
    };
    let found = search(lp, ldap, &root);
    let context = found.entries[0].first("schemaNamingContext").unwrap().to_owned();
    for (name, syntax) in schema::ATTRIBUTES {
        let filter = format!("(&(objectClass=attributeSchema)(lDAPDisplayName={name}))");
        let query = Query {
            attributes: &["attributeSyntax"],
            ..Query::new(&context, Scope::OneLevel, &filter)
        };
        let found = search(lp, ldap, &query);
        let [definition] = found.entries.as_slice() else {
            panic!("{name} has {} definitions", found.entries.len());
        };
        assert_eq!(definition.first("attributeSyntax"), Some(*syntax), "{name}");
    }
}

/// RFC 4512 §5.1 and §4.4, with the subschema of [MS-ADTS] 3.1.1.3.1.1.1, all of whose descriptions parse.
/// sAMAccountName and repsFrom are as [MS-ADA3] defines them, and the syntax of repsFrom, which is
/// Object(Replica-Link), is the Octet String syntax however the DC writes it.
fn subschema(lp: &mut Loop, ldap: Ldap) {
    let dse: truenas_ldap::Result<RootDse> = wait(lp, |lp, done| ldap.root_dse(lp, done));
    let dse = dse.unwrap();
    for oid in [truenas_ad::DIRSYNC, truenas_ad::NOTIFICATION] {
        assert!(dse.supports_control(oid), "{oid}: {:?}", dse.supported_controls);
    }
    assert!(
        dse.supported_versions.contains(&3),
        "{:?}",
        dse.supported_versions
    );
    assert!(
        dse.supported_sasl_mechanisms
            .iter()
            .any(|mechanism| mechanism == "GSS-SPNEGO"),
        "{:?}",
        dse.supported_sasl_mechanisms
    );
    let dn = dse.subschema_subentry.unwrap();
    assert!(
        dn.to_ascii_lowercase()
            .starts_with("cn=aggregate,cn=schema,cn=configuration,"),
        "{dn}"
    );
    let found: truenas_ldap::Result<Subschema> = wait(lp, |lp, done| ldap.subschema(lp, &dn, done));
    let found = found.unwrap();
    assert!(
        found.attribute_types.len() > 1000,
        "{}",
        found.attribute_types.len()
    );
    assert!(found.object_classes.len() > 200, "{}", found.object_classes.len());
    let account = found.attribute_type("sAMAccountName").unwrap();
    assert_eq!(
        (
            account.oid.as_str(),
            account.syntax.as_deref(),
            account.single_value
        ),
        (
            "1.2.840.113556.1.4.221",
            Some("1.3.6.1.4.1.1466.115.121.1.15"),
            true
        )
    );
    let link = found.attribute_type("repsFrom").unwrap();
    assert_eq!(
        (
            link.oid.as_str(),
            link.syntax.as_deref(),
            link.single_value,
            link.no_user_modification
        ),
        (
            "1.2.840.113556.1.2.91",
            Some("1.3.6.1.4.1.1466.115.121.1.40"),
            false,
            true
        )
    );
    let user = found.object_class("user").unwrap();
    assert_eq!(user.superiors, ["organizationalPerson"]);
}

fn locate(lp: &mut Loop, config: &Config) -> String {
    let needs = DcFlags::LDAP | DcFlags::DS | DcFlags::KDC;
    let address = config.controller();
    let nameserver = SocketAddr::new(address, DNS_PORT);
    let locator = Locator::new(Resolver::new(vec![nameserver]));
    let own: truenas_ad::Result<_> = wait(lp, |lp, done| {
        locator.ping(lp, SocketAddr::new(address, LDAP_PORT), &config.domain, done)
    });
    let own = own.unwrap();
    assert!(own.host.eq_ignore_ascii_case(&config.server), "{}", own.host);
    assert!(own.domain.eq_ignore_ascii_case(&config.domain));
    assert!(own.flags.contains(needs | DcFlags::WRITABLE), "{:?}", own.flags);

    let found: truenas_ad::Result<_> =
        wait(lp, |lp, done| locator.find(lp, &config.domain, None, needs, done));
    let found = found.unwrap();
    assert_eq!(found.netlogon.domain_guid, own.domain_guid);
    assert!(found.netlogon.flags.contains(needs));
    let suffix = format!(".{}", config.domain.to_ascii_lowercase());
    let host = found.netlogon.host.to_ascii_lowercase();
    assert!(host.ends_with(&suffix), "{host}");

    let site: truenas_ad::Result<_> = wait(lp, |lp, done| {
        locator.find(lp, &config.domain, Some(&own.dc_site), needs, done)
    });
    assert_eq!(site.unwrap().netlogon.dc_site, own.dc_site);

    // [MS-NRPC] 3.5.4.3.1 and [MS-ADTS] 6.3.3.2, with USER_NORMAL_ACCOUNT of [MS-SAMR] 2.2.1.12.
    let mut locator = locator;
    locator.set_host(Some("TNLOCATE"));
    locator.set_next_closest(true);
    let account = |name: &str| Wanted {
        needs,
        account: Some((name.to_owned(), 0x10)),
        ..Wanted::default()
    };
    let holding = account(&config.admin);
    let found: truenas_ad::Result<_> = wait(lp, |lp, done| {
        locator.find_with(lp, &config.domain, None, &holding, done)
    });
    let found = found.unwrap();
    assert!(
        found.netlogon.user.eq_ignore_ascii_case(&config.admin),
        "{}",
        found.netlogon.user
    );
    let absent = account(&format!("tn-absent-{}", std::process::id()));
    let none: truenas_ad::Result<_> = wait(lp, |lp, done| {
        locator.find_with(lp, &config.domain, None, &absent, done)
    });
    assert!(matches!(none, Err(truenas_ad::Error::UnknownAccount)), "{none:?}");
    // [MS-ADTS] 6.3.2.3.
    let plain = Wanted {
        needs,
        ..Wanted::default()
    };
    let by_guid: truenas_ad::Result<_> = wait(lp, |lp, done| {
        locator.find_by_guid(lp, own.domain_guid, &own.forest, &plain, done)
    });
    let by_guid = by_guid.unwrap();
    assert_eq!(by_guid.netlogon.domain_guid, own.domain_guid);
    assert!(by_guid.netlogon.domain.eq_ignore_ascii_case(&config.domain));
    own.netbios_host
}

fn administrator(lp: &mut Loop, config: &Config) -> Result<Ldap, truenas_ldap::Error> {
    kinit_password(&config.admin, &config.password, None).expect("a ticket as the administrator");
    let url: Url = format!("ldap://{}", config.server).parse()?;
    let resolver = Resolver::system()?;
    let ldap = wait(lp, |lp, done| {
        Ldap::connect(lp, &resolver, &url, None, done);
    })?;
    let bound: truenas_ldap::Result<()> = wait(lp, |lp, done| ldap.bind_gssapi(lp, None, done));
    bound?;
    Ok(ldap)
}

/// RFC 5056 §2.1 and RFC 5929 §4.1: a GSSAPI bind over TLS carries the channel binding of the connection,
/// which a DC that requires one holds the bind to, and RFC 4532 names the administrator that it bound as.
fn bound_over_tls(lp: &mut Loop, config: &Config, ca: &Path) {
    let connector = Connector::builder().unwrap().ca_file(ca).unwrap().build();
    let url: Url = format!("ldaps://{}", config.server).parse().unwrap();
    let resolver = Resolver::system().unwrap();
    let ldap: truenas_ldap::Result<Ldap> = wait(lp, |lp, done| {
        Ldap::connect(lp, &resolver, &url, Some(&connector), done);
    });
    let ldap = ldap.unwrap();
    assert!(
        ldap.channel_binding(lp).is_some(),
        "a certificate that names no hash"
    );
    let bound: truenas_ldap::Result<()> = wait(lp, |lp, done| ldap.bind_gssapi(lp, None, done));
    bound.unwrap();
    let who: truenas_ldap::Result<String> = wait(lp, |lp, done| ldap.whoami(lp, done));
    let who = who.unwrap().to_ascii_lowercase();
    let admin = format!("\\{}", config.admin.to_ascii_lowercase());
    assert!(who.starts_with("u:") && who.ends_with(&admin), "{who}");
    ldap.close(lp);
}

fn account(lp: &mut Loop, directory: &Directory, name: &str) -> Option<Account> {
    let found: truenas_ad::Result<_> = wait(lp, |lp, done| directory.account(lp, name, done));
    found.unwrap()
}

fn group(lp: &mut Loop, directory: &Directory, name: &str) -> Option<Group> {
    let found: truenas_ad::Result<_> = wait(lp, |lp, done| directory.group(lp, name, done));
    found.unwrap()
}

/// [MS-ADTS] 6.1.1.6, [MS-SAMR] 2.2.1.14 and [MS-SAMR] 3.1.1.8.10.
fn read(lp: &mut Loop, config: &Config, controller: &str, directory: &Directory) {
    let domain: truenas_ad::Result<Sid> = wait(lp, |lp, done| directory.domain_sid(lp, done));
    let domain = domain.unwrap();
    let rid = |rid: u32| -> Sid { format!("{domain}-{rid}").parse().unwrap() };

    let krbtgt = account(lp, directory, KRBTGT).unwrap();
    assert_eq!(krbtgt.sid, rid(DOMAIN_USER_RID_KRBTGT));
    assert_eq!(krbtgt.primary_group, DOMAIN_GROUP_RID_USERS);
    assert!(krbtgt.disabled());

    let users = group(lp, directory, DOMAIN_USERS).unwrap();
    assert_eq!(users.sid, rid(DOMAIN_GROUP_RID_USERS));

    let admin = account(lp, directory, &config.admin).unwrap();
    join::user_keys(&config.realm, &admin.sam_account_name, &config.password);
    assert_eq!(admin.sid.domain(), Some(domain.clone()));
    assert!(!admin.disabled());
    assert!(!admin.locked_out());
    let groups: truenas_ad::Result<_> = wait(lp, |lp, done| directory.token_groups(lp, &admin.dn, done));
    let groups = groups.unwrap().unwrap();
    let primary = rid(admin.primary_group);
    assert!(groups.contains(&primary), "{primary} not in {groups:?}");
    join::dirsync_sees_a_deletion(lp, &config.base, directory);
    join::a_change_is_notified(lp, &config.base, directory);
    // [MS-ADTS] 3.1.1.4.5.19: a DC that a global catalog answers gives the same SIDs either way.
    let without: truenas_ad::Result<_> = wait(lp, |lp, done| {
        directory.token_groups_without_gc(lp, &admin.dn, done)
    });
    let mut without = without.unwrap().unwrap();
    let mut sorted = groups.clone();
    without.sort();
    sorted.sort();
    assert_eq!(without, sorted);

    let own = account(lp, directory, &format!("{controller}$")).unwrap();
    assert!(own.user_account_control & control::SERVER_TRUST_ACCOUNT != 0);
    assert_eq!(own.primary_group, DOMAIN_GROUP_RID_CONTROLLERS);

    // [MS-ADTS] 6.1.1.4.12.2.
    let domain_admins = group(lp, directory, "Domain Admins").unwrap();
    let administrators = format!("CN=Administrators,CN=Builtin,{}", config.base);
    let ldap = directory.ldap();
    let whole: truenas_ldap::Result<Vec<Vec<u8>>> =
        wait(lp, |lp, done| ldap.values(lp, &administrators, "member", done));
    let stepped: truenas_ldap::Result<Vec<Vec<u8>>> = wait(lp, |lp, done| {
        ldap.values_in_steps(lp, &administrators, "member", 1, done)
    });
    let mut whole = whole.unwrap();
    let mut stepped = stepped.unwrap();
    whole.sort_unstable();
    stepped.sort_unstable();
    assert_eq!(stepped, whole);
    let members: Vec<String> = whole
        .iter()
        .map(|dn| String::from_utf8_lossy(dn).to_ascii_lowercase())
        .collect();
    assert!(
        members.contains(&domain_admins.dn.to_ascii_lowercase()),
        "{members:?}"
    );
    if admin.sid == rid(DOMAIN_USER_RID_ADMIN) {
        assert!(members.contains(&admin.dn.to_ascii_lowercase()), "{members:?}");
    }

    assert_eq!(account(lp, directory, "*"), None);
    let trusts: truenas_ad::Result<_> = wait(lp, |lp, done| directory.trusts(lp, done));
    for trust in trusts.unwrap() {
        assert!(!trust.dns_name.is_empty());
    }
}
