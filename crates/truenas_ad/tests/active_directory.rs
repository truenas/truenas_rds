// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The locator and the directory against a domain controller that the environment names.

mod join;

use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Command;

use truenas_ad::client::{Directory, Locator};
use truenas_ad::{Account, DcFlags, Group, Sid, control, schema};
use truenas_dns::client::Resolver;
use truenas_krb5::kinit_password;
use truenas_ldap::Scope;
use truenas_ldap::client::{Found, Ldap, Loop, Query, Url};
use truenas_testkit::event_loop::wait;

const TEST: &str = "active_directory";
const CHILD: &str = "TRUENAS_AD_SUITE_CHILD";
const DIR: &str = "TRUENAS_AD_SUITE_DIR";
const REQUIRE: &str = "TRUENAS_AD_REQUIRE_AD";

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
    truenas_testkit::check!("schema_table", || schema_table(&mut lp, ldap));
    truenas_testkit::check!("join", || {
        let dc = join::Dc {
            server: &config.server,
            domain: &config.domain,
            realm: &config.realm,
            base: &config.base,
        };
        join::sweep(&mut lp, &directory, MEMBER_PREFIX);
        let member = format!("{MEMBER_PREFIX}{}", std::process::id());
        join::join(&mut lp, &dc, &member, join::Rotation::ByAnAdministrator);
    });
    fs::write(dir.join(PASSED), b"").unwrap();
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
    assert_eq!(admin.sid.domain(), Some(domain.clone()));
    assert!(!admin.disabled());
    assert!(!admin.locked_out());
    let groups: truenas_ad::Result<_> = wait(lp, |lp, done| directory.token_groups(lp, &admin.dn, done));
    let groups = groups.unwrap().unwrap();
    let primary = rid(admin.primary_group);
    assert!(groups.contains(&primary), "{primary} not in {groups:?}");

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
