// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The winbind client, tickets in a user's name and the directory against a Samba AD domain controller.

mod on_loop;

use std::collections::HashMap;
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use truenas_testkit::samba;

use on_loop::Conn;
use truenas_ds_client::winbind::{self, SidType, TrustKind};
use truenas_ds_client::{Backend, Passwd, Sid, UnixId};
use truenas_krb5::{ErrCode, kinit_password};
use truenas_ldap::Scope;
use truenas_ldap::client::{Entry, Query};

const CHILD: &str = "TRUENAS_DS_SAMBA_AD_CHILD";
const REQUIRE: &str = "TRUENAS_DS_REQUIRE_SAMBA_AD";

const REALM: &str = "AD.TEST";
const DOMAIN: &str = "ADTEST";
const USERS: &str = "CN=Users,DC=ad,DC=test";
const SERVICE: &str = "svc-nas";
const ADMIN_PASSWORD: &str = "Passw0rd-for-the-suite";
const PASSWORD: &str = "Passw0rd-user";

#[test]
fn samba_ad() {
    if let Some(t) = std::env::var_os(CHILD) {
        child();
        samba::passed(Path::new(&t));
        return;
    }
    if let Err(why) = samba::available() {
        let required = std::env::var_os(REQUIRE).is_some_and(|v| v == "1");
        assert!(!required, "{REQUIRE} is set and the suite cannot run: {why}");
        truenas_testkit::ignored!(why);
        return;
    }
    let fill = format!(
        "tool domain passwordsettings set --account-lockout-threshold=1\n\
         for user in alice disabled expired locked {SERVICE}; do\n\
         \x20   tool user create \"$user\" '{PASSWORD}'\n\
         done\n\
         tool user create stale '{PASSWORD}' --must-change-at-next-login\n\
         tool user disable disabled\n\
         tool user setexpiry expired --days=0\n\
         tool spn add host/nas1.ad.test {SERVICE}\n\
         tool group add dsops\n\
         tool group addmembers dsops alice"
    );
    let domain = samba::Domain {
        dns_name: "ad.test",
        realm: REALM,
        netbios: DOMAIN,
        host: "dc1",
        admin_password: ADMIN_PASSWORD,
        provision_options: "--use-rfc2307",
        fill: &fill,
    };
    samba::run(&domain, CHILD, "samba_ad");
}

fn child() {
    let mut winbindd = truenas_testkit::check!("dc_answers", wait_for_the_dc);
    let domain = truenas_testkit::check!("domain", || domain(&mut winbindd));
    truenas_testkit::check!("tickets", tickets);
    let alice = truenas_testkit::check!("accounts", || accounts(&mut winbindd, &domain));
    truenas_testkit::check!("state_blind", || state_blind(&mut winbindd));
    truenas_testkit::check!("handle", || handle(&alice));
    truenas_testkit::check!("directory", directory);
}

fn wait_for_the_dc() -> winbind::Client {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let listening = [88, 389]
            .iter()
            .all(|port| TcpStream::connect(("127.0.0.1", *port)).is_ok());
        if listening
            && let Ok(mut client) = winbind::Client::connect(winbind::DEFAULT_DIR)
            && let Ok(Some(_)) = client.lookup_name(DOMAIN, "alice")
        {
            return client;
        }
        assert!(Instant::now() < deadline, "the DC did not come up");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn domain(winbindd: &mut winbind::Client) -> Sid {
    winbindd.ping().unwrap();
    assert_eq!(winbindd.info().unwrap().separator, '\\');
    assert_eq!(winbindd.domain_name().unwrap(), DOMAIN);
    assert_eq!(winbindd.netbios_name().unwrap(), "DC1");

    let domains = winbindd.domains().unwrap();
    let builtin = domains.iter().find(|d| d.name == "BUILTIN").unwrap();
    assert_eq!(builtin.kind, TrustKind::Local);
    let own = domains.iter().find(|d| d.name == DOMAIN).unwrap();
    assert_eq!(own.dns_name, "ad.test");
    assert_eq!(own.kind, TrustKind::Rwdc);
    assert!(own.online);
    let sid = own.sid.clone().unwrap();

    let info = winbindd.domain_info(DOMAIN).unwrap().unwrap();
    assert_eq!(info.dns_name, "ad.test");
    assert_eq!(info.sid, Some(sid.clone()));
    assert!(info.active_directory && info.native_mode && info.primary);
    sid
}

fn tickets() {
    let service = kinit_password(SERVICE, PASSWORD, None).unwrap();
    for user in ["alice", "stale", "locked"] {
        let ticket = service.s4u2self(user).unwrap();
        assert_eq!(ticket.client.components, [user]);
        assert_eq!(ticket.client.realm, REALM);
    }

    let wrong = kinit_password("locked", "not the password", Some("MEMORY:x"));
    let err = wrong.unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));

    for (user, refusal) in [
        ("disabled", ErrCode::KRB5KDC_ERR_POLICY),
        ("expired", ErrCode::KRB5KDC_ERR_NAME_EXP),
        ("locked", ErrCode::KRB5KDC_ERR_CLIENT_REVOKED),
    ] {
        let err = service.s4u2self(user).unwrap_err();
        assert_eq!(err.kind(), Some(refusal), "{user}: {err}");
    }
    let err = service.s4u2self("ghost").unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN));
}

fn accounts(winbindd: &mut winbind::Client, domain: &Sid) -> Passwd {
    let (alice, kind) = winbindd.lookup_name(DOMAIN, "alice").unwrap().unwrap();
    assert_eq!(kind, SidType::User);
    assert!(alice.to_string().starts_with(&format!("{domain}-")), "{alice}");
    let user = winbindd.getpwnam("ADTEST\\alice").unwrap().unwrap();
    assert_eq!(user.name, "ADTEST\\alice");
    assert_eq!(user.dir, "/home/ADTEST/alice");
    assert_eq!(user.shell, "/bin/false");
    assert_eq!(winbindd.getpwuid(user.uid).unwrap(), Some(user.clone()));
    assert_eq!(winbindd.getpwsid(&alice).unwrap(), Some(user.clone()));

    let (dsops, kind) = winbindd.lookup_name(DOMAIN, "dsops").unwrap().unwrap();
    assert_eq!(kind, SidType::DomainGroup);
    let group = winbindd.getgrnam("ADTEST\\dsops").unwrap().unwrap();
    assert_eq!(winbindd.getgrgid(group.gid).unwrap(), Some(group.clone()));

    let domain_users: Sid = format!("{domain}-513").parse().unwrap();
    let sids = [alice.clone(), dsops.clone(), domain_users.clone()];
    let ids: Vec<u32> = winbindd
        .sids_to_ids(&sids)
        .unwrap()
        .into_iter()
        .map(|id| id.unwrap().id)
        .collect();
    assert_eq!(ids, [user.uid, group.gid, user.gid]);
    let back = winbindd
        .ids_to_sids(&[UnixId::uid(user.uid), UnixId::gid(group.gid)])
        .unwrap();
    assert_eq!(back, [Some(alice.clone()), Some(dsops.clone())]);

    let gids = winbindd.getgrouplist("ADTEST\\alice").unwrap().unwrap();
    for gid in [user.gid, group.gid] {
        assert!(gids.contains(&gid), "{gid} not in {gids:?}");
    }
    let held = winbindd.user_sids(&alice).unwrap().unwrap();
    for sid in [&alice, &dsops, &domain_users] {
        assert!(held.contains(sid), "{sid} not in {held:?}");
    }
    user
}

fn handle(alice: &Passwd) {
    let mut handle = truenas_ds_client::Client::connect(Backend::Winbind).unwrap();
    assert_eq!(handle.user_by_name("ADTEST\\alice").unwrap(), Some(alice.clone()));
    let groups = handle.groups_of("ADTEST\\alice").unwrap().unwrap();
    assert!(groups.contains(&alice.gid), "{groups:?}");
    let domains = handle.domains().unwrap().unwrap();
    assert!(domains.iter().any(|d| d.name == DOMAIN), "{domains:?}");
}

fn state_blind(winbindd: &mut winbind::Client) {
    for user in ["disabled", "expired", "locked", "stale"] {
        let name = format!("{DOMAIN}\\{user}");
        assert!(winbindd.getpwnam(&name).unwrap().is_some(), "{name}");
    }
}

fn directory() {
    let ldap = Conn::open("ldap://dc1.ad.test").unwrap();
    ldap.bind_gssapi().unwrap();
    assert_eq!(ldap.whoami().unwrap(), format!("u:{DOMAIN}\\{SERVICE}"));

    let query = Query {
        attributes: &[
            "sAMAccountName",
            "userAccountControl",
            "accountExpires",
            "lockoutTime",
            "pwdLastSet",
        ],
        ..Query::new(USERS, Scope::OneLevel, "(objectClass=user)")
    };
    let found = ldap.search(&query).unwrap();
    let accounts: HashMap<&str, &Entry> = found
        .entries
        .iter()
        .map(|entry| (entry.first("sAMAccountName").unwrap(), entry))
        .collect();
    let number = |user: &str, attribute: &str| -> i64 {
        let entry = accounts.get(user).unwrap_or_else(|| panic!("{user}"));
        entry.first(attribute).map_or(0, |v| v.parse().unwrap())
    };

    const DISABLED: i64 = 0x2;
    assert_eq!(number("alice", "userAccountControl") & DISABLED, 0);
    assert_ne!(number("disabled", "userAccountControl") & DISABLED, 0);

    let since_1970 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = (since_1970.as_secs() as i64 + 11_644_473_600) * 10_000_000;
    assert!(matches!(number("alice", "accountExpires"), 0 | i64::MAX));
    let expires = number("expired", "accountExpires");
    assert!(expires > 0 && expires <= now, "{expires} against {now}");

    assert_eq!(number("alice", "lockoutTime"), 0);
    assert_ne!(number("locked", "lockoutTime"), 0);
    assert_ne!(number("alice", "pwdLastSet"), 0);
    assert_eq!(number("stale", "pwdLastSet"), 0);

    let pages: Vec<Vec<Entry>> = ldap.pages(&query, 3, found.entries.len() + 1).unwrap();
    assert!(pages.len() >= 3, "{} pages", pages.len());
    assert!(pages.iter().all(|page| page.len() <= 3), "{pages:?}");
    let names = |entries: &mut dyn Iterator<Item = &Entry>| {
        let mut names: Vec<String> = entries
            .map(|entry| entry.first("sAMAccountName").unwrap().to_owned())
            .collect();
        names.sort();
        names
    };
    assert_eq!(
        names(&mut pages.iter().flatten()),
        names(&mut found.entries.iter())
    );
}
