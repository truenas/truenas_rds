// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The winbind client, tickets in a user's name and the directory against a Samba AD domain controller.

mod on_loop;

use std::collections::HashMap;
use std::fs;
use std::net::TcpStream;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

const KRB5_CONF: &str = "\
[libdefaults]
    default_realm = AD.TEST
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    dns_canonicalize_hostname = false
    qualify_shortname = \"\"
    udp_preference_limit = 1
[realms]
    AD.TEST = {
        kdc = 127.0.0.1
    }
[domain_realm]
    .ad.test = AD.TEST
    ad.test = AD.TEST
";

const HIDDEN: [&str; 4] = ["/run", "/var/lib/samba", "/var/cache/samba", "/var/log/samba"];

const RIG: &str = r#"set -e
T=$1
PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
unset KRB5_CONFIG KRB5CCNAME KRB5_KTNAME SMB_CONF_PATH
mount --make-rprivate /
ip link set lo up
mount -t proc proc /proc
for dir in @HIDDEN@; do
    if [ -d "$dir" ]; then
        mount -t tmpfs -o mode=0755 tmpfs "$dir"
    fi
done
printf '127.0.0.1 localhost\n127.0.0.1 dc1.ad.test dc1\n' > "$T/hosts"
printf 'nameserver 127.0.0.1\n' > "$T/resolv.conf"
mount --bind "$T/hosts" /etc/hosts
mount --bind "$T/resolv.conf" /etc/resolv.conf

# Provisioning writes every setting of the configuration it loads into
# the DC's, so it loads an empty one and not the host's.
: > "$T/empty.conf"
samba-tool domain provision --configfile="$T/empty.conf" \
    --realm=AD.TEST --domain=ADTEST \
    --server-role=dc --dns-backend=SAMBA_INTERNAL --use-rfc2307 \
    --adminpass='@ADMIN@' --targetdir="$T/dc" --host-name=dc1 \
    --host-ip=127.0.0.1 --option='interfaces = lo' \
    --option='bind interfaces only = yes' \
    --option="log file = $T/log.%m" > "$T/provision.log" 2>&1
tool() {
    samba-tool "$@" --configfile="$T/dc/etc/smb.conf" > "$T/tool.out" 2>&1 ||
        { echo "samba-tool $*:"; cat "$T/tool.out"; exit 1; }
}
tool domain passwordsettings set --account-lockout-threshold=1
for user in alice disabled expired locked svc-nas; do
    tool user create "$user" '@PASSWORD@'
done
tool user create stale '@PASSWORD@' --must-change-at-next-login
tool user disable disabled
tool user setexpiry expired --days=0
tool spn add host/nas1.ad.test svc-nas
tool group add dsops
tool group addmembers dsops alice

samba -i --configfile="$T/dc/etc/smb.conf" > "$T/samba.out" 2>&1 &
KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc" \
    TRUENAS_DS_SAMBA_AD_CHILD="$T" \
    "$2" --exact samba_ad --nocapture --test-threads=1
"#;

const PASSED: &str = "passed";

#[test]
fn samba_ad() {
    if let Some(t) = std::env::var_os(CHILD) {
        child();
        fs::write(Path::new(&t).join(PASSED), b"").unwrap();
        return;
    }
    if let Err(why) = available() {
        let required = std::env::var_os(REQUIRE).is_some_and(|v| v == "1");
        assert!(!required, "{REQUIRE} is set and the suite cannot run: {why}");
        truenas_testkit::ignored!(why);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let t = dir.path();
    let real = t.canonicalize().unwrap();
    for hidden in HIDDEN {
        assert!(
            !real.starts_with(hidden),
            "the temporary directory {} is under {hidden}, which the DC's \
             namespaces cover: set TMPDIR elsewhere",
            real.display()
        );
    }
    fs::write(t.join("krb5.conf"), KRB5_CONF).unwrap();
    let rig = RIG
        .replace("@HIDDEN@", &HIDDEN.join(" "))
        .replace("@ADMIN@", ADMIN_PASSWORD)
        .replace("@PASSWORD@", PASSWORD);
    fs::write(t.join("rig.sh"), rig).unwrap();
    let status = Command::new("unshare")
        .args(["--net", "--mount", "--pid", "--fork", "--kill-child", "sh"])
        .arg(t.join("rig.sh"))
        .arg(t)
        .arg(std::env::current_exe().unwrap())
        .status()
        .unwrap();
    assert!(status.success(), "the suite failed ({status}):\n{}", logs(t));
    assert!(t.join(PASSED).exists(), "the child ran no test");
}

fn available() -> Result<(), String> {
    if fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid() != 0 {
        return Err("it needs root".into());
    }
    for tool in ["unshare", "mount", "ip", "samba", "samba-tool"] {
        find(tool).ok_or_else(|| format!("no {tool} found"))?;
    }
    if !Path::new("/usr/share/samba/setup").is_dir() {
        return Err("no provisioning data in /usr/share/samba/setup".into());
    }
    Ok(())
}

fn find(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/usr/sbin", "/usr/bin", "/sbin", "/bin"].map(PathBuf::from))
        .map(|dir| dir.join(name))
        .find(|tool| tool.is_file())
}

fn logs(t: &Path) -> String {
    let mut text = String::new();
    for name in ["provision.log", "tool.out", "samba.out"] {
        let log = fs::read_to_string(t.join(name)).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        let tail = &lines[lines.len().saturating_sub(20)..];
        text.push_str(&format!("--- {name}\n{}\n", tail.join("\n")));
    }
    text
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
    assert!(alice.as_str().starts_with(&format!("{domain}-")), "{alice}");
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
