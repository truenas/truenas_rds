// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The locator and the directory against a Samba Active Directory domain controller.

mod common;

use std::fs;
use std::net::TcpStream;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

use common::wait;
use truenas_ad::client::{Directory, Locator};
use truenas_ad::locate::DomainController;
use truenas_ad::{Account, DcFlags, Sid, control};
use truenas_dns::client::Resolver;
use truenas_krb5::{ErrCode, kinit_password};
use truenas_ldap::client::{Ldap, Loop, Url};

const TEST: &str = "samba_ad";
const CHILD: &str = "TRUENAS_AD_SAMBA_CHILD";
const REQUIRE: &str = "TRUENAS_AD_REQUIRE_SAMBA_AD";

/// RFC 4120 §7.2.3 and [MS-ADTS] 6.3.2.3.
const KDC_PORT: u16 = 88;
const LDAP_PORT: u16 = 389;

/// [MS-SAMR] 2.2.1.14.
const DOMAIN_GROUP_RID_USERS: u32 = 0x201;
const DOMAIN_GROUP_RID_CONTROLLERS: u32 = 0x204;

/// [MS-DTYP] 2.4.2.4.
const DOMAIN_SID_PREFIX: &str = "S-1-5-21-";

const DOMAIN: &str = "ad.test";
const REALM: &str = "AD.TEST";
const BASE: &str = "DC=ad,DC=test";
const NETBIOS_DOMAIN: &str = "ADTEST";
const HOST: &str = "dc1";
const ADDRESS: &str = "127.0.0.1";

const DEFAULT_SITE: &str = "Default-First-Site-Name";

const ADMINISTRATOR: &str = "Administrator";
const ADMIN_PASSWORD: &str = "Passw0rd-for-the-suite";

const PASSWORD: &str = "Passw0rd-user";

const USER: &str = "alice";
const DISABLED: &str = "disabled";
const EXPIRED: &str = "expired";
const LOCKED: &str = "locked";
const STALE: &str = "stale";
const GROUP: &str = "dsops";

const GHOST: &str = "ghost";

const LOCKOUT_THRESHOLD: u32 = 1;

const DC_START: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(250);

const LOG_TAIL: usize = 20;

const SYSTEM_PATH: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];
const PROVISIONING_DATA: &str = "/usr/share/samba/setup";

const ROOT: u32 = 0;

const KRB5_CONF: &str = "\
[libdefaults]
    default_realm = @REALM@
    dns_lookup_realm = false
    dns_lookup_kdc = false
    rdns = false
    dns_canonicalize_hostname = false
    qualify_shortname = \"\"
    udp_preference_limit = 1
[realms]
    @REALM@ = {
        kdc = @ADDRESS@
    }
[domain_realm]
    .@DOMAIN@ = @REALM@
    @DOMAIN@ = @REALM@
";

const HIDDEN: [&str; 4] = ["/run", "/var/lib/samba", "/var/cache/samba", "/var/log/samba"];

const RIG: &str = r#"set -e
T=$1
PATH=@PATH@:$PATH
unset KRB5_CONFIG KRB5CCNAME KRB5_KTNAME SMB_CONF_PATH
mount --make-rprivate /
ip link set lo up
mount -t proc proc /proc
for dir in @HIDDEN@; do
    if [ -d "$dir" ]; then
        mount -t tmpfs -o mode=0755 tmpfs "$dir"
    fi
done
printf '127.0.0.1 localhost\n@ADDRESS@ @HOST@.@DOMAIN@ @HOST@\n' > "$T/hosts"
printf 'nameserver @ADDRESS@\n' > "$T/resolv.conf"
mount --bind "$T/hosts" /etc/hosts
mount --bind "$T/resolv.conf" /etc/resolv.conf

# Provisioning writes every setting of the configuration it loads into
# the DC's, so it loads an empty one and not the host's.
: > "$T/empty.conf"
samba-tool domain provision --configfile="$T/empty.conf" \
    --realm=@REALM@ --domain=@NETBIOS@ \
    --server-role=dc --dns-backend=SAMBA_INTERNAL \
    --adminpass='@ADMIN@' --targetdir="$T/dc" --host-name=@HOST@ \
    --host-ip=@ADDRESS@ --option='interfaces = lo' \
    --option='bind interfaces only = yes' \
    --option="log file = $T/log.%m" > "$T/provision.log" 2>&1
tool() {
    samba-tool "$@" --configfile="$T/dc/etc/smb.conf" > "$T/tool.out" 2>&1 ||
        { echo "samba-tool $*:"; cat "$T/tool.out"; exit 1; }
}
tool domain passwordsettings set --account-lockout-threshold=@LOCKOUT@
for user in @USER@ @DISABLED@ @EXPIRED@ @LOCKED@; do
    tool user create "$user" '@PASSWORD@'
done
tool user create @STALE@ '@PASSWORD@' --must-change-at-next-login
tool user disable @DISABLED@
tool user setexpiry @EXPIRED@ --days=0
tool group add @GROUP@
tool group addmembers @GROUP@ @USER@

samba -i --configfile="$T/dc/etc/smb.conf" > "$T/samba.out" 2>&1 &
KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc" \
    @CHILD@="$T" \
    "$2" --exact "$3" --nocapture --test-threads=1
"#;

fn fill(template: &str) -> String {
    let path = SYSTEM_PATH.join(":");
    let hidden = HIDDEN.join(" ");
    let lockout = LOCKOUT_THRESHOLD.to_string();
    let filled = [
        ("@PATH@", path.as_str()),
        ("@HIDDEN@", &hidden),
        ("@ADDRESS@", ADDRESS),
        ("@HOST@", HOST),
        ("@DOMAIN@", DOMAIN),
        ("@REALM@", REALM),
        ("@NETBIOS@", NETBIOS_DOMAIN),
        ("@ADMIN@", ADMIN_PASSWORD),
        ("@PASSWORD@", PASSWORD),
        ("@LOCKOUT@", &lockout),
        ("@USER@", USER),
        ("@DISABLED@", DISABLED),
        ("@EXPIRED@", EXPIRED),
        ("@LOCKED@", LOCKED),
        ("@STALE@", STALE),
        ("@GROUP@", GROUP),
        ("@CHILD@", CHILD),
    ]
    .iter()
    .fold(template.to_owned(), |text, (placeholder, value)| {
        text.replace(placeholder, value)
    });
    let ats: Vec<usize> = filled.match_indices('@').map(|(at, _)| at).collect();
    let unfilled = ats.windows(2).any(|pair| {
        let name = &filled[pair[0] + 1..pair[1]];
        !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_uppercase())
    });
    assert!(!unfilled, "a placeholder without a value");
    filled
}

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
    fs::write(t.join("krb5.conf"), fill(KRB5_CONF)).unwrap();
    fs::write(t.join("rig.sh"), fill(RIG)).unwrap();
    let status = Command::new("unshare")
        .args(["--net", "--mount", "--pid", "--fork", "--kill-child", "sh"])
        .arg(t.join("rig.sh"))
        .arg(t)
        .arg(std::env::current_exe().unwrap())
        .arg(TEST)
        .status()
        .unwrap();
    assert!(status.success(), "the suite failed ({status}):\n{}", logs(t));
    assert!(t.join(PASSED).exists(), "the child ran no test");
}

fn available() -> Result<(), String> {
    if fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid() != ROOT {
        return Err("it needs root".into());
    }
    for tool in ["unshare", "mount", "ip", "samba", "samba-tool"] {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let found = std::env::split_paths(&path)
            .chain(SYSTEM_PATH.map(PathBuf::from))
            .any(|dir| dir.join(tool).is_file());
        if !found {
            return Err(format!("no {tool} found"));
        }
    }
    if !Path::new(PROVISIONING_DATA).is_dir() {
        return Err(format!("no provisioning data in {PROVISIONING_DATA}"));
    }
    Ok(())
}

fn logs(t: &Path) -> String {
    let mut text = String::new();
    for name in ["provision.log", "tool.out", "samba.out"] {
        let log = fs::read_to_string(t.join(name)).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        let tail = &lines[lines.len().saturating_sub(LOG_TAIL)..];
        text.push_str(&format!("--- {name}\n{}\n", tail.join("\n")));
    }
    text
}

fn child() {
    let mut lp = common::new_loop().expect("a loop, which needs io_uring");
    let locator = Locator::new(Resolver::system().unwrap());
    truenas_testkit::check!("dc_answers", || wait_for_the_dc(&mut lp, &locator));
    truenas_testkit::check!("locate", || locate(&mut lp, &locator));
    truenas_testkit::check!("directory", || directory(&mut lp));
}

fn find(
    lp: &mut Loop,
    locator: &Locator,
    site: Option<&str>,
    needs: DcFlags,
) -> truenas_ad::Result<DomainController> {
    wait(lp, |lp, done| locator.find(lp, DOMAIN, site, needs, done))
}

fn wait_for_the_dc(lp: &mut Loop, locator: &Locator) {
    let deadline = Instant::now() + DC_START;
    loop {
        let listening = [KDC_PORT, LDAP_PORT]
            .iter()
            .all(|port| TcpStream::connect((ADDRESS, *port)).is_ok());
        if listening && find(lp, locator, None, DcFlags::LDAP).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "the DC did not come up");
        std::thread::sleep(POLL);
    }
}

/// [MS-ADTS] 6.3.6.1.
fn locate(lp: &mut Loop, locator: &Locator) {
    let needs = DcFlags::PDC | DcFlags::GC | DcFlags::LDAP | DcFlags::DS | DcFlags::KDC | DcFlags::WRITABLE;
    let host = format!("{HOST}.{DOMAIN}");
    let dc = find(lp, locator, None, needs).unwrap();
    let netlogon = &dc.netlogon;
    assert_eq!(netlogon.host, host);
    assert_eq!(netlogon.domain, DOMAIN);
    assert_eq!(netlogon.forest, DOMAIN);
    assert_eq!(netlogon.netbios_domain, NETBIOS_DOMAIN);
    assert_eq!(netlogon.netbios_host, HOST.to_ascii_uppercase());
    assert_eq!(netlogon.dc_site, DEFAULT_SITE);
    assert_eq!(netlogon.client_site, DEFAULT_SITE);
    assert!(!netlogon.flags.contains(DcFlags::RODC));
    assert_eq!(dc.address.port(), LDAP_PORT);

    let site = find(lp, locator, Some(DEFAULT_SITE), needs).unwrap();
    assert_eq!(site.netlogon.host, host);
    let pinged: truenas_ad::Result<_> = wait(lp, |lp, done| locator.ping(lp, dc.address, DOMAIN, done));
    assert_eq!(pinged.unwrap().host, host);
}

fn account(lp: &mut Loop, directory: &Directory, name: &str) -> Option<Account> {
    let found: truenas_ad::Result<_> = wait(lp, |lp, done| directory.account(lp, name, done));
    found.unwrap()
}

/// [MS-ADTS] 3.1.1.4.5.17.
fn directory(lp: &mut Loop) {
    for _ in 0..LOCKOUT_THRESHOLD {
        let wrong = kinit_password(LOCKED, "not the password", Some("MEMORY:x"));
        let err = wrong.unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));
    }

    kinit_password(ADMINISTRATOR, ADMIN_PASSWORD, None).unwrap();
    let url: Url = format!("ldap://{HOST}.{DOMAIN}").parse().unwrap();
    let resolver = Resolver::system().unwrap();
    let ldap: truenas_ldap::Result<Ldap> = wait(lp, |lp, done| {
        Ldap::connect(lp, &resolver, &url, None, done);
    });
    let ldap = ldap.unwrap();
    let bound: truenas_ldap::Result<()> = wait(lp, |lp, done| ldap.bind_gssapi(lp, None, done));
    bound.unwrap();
    let directory = Directory::new(ldap, BASE);
    let domain: truenas_ad::Result<Sid> = wait(lp, |lp, done| directory.domain_sid(lp, done));
    let domain = domain.unwrap();
    assert!(domain.to_string().starts_with(DOMAIN_SID_PREFIX), "{domain}");

    let mut existing = |name: &str| account(lp, &directory, name).unwrap_or_else(|| panic!("{name}"));
    let alice = existing(USER);
    assert_eq!(alice.sam_account_name, USER);
    assert_eq!(alice.sid.domain(), Some(domain.clone()));
    assert_eq!(alice.primary_group, DOMAIN_GROUP_RID_USERS);
    assert!(alice.user_account_control & control::NORMAL_ACCOUNT != 0);
    assert!(!alice.disabled() && !alice.locked_out() && !alice.password_expired());
    assert!(!alice.must_change_password());
    assert!(!alice.expired(SystemTime::now()));

    assert!(existing(DISABLED).disabled());
    assert!(existing(EXPIRED).expired(SystemTime::now()));
    assert!(existing(LOCKED).locked_out());
    let stale = existing(STALE);
    assert!(stale.must_change_password() && stale.password_expired());
    let dc = existing(&format!("{}$", HOST.to_ascii_uppercase()));
    assert_eq!(account(lp, &directory, GHOST), None);
    assert_eq!(account(lp, &directory, "*"), None);

    let group = |lp: &mut Loop, name: &str| {
        let found: truenas_ad::Result<_> = wait(lp, |lp, done| directory.group(lp, name, done));
        found.unwrap()
    };
    let dsops = group(lp, GROUP).unwrap();
    assert_eq!(dsops.sid.domain(), Some(domain.clone()));
    assert_eq!(group(lp, GHOST), None);
    let token_groups = |lp: &mut Loop, dn: &str| {
        let found: truenas_ad::Result<_> = wait(lp, |lp, done| directory.token_groups(lp, dn, done));
        found.unwrap()
    };
    let groups = token_groups(lp, &alice.dn).unwrap();
    let domain_users: Sid = format!("{domain}-{DOMAIN_GROUP_RID_USERS}").parse().unwrap();
    for sid in [&dsops.sid, &domain_users] {
        assert!(groups.contains(sid), "{sid} not in {groups:?}");
    }

    let ghost = format!("CN={GHOST},CN=Users,{BASE}");
    assert_eq!(token_groups(lp, &ghost), None);

    assert!(dc.user_account_control & control::SERVER_TRUST_ACCOUNT != 0);
    assert_eq!(dc.primary_group, DOMAIN_GROUP_RID_CONTROLLERS);
    let trusts: truenas_ad::Result<_> = wait(lp, |lp, done| directory.trusts(lp, done));
    assert!(trusts.unwrap().is_empty());
}
