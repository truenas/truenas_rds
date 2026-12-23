// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A Samba AD DC of a test's own. The DC is provisioned and run in network, mount and PID namespaces of its
//! own, on the loopback interface alone, and the test's child runs inside them against it.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The directories that the DC's namespaces cover with empty ones, so that the host's daemons and state stay
/// out of the test.
pub const HIDDEN: [&str; 4] = ["/run", "/var/lib/samba", "/var/cache/samba", "/var/log/samba"];

const SYSTEM_PATH: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

const PROVISIONING_DATA: &str = "/usr/share/samba/setup";

const ADDRESS: &str = "127.0.0.1";

const LOG_TAIL: usize = 20;

const PASSED: &str = "passed";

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
    --server-role=dc --dns-backend=SAMBA_INTERNAL @OPTIONS@ \
    --adminpass='@ADMIN@' --targetdir="$T/dc" --host-name=@HOST@ \
    --host-ip=@ADDRESS@ --option='interfaces = lo' \
    --option='bind interfaces only = yes' \
    --option="log file = $T/log.%m" > "$T/provision.log" 2>&1
tool() {
    samba-tool "$@" --configfile="$T/dc/etc/smb.conf" > "$T/tool.out" 2>&1 ||
        { echo "samba-tool $*:"; cat "$T/tool.out"; exit 1; }
}
@FILL@

samba -i --configfile="$T/dc/etc/smb.conf" > "$T/samba.out" 2>&1 &
KRB5_CONFIG="$T/krb5.conf" KRB5CCNAME="FILE:$T/cc" \
    @CHILD@="$T" \
    "$2" --exact "$3" --nocapture --test-threads=1
"#;

/// A domain for [`run`] to provision.
#[derive(Clone, Copy, Debug)]
pub struct Domain<'a> {
    /// The domain's DNS name, such as `ad.test`.
    pub dns_name: &'a str,
    /// The realm, such as `AD.TEST`.
    pub realm: &'a str,
    /// The NetBIOS name, such as `ADTEST`.
    pub netbios: &'a str,
    /// The DC's host name, such as `dc1`.
    pub host: &'a str,
    /// The password of `Administrator`.
    pub admin_password: &'a str,
    /// More options of `samba-tool domain provision`, such as `--use-rfc2307`.
    pub provision_options: &'a str,
    /// The shell lines that fill the domain once it is provisioned. `tool` runs `samba-tool` under the DC's
    /// configuration.
    pub fill: &'a str,
}

/// `Ok` where a DC can run here, and why not otherwise. A DC needs root, `unshare`, `mount`, `ip`, `samba`,
/// `samba-tool` and Samba's provisioning data.
pub fn available() -> Result<(), String> {
    if fs::metadata("/proc/self").map_err(|err| err.to_string())?.uid() != 0 {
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

/// Provision `domain` and run the test `test` of this test binary inside the DC's namespaces, with `child`
/// set in its environment to the DC's directory. The child calls [`passed`] once its test is done. A child
/// that fails or runs no test panics the caller with the tail of the DC's logs.
pub fn run(domain: &Domain<'_>, child: &str, test: &str) {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let t = dir.path();
    let real = t.canonicalize().expect("the temporary directory");
    for hidden in HIDDEN {
        assert!(
            !real.starts_with(hidden),
            "the temporary directory {} is under {hidden}, which the DC's namespaces cover: set TMPDIR \
             elsewhere",
            real.display()
        );
    }
    fs::write(t.join("krb5.conf"), fill(KRB5_CONF, domain, child)).expect("the DC's krb5.conf");
    fs::write(t.join("rig.sh"), fill(RIG, domain, child)).expect("the DC's script");
    let status = Command::new("unshare")
        .args(["--net", "--mount", "--pid", "--fork", "--kill-child", "sh"])
        .arg(t.join("rig.sh"))
        .arg(t)
        .arg(std::env::current_exe().expect("the test binary"))
        .arg(test)
        .status()
        .expect("unshare");
    assert!(status.success(), "the suite failed ({status}):\n{}", logs(t));
    assert!(t.join(PASSED).exists(), "the child ran no test");
}

/// Mark, in the DC's directory `dir`, that the child's test ran to its end.
pub fn passed(dir: &Path) {
    fs::write(dir.join(PASSED), b"").expect("the mark of a passed child");
}

fn fill(template: &str, domain: &Domain<'_>, child: &str) -> String {
    let path = SYSTEM_PATH.join(":");
    let hidden = HIDDEN.join(" ");
    let filled = [
        ("@PATH@", path.as_str()),
        ("@HIDDEN@", &hidden),
        ("@ADDRESS@", ADDRESS),
        ("@HOST@", domain.host),
        ("@DOMAIN@", domain.dns_name),
        ("@REALM@", domain.realm),
        ("@NETBIOS@", domain.netbios),
        ("@ADMIN@", domain.admin_password),
        ("@OPTIONS@", domain.provision_options),
        ("@FILL@", domain.fill),
        ("@CHILD@", child),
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
