// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! RFC 3244.

use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use truenas_krb5::{
    Ccache, Credential, EncType, ErrCode, InitOptions, KRB5_KPASSWD_ACCESSDENIED,
    KRB5_KPASSWD_INITIAL_FLAG_NEEDED, KRB5_KPASSWD_SOFTERROR, KeySpec, Keytab, PasswordError, TicketFlags,
    change_password, change_password_keytab, kinit_keytab, kinit_keytab_with, kinit_password,
    kinit_password_with,
};

const CHILD: &str = "TRUENAS_KRB5_KDC_CHILD";
const REQUIRE: &str = "TRUENAS_KRB5_REQUIRE_KDC";
const REALM: &str = "EXAMPLE.TEST";
const USER_PW: &str = "the user password";
const DERIVED_PW: &str = "the derived password";
const CHANGER_PW: &str = "the changer's password";
const CHANGED_PW: &str = "the changer's new one";
const PICKY_PW: &str = "the picky one's password";
const ROTATED_PW: &str = "the rotated one";
const BOSS_PW: &str = "the administrator's password";
const TARGET_PW: &str = "set by the administrator";

const PICKY_MIN_LENGTH: usize = 12;
const SHORT_PW: &str = "short";
const _: () = assert!(SHORT_PW.len() < PICKY_MIN_LENGTH);

const READY_ATTEMPTS: u32 = 100;
const READY_INTERVAL: Duration = Duration::from_millis(100);

#[test]
fn kdc_initial_credentials() {
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        if std::env::var_os(REQUIRE).is_some() {
            panic!("{REQUIRE} is set but the MIT KDC tools are not installed");
        }
        truenas_testkit::ignored!("MIT KDC tools (kdb5_util, kadmin.local, krb5kdc, kinit) not installed");
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path());
    let _kdc = realm.start_kdc(&tools);
    realm.await_ready(&tools);
    let _kadmind = realm.start_kadmind(&tools);

    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--test-threads=1",
            "--nocapture",
            "--exact",
            "kdc_initial_credentials",
        ])
        .env(CHILD, realm.dir.join("done"))
        .env("KRB5_CONFIG", &realm.krb5_conf)
        .env("KRB5CCNAME", format!("FILE:{}", realm.dir.join("cc").display()))
        .env("TRUENAS_KRB5_TEST_SVC_KT", &realm.svc_keytab)
        .env("TRUENAS_KRB5_TEST_DIR", &realm.dir)
        .env_remove("KRB5_KTNAME")
        .status()
        .unwrap();
    assert!(status.success(), "KDC child failed; log:\n{}", realm.kdc_log());
    assert!(realm.dir.join("done").exists(), "the KDC child ran no test");
}

fn child() {
    let svc_kt = std::env::var("TRUENAS_KRB5_TEST_SVC_KT").unwrap();
    let dir = PathBuf::from(std::env::var("TRUENAS_KRB5_TEST_DIR").unwrap());
    truenas_testkit::check!("passwords", || passwords(&dir));

    let cc = truenas_testkit::check!("password_ticket", || {
        let cc_name = format!("FILE:{}", dir.join("cc-password").display());
        let cc = kinit_password("user", USER_PW, Some(&cc_name)).unwrap();
        assert_eq!(cc.cc_type(), "FILE");
        let creds: Vec<_> = cc.credentials().unwrap().collect::<Result<_, _>>().unwrap();
        let tgt = creds
            .iter()
            .find(|c| c.server.components.first().is_some_and(|c| c == "krbtgt"))
            .expect("no TGT in the cache");
        assert_eq!(tgt.client.realm, REALM);
        assert_eq!(tgt.client.components, ["user"]);
        assert_eq!(tgt.server.components, ["krbtgt", REALM]);
        assert!(tgt.ticket_flags.contains(TicketFlags::INITIAL));
        assert!(tgt.ticket_flags.contains(TicketFlags::PRE_AUTH));
        assert!(tgt.times.endtime > tgt.times.starttime);
        assert!(!tgt.keyblock.contents.is_empty());
        assert!(tgt.keyblock.enc_type().is_some());

        let principal = cc.principal().unwrap();
        assert_eq!(principal.realm, REALM);
        assert_eq!(principal.components, ["user"]);
        cc
    });

    truenas_testkit::check!("lifetimes", || {
        let half_hour = InitOptions {
            lifetime: Some(Duration::from_secs(1800)),
        };
        let cc_name = format!("FILE:{}", dir.join("cc-lifetime").display());
        let before = now();
        let short = kinit_password_with("user", USER_PW, Some(&cc_name), &half_hour).unwrap();
        let end = ticket_granting(&short).times.endtime;
        assert!((before + 1800..=now() + 1800).contains(&end), "{end}");
        let cc_name = format!("FILE:{}", dir.join("cc-lifetime-kt").display());
        let before = now();
        let short =
            kinit_keytab_with("svc/nas.example.test", Some(&svc_kt), Some(&cc_name), &half_hour).unwrap();
        let end = ticket_granting(&short).times.endtime;
        assert!((before + 1800..=now() + 1800).contains(&end), "{end}");
        assert_eq!(short.principal().unwrap().components, ["svc", "nas.example.test"]);
        let two_days = InitOptions {
            lifetime: Some(Duration::from_secs(2 * 86_400)),
        };
        let cc_name = format!("FILE:{}", dir.join("cc-lifetime-long").display());
        let long = kinit_password_with("user", USER_PW, Some(&cc_name), &two_days).unwrap();
        let times = ticket_granting(&long).times;
        assert_eq!(times.endtime - times.authtime, 86_400);
    });

    truenas_testkit::check!("refusals", || {
        let err = kinit_password("user", "wrong", None).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));

        let err = kinit_password("ghost", USER_PW, None).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN));
    });

    let cc2 = truenas_testkit::check!("keytab_ticket", || {
        let cc_name = format!("FILE:{}", dir.join("cc-keytab").display());
        let cc2 = kinit_keytab("svc/nas.example.test", Some(&svc_kt), Some(&cc_name)).unwrap();
        let creds: Vec<_> = cc2.credentials().unwrap().collect::<Result<_, _>>().unwrap();
        assert!(!creds.is_empty());
        cc2
    });
    truenas_testkit::check!("s4u2self", || s4u2self(&cc2));

    truenas_testkit::check!("absent_principal", || {
        let err = kinit_keytab("user", Some(&svc_kt), None).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_KT_NOTFOUND));
    });

    truenas_testkit::check!("derived_keys", || {
        let derived = Keytab::from_bytes(&[]).unwrap();
        for enctype in [
            EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
            EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
        ] {
            derived
                .add_entry(
                    &format!("derived@{REALM}"),
                    enctype,
                    1,
                    KeySpec::Password(DERIVED_PW),
                )
                .unwrap();
        }
        let cc_name = format!("FILE:{}", dir.join("cc-derived").display());
        let cc3 = kinit_keytab("derived", Some(&derived.name().unwrap()), Some(&cc_name)).unwrap();
        assert!(cc3.credentials().unwrap().next().is_some());
    });

    truenas_testkit::check!("destroy", || {
        let path = dir.join("cc-password");
        assert!(path.exists());
        cc.destroy().unwrap();
        assert!(!path.exists());
    });
}

fn s4u2self(service: &Ccache) {
    let ticket = service.s4u2self("user").unwrap();
    assert_eq!(ticket.client.realm, REALM);
    assert_eq!(ticket.client.components, ["user"]);
    assert_eq!(ticket.server.components, ["svc", "nas.example.test"]);
    assert!(ticket.times.endtime > ticket.times.starttime);

    // RFC 4120 §7.5.9.
    for (user, refusal) in [
        ("ghost", ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN),
        ("expired", ErrCode::KRB5KDC_ERR_NAME_EXP),
        ("barred", ErrCode::KRB5KDC_ERR_CLIENT_REVOKED),
    ] {
        let err = service.s4u2self(user).unwrap_err();
        assert_eq!(err.kind(), Some(refusal), "{user}: {err}");
    }

    let ticket = service.s4u2self("stale").unwrap();
    assert_eq!(ticket.client.components, ["stale"]);

    service.s4u2self("locked").unwrap();
    let err = kinit_password("locked", "wrong", None).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));
    let err = service.s4u2self("locked").unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_CLIENT_REVOKED));

    for held in service.credentials().unwrap() {
        let client = held.unwrap().client.components;
        assert_eq!(client, ["svc", "nas.example.test"]);
    }
}

struct Tools {
    kdb5_util: PathBuf,
    kadmin_local: PathBuf,
    krb5kdc: PathBuf,
    kadmind: PathBuf,
    kinit: PathBuf,
}

impl Tools {
    fn find() -> Option<Tools> {
        fn locate(name: &str) -> Option<PathBuf> {
            let dirs = std::env::var("PATH").unwrap_or_default();
            for dir in dirs
                .split(':')
                .chain(["/usr/sbin", "/sbin"])
                .filter(|d| !d.is_empty())
            {
                let candidate = Path::new(dir).join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            None
        }
        Some(Tools {
            kdb5_util: locate("kdb5_util")?,
            kadmin_local: locate("kadmin.local")?,
            krb5kdc: locate("krb5kdc")?,
            kadmind: locate("kadmind")?,
            kinit: locate("kinit")?,
        })
    }
}

struct Realm {
    dir: PathBuf,
    krb5_conf: PathBuf,
    kdc_conf: PathBuf,
    svc_keytab: PathBuf,
    kpasswd_port: u16,
}

impl Realm {
    fn build(tools: &Tools, dir: &Path) -> Realm {
        let free = || {
            let sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            sock.local_addr().unwrap().port()
        };
        let (port, kpasswd_port, kadmind_port) = (free(), free(), free());

        let krb5_conf = dir.join("krb5.conf");
        std::fs::write(
            &krb5_conf,
            format!(
                "[libdefaults]\n\
                 \x20   default_realm = {REALM}\n\
                 \x20   dns_lookup_realm = false\n\
                 \x20   dns_lookup_kdc = false\n\
                 \x20   rdns = false\n\
                 \x20   udp_preference_limit = 1\n\
                 [realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       kdc = 127.0.0.1:{port}\n\
                 \x20       kpasswd_server = 127.0.0.1:{kpasswd_port}\n\
                 \x20       admin_server = 127.0.0.1:{kadmind_port}\n\
                 \x20   }}\n"
            ),
        )
        .unwrap();

        let kdc_conf = dir.join("kdc.conf");
        std::fs::write(
            &kdc_conf,
            format!(
                "[realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       database_name = {dir}/principal\n\
                 \x20       key_stash_file = {dir}/stash\n\
                 \x20       acl_file = {dir}/kadm5.acl\n\
                 \x20       kdc_ports = {port}\n\
                 \x20       kdc_tcp_ports = {port}\n\
                 \x20       kpasswd_listen = 127.0.0.1:{kpasswd_port}\n\
                 \x20       kadmind_listen = 127.0.0.1:{kadmind_port}\n\
                 \x20       supported_enctypes = \
                 aes256-cts-hmac-sha1-96:normal \
                 aes128-cts-hmac-sha1-96:normal\n\
                 \x20   }}\n\
                 [logging]\n\
                 \x20   kdc = FILE:{dir}/kdc.log\n\
                 \x20   admin_server = FILE:{dir}/kadmind.log\n",
                dir = dir.display()
            ),
        )
        .unwrap();
        std::fs::write(dir.join("kadm5.acl"), "*/admin@EXAMPLE.TEST *\n").unwrap();

        let realm = Realm {
            dir: dir.to_path_buf(),
            krb5_conf,
            kdc_conf,
            svc_keytab: dir.join("svc.keytab"),
            kpasswd_port,
        };

        realm.run(
            &tools.kdb5_util,
            &["-r", REALM, "create", "-s", "-P", "master key password"],
        );
        for query in [
            format!("addprinc -pw \"{USER_PW}\" +requires_preauth user"),
            format!("addprinc -pw \"{DERIVED_PW}\" derived"),
            "addprinc -randkey svc/nas.example.test".to_string(),
            "addprinc -pw x -expire yesterday expired".to_string(),
            "addprinc -pw x -allow_tix barred".to_string(),
            "addprinc -pw x -pwexpire yesterday stale".to_string(),
            "addpol -maxfailure 1 -lockoutduration 0 lockout".to_string(),
            "addprinc -pw x -policy lockout +requires_preauth locked".to_string(),
            format!("ktadd -k {} svc/nas.example.test", realm.svc_keytab.display()),
            format!("addprinc -pw \"{CHANGER_PW}\" +requires_preauth changer"),
            format!("addpol -minlength {PICKY_MIN_LENGTH} picky"),
            format!("addprinc -pw \"{PICKY_PW}\" -policy picky picky"),
            format!("addprinc -pw \"{BOSS_PW}\" boss/admin"),
            // RFC 3244.
            "modprinc +allow_tgs_req kadmin/changepw".to_string(),
            "addprinc -randkey target".to_string(),
            "addprinc -randkey +requires_preauth rotator".to_string(),
            format!("ktadd -k {}/rotator.keytab rotator", dir.display()),
        ] {
            realm.run(&tools.kadmin_local, &["-r", REALM, "-q", &query]);
        }
        realm
    }

    fn run(&self, tool: &Path, args: &[&str]) {
        let output = Command::new(tool)
            .args(args)
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} {:?} failed:\n{}{}",
            tool.display(),
            args,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    fn start_kdc(&self, tools: &Tools) -> KdcGuard {
        let child = Command::new(&tools.krb5kdc)
            .args(["-r", REALM, "-n"])
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        KdcGuard { child }
    }

    fn start_kadmind(&self, tools: &Tools) -> KdcGuard {
        let child = Command::new(&tools.kadmind)
            .args(["-r", REALM, "-nofork"])
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut guard = KdcGuard { child };
        for attempt in 0.. {
            let address = (Ipv4Addr::LOCALHOST, self.kpasswd_port);
            if std::net::TcpStream::connect(address).is_ok() {
                break;
            }
            let gone = guard.child.try_wait().unwrap();
            assert!(
                gone.is_none() && attempt < READY_ATTEMPTS,
                "kadmind did not serve ({gone:?}):\n{}",
                std::fs::read_to_string(self.dir.join("kadmind.log")).unwrap_or_default()
            );
            std::thread::sleep(READY_INTERVAL);
        }
        guard
    }

    fn await_ready(&self, tools: &Tools) {
        let scratch = self.dir.join("cc-ready");
        for attempt in 0.. {
            let mut child = Command::new(&tools.kinit)
                .args(["-c", &format!("FILE:{}", scratch.display()), "user"])
                .env("KRB5_CONFIG", &self.krb5_conf)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(USER_PW.as_bytes()).unwrap();
            if child.wait().unwrap().success() {
                return;
            }
            assert!(
                attempt < READY_ATTEMPTS,
                "KDC never became ready; log:\n{}",
                self.kdc_log()
            );
            std::thread::sleep(READY_INTERVAL);
        }
    }

    fn kdc_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("kdc.log")).unwrap_or_default()
    }
}

struct KdcGuard {
    child: Child,
}

impl Drop for KdcGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_secs()).unwrap()
}

fn ticket_granting(cache: &Ccache) -> Credential {
    cache
        .credentials()
        .unwrap()
        .map(Result::unwrap)
        .find(|c| c.server.components.first().is_some_and(|c| c == "krbtgt"))
        .expect("no TGT in the cache")
}

/// RFC 3244.
fn passwords(dir: &Path) {
    let refused = |result: Result<(), PasswordError>| match result {
        Err(PasswordError::Refused { code, .. }) => code,
        other => panic!("{other:?}"),
    };
    change_password("changer", CHANGER_PW, CHANGED_PW).unwrap();
    kinit_password("changer", CHANGED_PW, Some("MEMORY:new")).unwrap();
    let err = kinit_password("changer", CHANGER_PW, Some("MEMORY:old")).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));
    match change_password("changer", "not the password", "anything at all") {
        Err(PasswordError::Krb5(err)) => {
            assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        refused(change_password("picky", PICKY_PW, SHORT_PW)),
        KRB5_KPASSWD_SOFTERROR
    );

    let keytab = format!("FILE:{}", dir.join("rotator.keytab").display());
    change_password_keytab("rotator", Some(&keytab), ROTATED_PW).unwrap();
    kinit_password("rotator", ROTATED_PW, Some("MEMORY:rotated")).unwrap();
    let err = kinit_keytab("rotator", Some(&keytab), Some("MEMORY:stale")).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));

    let boss = kinit_password("boss/admin", BOSS_PW, Some("MEMORY:boss")).unwrap();
    boss.set_password("target", TARGET_PW).unwrap();
    let target = kinit_password("target", TARGET_PW, Some("MEMORY:t")).unwrap();
    let plain = kinit_password("user", USER_PW, Some("MEMORY:plain")).unwrap();
    assert_eq!(
        refused(plain.set_password("target", "not allowed here")),
        KRB5_KPASSWD_ACCESSDENIED
    );
    assert_eq!(
        refused(target.set_password("target", "not initial")),
        KRB5_KPASSWD_INITIAL_FLAG_NEEDED
    );
}
