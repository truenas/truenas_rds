// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! RFC 3244.

mod pki;
mod raw;

use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};
use truenas_krb5::{
    Armor, Ccache, Certificate, Credential, EncType, ErrCode, InitOptions, KRB5_KPASSWD_ACCESSDENIED,
    KRB5_KPASSWD_INITIAL_FLAG_NEEDED, KRB5_KPASSWD_SOFTERROR, KeySpec, Keytab, PasswordError, TicketFlags,
    change_password, change_password_at, change_password_keytab, change_password_with, etype_info,
    kinit_certificate, kinit_keytab, kinit_keytab_with, kinit_password, kinit_password_with,
    service_ticket_at,
};
use truenas_testkit::kdc::{REALM, Realm, Tools};

const CHILD: &str = "TRUENAS_KRB5_KDC_CHILD";
const FAST_CHILD: &str = "TRUENAS_KRB5_KDC_FAST_CHILD";
const SILENT_CHILD: &str = "TRUENAS_KRB5_KDC_SILENT_CHILD";
const UNWRITTEN_CHILD: &str = "TRUENAS_KRB5_KDC_UNWRITTEN_CHILD";
const FILE_LIMIT: u64 = 512;
const REQUIRE: &str = "TRUENAS_KRB5_REQUIRE_KDC";
const REQUIRE_PLUGINS: &str = "TRUENAS_KRB5_REQUIRE_PLUGINS";
const PKUSER: &str = "pkuser";
const SALTED: &str = "salted";
const SALTED_PW: &str = "the salted one's password";
const ENCTYPES: &str = "aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal";
const USER_PW: &str = "the user password";
const DERIVED_PW: &str = "the derived password";
const CHANGER_PW: &str = "the changer's password";
const CHANGED_PW: &str = "the changer's new one";
const PICKY_PW: &str = "the picky one's password";
const ROTATED_PW: &str = "the rotated one";
const PINNED_PW: &str = "the pinned one's password";
const BOSS_PW: &str = "the administrator's password";
const TARGET_PW: &str = "set by the administrator";
const ARMOURED_PW: &str = "the armoured one's password";
const ARMOURED_NEW_PW: &str = "the armoured one's new one";

const PICKY_MIN_LENGTH: usize = 12;
const SHORT_PW: &str = "short";
const _: () = assert!(SHORT_PW.len() < PICKY_MIN_LENGTH);

#[test]
fn kdc_initial_credentials() {
    if let Some(done) = std::env::var_os(UNWRITTEN_CHILD) {
        limit::file_size(FILE_LIMIT);
        let cache = Ccache::open(&std::env::var("KRB5CCNAME").unwrap()).unwrap();
        let err = cache.renew().unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_CC_IO), "{err}");
        std::fs::write(done, b"").unwrap();
        return;
    }
    if let Some(done) = std::env::var_os(FAST_CHILD) {
        fast_child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    if let Some(done) = std::env::var_os(SILENT_CHILD) {
        silent_child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        return truenas_testkit::skip!(REQUIRE, "the MIT KDC tools are not installed");
    };

    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path(), Some(ENCTYPES));
    let svc_keytab = realm.dir.join("svc.keytab");
    for query in [
        format!("addprinc -pw \"{USER_PW}\" +requires_preauth user"),
        format!("addprinc -pw \"{DERIVED_PW}\" derived"),
        "addprinc -randkey svc/nas.example.test".to_string(),
        "addprinc -pw x -expire yesterday expired".to_string(),
        "addprinc -pw x -allow_tix barred".to_string(),
        "addprinc -pw x -pwexpire yesterday stale".to_string(),
        "addpol -maxfailure 1 -lockoutduration 0 lockout".to_string(),
        "addprinc -pw x -policy lockout +requires_preauth locked".to_string(),
        format!("ktadd -k {} svc/nas.example.test", svc_keytab.display()),
        format!("addprinc -pw \"{CHANGER_PW}\" +requires_preauth changer"),
        format!("addprinc -pw \"{PINNED_PW}\" +requires_preauth pinned"),
        format!("addpol -minlength {PICKY_MIN_LENGTH} picky"),
        format!("addprinc -pw \"{PICKY_PW}\" -policy picky picky"),
        format!("addprinc -pw \"{BOSS_PW}\" boss/admin"),
        // RFC 3244.
        "modprinc +allow_tgs_req kadmin/changepw".to_string(),
        "addprinc -randkey target".to_string(),
        "addprinc -randkey +requires_preauth rotator".to_string(),
        format!("addprinc -pw \"{ARMOURED_PW}\" +requires_preauth armoured"),
        format!("ktadd -k {}/rotator.keytab rotator", realm.dir.display()),
        format!("addprinc -nokey +requires_preauth {PKUSER}"),
        format!("addprinc -e aes256-cts-hmac-sha1-96:norealm -pw \"{SALTED_PW}\" +requires_preauth {SALTED}"),
    ] {
        realm.kadmin(&query);
    }
    pki::issue(&realm.dir, REALM, PKUSER);
    let mut kdc_conf = std::fs::OpenOptions::new()
        .append(true)
        .open(&realm.kdc_conf)
        .unwrap();
    write!(
        kdc_conf,
        "[kdcdefaults]\n\tpkinit_identity = FILE:{dir}/kdc.pem,{dir}/kdc-key.pem\n\
         \tpkinit_anchors = FILE:{dir}/ca.pem\n",
        dir = realm.dir.display()
    )
    .unwrap();
    drop(kdc_conf);
    let _kdc = realm.start_kdc();
    let _kadmind = realm.start_kadmind();

    let kdc = realm.kdc();
    let shared = [
        ("TRUENAS_KRB5_TEST_SVC_KT", svc_keytab.as_os_str()),
        ("TRUENAS_KRB5_TEST_DIR", realm.dir.as_os_str()),
        ("TRUENAS_KRB5_TEST_KDC", OsStr::new(&kdc)),
    ];
    let done = realm.run_child("kdc_initial_credentials", CHILD, &shared);
    assert!(done.exists(), "the KDC child ran no test");

    let fast_conf = realm.dir.join("fast.conf");
    std::fs::write(
        &fast_conf,
        format!("[realms]\n\x20   {REALM} = {{\n\x20       disable_encrypted_timestamp = true\n\x20   }}\n"),
    )
    .unwrap();
    let fast = format!("{}:{}", realm.krb5_conf.display(), fast_conf.display());
    let fast = [&shared[..], &[("KRB5_CONFIG", OsStr::new(&fast))]].concat();
    let done = realm.run_child("kdc_initial_credentials", FAST_CHILD, &fast);
    assert!(done.exists(), "the KDC FAST child ran no test");

    let (silent_conf, silent) = realm.silent_conf();
    let silent = silent.to_string();
    let done = realm.run_child(
        "kdc_initial_credentials",
        SILENT_CHILD,
        &[
            ("KRB5_CONFIG", silent_conf.as_os_str()),
            ("TRUENAS_KRB5_TEST_KDC", OsStr::new(&kdc)),
            ("TRUENAS_KRB5_TEST_SILENT", OsStr::new(&silent)),
        ],
    );
    assert!(done.exists(), "the KDC silent child ran no test");
}

/// RFC 4120 §3.3 and `service_ticket_at`, under a configuration that names a port where nothing listens as
/// the realm's KDC.
fn silent_child() {
    let kdc = std::env::var("TRUENAS_KRB5_TEST_KDC").unwrap();
    let silent = std::env::var("TRUENAS_KRB5_TEST_SILENT").unwrap();
    truenas_testkit::check!("silent_kdc::service_ticket", || {
        let err = kinit_password("user", USER_PW, Some("MEMORY:silent")).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_KDC_UNREACH), "{err}");
        let at = InitOptions {
            kdc: Some(kdc.clone()),
            ..InitOptions::default()
        };
        kinit_password_with("user", USER_PW, Some("MEMORY:named"), &at).unwrap();
        let service = format!("svc/nas.example.test@{REALM}");
        let ticket = service_ticket_at(Some("MEMORY:named"), &service, &kdc).unwrap();
        assert_eq!(ticket.client.realm, REALM);
        assert_eq!(ticket.client.components, ["user"]);
        assert_eq!(ticket.server.realm, REALM);
        assert_eq!(ticket.server.components, ["svc", "nas.example.test"]);
        let held = service_ticket_at(Some("MEMORY:named"), &service, &silent).unwrap();
        assert_eq!(held.times, ticket.times);
    });
}

/// RFC 6113 §5.4.1.1 and §5.4.6.
fn fast_child() {
    let svc_kt = std::env::var("TRUENAS_KRB5_TEST_SVC_KT").unwrap();
    let dir = PathBuf::from(std::env::var("TRUENAS_KRB5_TEST_DIR").unwrap());
    let cache = |name: &str| format!("FILE:{}", dir.join(name).display());
    let armoured = |armor: Armor| InitOptions {
        armor: Some(armor),
        ..InitOptions::default()
    };
    truenas_testkit::check!("fast::unarmoured", || {
        let err = kinit_password("user", USER_PW, Some(&cache("cc-unarmoured"))).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_PREAUTH_FAILED), "{err}");
    });
    let armour = cache("cc-armour");
    kinit_keytab("svc/nas.example.test", Some(&svc_kt), Some(&armour)).unwrap();
    for (step, armor) in [
        ("fast::tried", Armor::Try(armour.clone())),
        ("fast::demanded", Armor::Demand(armour.clone())),
    ] {
        truenas_testkit::check!(step, || {
            let cc = kinit_password_with("user", USER_PW, Some(&cache(step)), &armoured(armor)).unwrap();
            let tgt = ticket_granting(&cc);
            assert_eq!(tgt.client.components, ["user"]);
            assert!(tgt.ticket_flags.contains(TicketFlags::PRE_AUTH));
        });
    }
    // `InitOptions::kdc`, under which the realm keeps the settings that the host's configuration gives it.
    let pinned = |armor: Option<Armor>| InitOptions {
        kdc: Some(std::env::var("TRUENAS_KRB5_TEST_KDC").unwrap()),
        armor,
        ..InitOptions::default()
    };
    truenas_testkit::check!("fast::pinned_unarmoured", || {
        let at = cache("cc-pinned-unarmoured");
        let err = kinit_password_with("user", USER_PW, Some(&at), &pinned(None)).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_PREAUTH_FAILED), "{err}");
    });
    truenas_testkit::check!("fast::pinned_armoured", || {
        let armor = Some(Armor::Demand(armour.clone()));
        let at = cache("cc-pinned-armoured");
        let cc = kinit_password_with("user", USER_PW, Some(&at), &pinned(armor)).unwrap();
        assert_eq!(ticket_granting(&cc).client.components, ["user"]);
    });
    truenas_testkit::check!("fast::renewed_armour", || {
        // RFC 4120 §3.3.3.
        let renewable = InitOptions {
            lifetime: Some(Duration::from_secs(600)),
            renewable: Some(Duration::from_secs(86_400)),
            ..InitOptions::default()
        };
        let armour = cache("cc-armour-renewed");
        let tgs = format!("krbtgt/{REALM}@{REALM}");
        kinit_keytab_with("svc/nas.example.test", Some(&svc_kt), Some(&armour), &renewable).unwrap();
        assert_eq!(
            raw::config(&armour, &tgs, "fast_avail").as_deref(),
            Some(&b"yes"[..])
        );
        Ccache::open(&armour).unwrap().renew().unwrap();
        assert_eq!(
            raw::config(&armour, &tgs, "fast_avail").as_deref(),
            Some(&b"yes"[..])
        );
        kinit_password_with(
            "user",
            USER_PW,
            Some(&cache("cc-renewed-armour")),
            &armoured(Armor::Demand(armour.clone())),
        )
        .unwrap();
    });
    truenas_testkit::check!("fast::password_change", || {
        change_password_with(
            "armoured",
            ARMOURED_PW,
            ARMOURED_NEW_PW,
            &armoured(Armor::Demand(armour.clone())),
        )
        .unwrap();
        kinit_password_with(
            "armoured",
            ARMOURED_NEW_PW,
            Some(&cache("cc-armoured")),
            &armoured(Armor::Demand(armour.clone())),
        )
        .unwrap();
    });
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
            ..InitOptions::default()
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
            ..InitOptions::default()
        };
        let cc_name = format!("FILE:{}", dir.join("cc-lifetime-long").display());
        let long = kinit_password_with("user", USER_PW, Some(&cc_name), &two_days).unwrap();
        let times = ticket_granting(&long).times;
        assert_eq!(times.endtime - times.authtime, 86_400);
    });

    truenas_testkit::check!("forwardable", || {
        // RFC 4120 §2.6.
        for forwardable in [true, false] {
            let options = InitOptions {
                forwardable: Some(forwardable),
                ..InitOptions::default()
            };
            let cc_name = format!(
                "FILE:{}",
                dir.join(format!("cc-forwardable-{forwardable}")).display()
            );
            let cache = kinit_password_with("user", USER_PW, Some(&cc_name), &options).unwrap();
            let flags = ticket_granting(&cache).ticket_flags;
            assert_eq!(flags.contains(TicketFlags::FORWARDABLE), forwardable, "{flags:?}");
        }
    });

    truenas_testkit::check!("renewal", || {
        // RFC 4120 §2.3 and §3.3.3.
        let options = InitOptions {
            lifetime: Some(Duration::from_secs(600)),
            renewable: Some(Duration::from_secs(2 * 86_400)),
            ..InitOptions::default()
        };
        let cc_name = format!("FILE:{}", dir.join("cc-renewable").display());
        let before = now();
        let cache = kinit_password_with("user", USER_PW, Some(&cc_name), &options).unwrap();
        let first = ticket_granting(&cache);
        assert!(
            first.ticket_flags.contains(TicketFlags::RENEWABLE),
            "{:?}",
            first.ticket_flags
        );
        let till = first.times.renew_till;
        assert!(
            (before + 2 * 86_400..=now() + 2 * 86_400).contains(&till),
            "{till}"
        );
        std::thread::sleep(Duration::from_secs(1));
        cache.renew().unwrap();
        let renewed = ticket_granting(&cache);
        assert!(
            renewed.times.starttime > first.times.starttime,
            "{:?}",
            renewed.times
        );
        assert!(renewed.times.endtime > first.times.endtime, "{:?}", renewed.times);
        assert_eq!(
            (renewed.times.authtime, renewed.times.renew_till),
            (first.times.authtime, till)
        );
        assert!(renewed.ticket_flags.contains(TicketFlags::RENEWABLE));
        assert_eq!(cache.principal().unwrap().components, ["user"]);
        let cc_name = format!("FILE:{}", dir.join("cc-not-renewable").display());
        let plain = kinit_password("user", USER_PW, Some(&cc_name)).unwrap();
        let held = ticket_granting(&plain);
        assert!(!held.ticket_flags.contains(TicketFlags::RENEWABLE));
        let err = plain.renew().unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_BADOPTION), "{err}");
        assert_eq!(ticket_granting(&plain).times, held.times);
    });

    truenas_testkit::check!("renewal_that_cannot_be_written", || {
        // RFC 4120 §3.3.3.
        let options = InitOptions {
            lifetime: Some(Duration::from_secs(600)),
            renewable: Some(Duration::from_secs(86_400)),
            ..InitOptions::default()
        };
        let cc_name = format!("FILE:{}", dir.join("cc-unwritten").display());
        let cache = kinit_password_with("user", USER_PW, Some(&cc_name), &options).unwrap();
        let held = ticket_granting(&cache);
        assert!(std::fs::metadata(dir.join("cc-unwritten")).unwrap().len() > FILE_LIMIT);
        let done = dir.join("unwritten-done");
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--test-threads=1",
                "--nocapture",
                "--exact",
                "kdc_initial_credentials",
            ])
            .env(UNWRITTEN_CHILD, &done)
            .env("KRB5CCNAME", &cc_name)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(done.exists(), "the renewing child ran no test");
        assert_eq!(ticket_granting(&cache).times, held.times);
        assert_eq!(cache.principal().unwrap().components, ["user"]);
    });

    if plugin("preauth", "pkinit") {
        truenas_testkit::check!("pkinit", || pkinit(&dir));
    } else {
        truenas_testkit::ignored!("pkinit", "the PKINIT plugin of libkrb5 is not installed");
    }
    if plugin("tls", "k5tls") {
        let kdc = std::env::var("TRUENAS_KRB5_TEST_KDC").unwrap();
        truenas_testkit::check!("kdc_proxy", || kdc_proxy(&dir, &kdc));
    } else {
        truenas_testkit::ignored!("kdc_proxy", "the TLS plugin of libkrb5 is not installed");
    }

    truenas_testkit::check!("etype_info", || {
        // RFC 4120 §5.2.7.5, and the default salt of RFC 4120 §4, the realm and then the name.
        let user = etype_info("user", &InitOptions::default()).unwrap();
        assert_eq!(
            (user.enctype, user.salt.as_slice(), user.params.as_slice()),
            (18, &b"EXAMPLE.TESTuser"[..], &b""[..])
        );
        let salted = etype_info(SALTED, &InitOptions::default()).unwrap();
        assert_eq!((salted.enctype, salted.salt.as_slice()), (18, SALTED.as_bytes()));
        let kt = Keytab::from_bytes(&[]).unwrap();
        let spec = KeySpec::Salted {
            password: SALTED_PW,
            salt: &salted.salt,
            iterations: None,
        };
        kt.add_entry(
            &format!("{SALTED}@{REALM}"),
            EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
            1,
            spec,
        )
        .unwrap();
        kinit_keytab(SALTED, Some(&kt.name().unwrap()), Some("MEMORY:salted")).unwrap();
        let err = etype_info("ghost", &InitOptions::default()).unwrap_err();
        assert_eq!(
            err.kind(),
            Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN),
            "{err}"
        );
    });

    truenas_testkit::check!("refusals", || {
        let err = kinit_password("user", "wrong", None).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_PREAUTH_FAILED));

        let err = kinit_password("ghost", USER_PW, None).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN));

        let err = kinit_password("stale", "x", None).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_KEY_EXP));
    });

    truenas_testkit::check!("named_kdc", || {
        let at = |kdc: String| {
            let options = InitOptions {
                kdc: Some(kdc),
                ..InitOptions::default()
            };
            kinit_password_with("user", USER_PW, Some("MEMORY:named"), &options)
        };
        at(std::env::var("TRUENAS_KRB5_TEST_KDC").unwrap()).expect("a ticket from the KDC named");
        let silent = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let err = at(silent.to_string()).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_KDC_UNREACH));
    });

    // RFC 3244: the password server of a KDC named is that KDC's host at the password service's own port.
    truenas_testkit::check!("named_password_server", || {
        let kdc = std::env::var("TRUENAS_KRB5_TEST_KDC").unwrap();
        let err = change_password_at("pinned", PINNED_PW, "a password that never lands", &kdc).unwrap_err();
        assert!(matches!(err, PasswordError::Krb5(_)), "{err:?}");
        kinit_password("pinned", PINNED_PW, Some("MEMORY:pinned")).expect("the password as it was");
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

fn plugin(interface: &str, module: &str) -> bool {
    let file = Path::new("krb5/plugins")
        .join(interface)
        .join(format!("{module}.so"));
    let found = std::fs::read_dir("/usr/lib")
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| entry.path().join(&file).exists())
        || Path::new("/usr/lib").join(&file).exists();
    if !found && std::env::var_os(REQUIRE_PLUGINS).is_some_and(|v| v == "1") {
        panic!("{REQUIRE_PLUGINS} is set but the {module} plugin of libkrb5 is not installed");
    }
    found
}

/// RFC 4556 and [MS-PKCA] 3.1.5.1.
fn pkinit(dir: &Path) {
    let pki = pki::read(dir);
    let certificate = Certificate {
        identity: pki.client.clone(),
        anchors: vec![format!("FILE:{}", pki.ca.display())],
    };
    let cc_name = format!("FILE:{}", dir.join("cc-pkinit").display());
    let cache = kinit_certificate(PKUSER, &certificate, Some(&cc_name), &InitOptions::default()).unwrap();
    assert_eq!(cache.principal().unwrap().components, [PKUSER]);
    let flags = ticket_granting(&cache).ticket_flags;
    assert!(
        flags.contains(TicketFlags::INITIAL | TicketFlags::PRE_AUTH),
        "{flags:?}"
    );
    let distrusting = Certificate {
        anchors: vec![format!("FILE:{}", pki.stranger.display())],
        ..certificate
    };
    let refused = kinit_certificate(
        PKUSER,
        &distrusting,
        Some("MEMORY:pkinit"),
        &InitOptions::default(),
    );
    assert!(refused.is_err(), "a KDC whose certificate no anchor issued");
}

/// [MS-KKDCP] 3.1 and 3.2.5.
fn kdc_proxy(dir: &Path, kdc: &str) {
    let pki = pki::read(dir);
    let proxy = pki::proxy(&pki, kdc.parse().unwrap());
    let through = InitOptions {
        kdc: Some(format!("https://127.0.0.1:{}/KdcProxy", proxy.port)),
        proxy_ca: Some(pki.ca.clone()),
        ..InitOptions::default()
    };
    let cc_name = format!("FILE:{}", dir.join("cc-proxied").display());
    let cache = kinit_password_with("user", USER_PW, Some(&cc_name), &through).unwrap();
    assert_eq!(cache.principal().unwrap().components, ["user"]);
    let realms = proxy.realms.lock().unwrap().clone();
    assert!(
        !realms.is_empty() && realms.iter().all(|realm| realm == REALM),
        "{realms:?}"
    );
    let untrusted = InitOptions {
        proxy_ca: Some(pki.stranger.clone()),
        ..through
    };
    let refused = kinit_password_with("user", USER_PW, Some("MEMORY:proxied"), &untrusted);
    assert!(
        refused.is_err(),
        "a proxy whose certificate the anchor did not issue"
    );
    assert_eq!(proxy.realms.lock().unwrap().len(), realms.len());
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

mod limit {
    #![allow(unsafe_code)]

    pub fn file_size(bytes: u64) {
        let limit = libc::rlimit {
            rlim_cur: bytes,
            rlim_max: bytes,
        };
        // SAFETY: SIGXFSZ is given the default ignore disposition, and the
        // limit is a valid structure that the call only reads.
        unsafe {
            assert_ne!(libc::signal(libc::SIGXFSZ, libc::SIG_IGN), libc::SIG_ERR);
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
    }
}
