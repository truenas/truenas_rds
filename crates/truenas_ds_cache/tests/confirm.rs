// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! `Confirm` asks the KDC of a FreeIPA domain about the domain's users by S4U2Self, here against a KDC of MIT
//! Kerberos of the suite's own. It needs the MIT KDC tools, and `TRUENAS_DS_REQUIRE_KDC=1` turns their
//! absence into a failure.

use truenas_ds_cache::config::Config;
use truenas_ds_cache::{Confirm, Confirmed, Error, Identity, User};
use truenas_testkit::kdc::{REALM, Realm, Tools};

const CHILD: &str = "TRUENAS_DS_CACHE_CONFIRM_CHILD";
const KEYTAB: &str = "TRUENAS_DS_CACHE_CONFIRM_KEYTAB";
const REQUIRE: &str = "TRUENAS_DS_REQUIRE_KDC";
const SERVICE: &str = "host/nas.example.test";

/// RFC 4120 §7.5.9: the KDC refuses a ticket in the name of a principal that may have no tickets,
/// `KDC_ERR_CLIENT_REVOKED`, of one that has expired, `KDC_ERR_NAME_EXP`, and of one that it does not hold,
/// `KDC_ERR_C_PRINCIPAL_UNKNOWN`, and `Confirm` counts each as a refusal of the account. [`User::principal`]:
/// `Confirm` asks about a user's principal where the cache keeps one, so a user whom an ID view renames is
/// confirmed.
#[test]
fn confirm() {
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        return truenas_testkit::skip!(REQUIRE, "the MIT KDC tools are not installed");
    };
    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path(), None);
    let keytab = realm.dir.join("nas.keytab");
    for query in [
        format!("addprinc -randkey {SERVICE}"),
        format!("ktadd -k {} {SERVICE}", keytab.display()),
        "addprinc -pw x alice".to_owned(),
        "addprinc -pw x jdoe".to_owned(),
        "addprinc -pw x -allow_tix disabled".to_owned(),
        "addprinc -pw x -expire yesterday expired".to_owned(),
    ] {
        realm.kadmin(&query);
    }
    let _kdc = realm.start_kdc();
    let done = realm.run_child("confirm", CHILD, &[(KEYTAB, keytab.as_os_str())]);
    assert!(done.exists(), "the child ran no test");
}

fn user(domain: &str, name: &str) -> User {
    User {
        domain: domain.to_owned(),
        name: name.to_owned(),
        uid: 1000,
        gid: 1000,
        gecos: String::new(),
        home: format!("/home/{name}"),
        shell: "/bin/sh".to_owned(),
        display_name: None,
        principal: None,
        identity: Identity::Ipa {
            unique_id: None,
            sid: None,
        },
    }
}

fn child() {
    let keytab = std::env::var(KEYTAB).unwrap();
    let config = Config::parse(&format!(
        "[cache]\npath = /nonexistent\n\
         [domain example.test]\nkind = ipa\nrealm = {REALM}\nkeytab = {keytab}\nprincipal = {SERVICE}\n\
         [domain ldap.example]\nkind = ldap\nuris = ldap://ldap.example\n"
    ))
    .unwrap();
    let mut confirm = Confirm::new(&config);
    assert_eq!(
        confirm.check(&user("example.test", "alice")).unwrap(),
        Confirmed::Usable
    );
    let renamed = User {
        principal: Some(format!("jdoe@{REALM}")),
        ..user("example.test", "renamed")
    };
    assert_eq!(confirm.check(&renamed).unwrap(), Confirmed::Usable);
    for refused in ["disabled", "expired", "ghost"] {
        assert_eq!(
            confirm.check(&user("example.test", refused)).unwrap(),
            Confirmed::Refused,
            "{refused}"
        );
    }
    assert!(matches!(
        confirm.check(&user("ldap.example", "alice")),
        Err(Error::Unsupported(_))
    ));
}
