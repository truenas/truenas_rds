// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use truenas_ad::client::{Directory, MachinePassword};
use truenas_ad::computer::{Computer, ComputerAccount};
use truenas_ad::control;
use truenas_dns::client::Resolver;
use truenas_krb5::{
    EncType, ErrCode, InitOptions, KeySpec, Keytab, change_password_keytab_at, kinit_keytab_with,
};
use truenas_ldap::client::{Ldap, Loop, Query, Url};
use truenas_ldap::{Attribute, Modification, Scope};
use truenas_testkit::event_loop::wait;

pub struct Dc<'a> {
    pub server: &'a str,
    pub domain: &'a str,
    pub realm: &'a str,
    pub base: &'a str,
}

pub enum Rotation {
    AsTheMachine,
    ByAnAdministrator,
}

const ENCTYPES: [EncType; 2] = [
    EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
    EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
];

pub fn bind(lp: &mut Loop, dc: &Dc<'_>, ccache: Option<&str>) -> Directory {
    let url: Url = format!("ldap://{}", dc.server).parse().unwrap();
    let resolver = Resolver::system().unwrap();
    let ldap: truenas_ldap::Result<Ldap> = wait(lp, |lp, done| {
        Ldap::connect(lp, &resolver, &url, None, done);
    });
    let ldap = ldap.unwrap();
    let bound: truenas_ldap::Result<()> = wait(lp, |lp, done| ldap.bind_gssapi(lp, ccache, done));
    bound.unwrap();
    Directory::new(ldap, dc.base)
}

fn salted<'a>(password: &'a MachinePassword, salt: &'a str) -> KeySpec<'a> {
    KeySpec::Salted {
        password: password.as_str(),
        salt: salt.as_bytes(),
        iterations: None,
    }
}

pub fn sweep(lp: &mut Loop, directory: &Directory, prefix: &str) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let hour_ago = truenas_testkit::live::generalized_time(i64::try_from(now).unwrap() - 3600);
    let filter = format!("(&(objectClass=computer)(sAMAccountName={prefix}*))");
    let query = Query {
        attributes: &["sAMAccountName", "whenCreated"],
        ..Query::new(directory.base(), Scope::Subtree, &filter)
    };
    let found: truenas_ldap::Result<truenas_ldap::client::Found> =
        wait(lp, |lp, done| directory.ldap().search(lp, &query, done));
    for entry in found.unwrap().entries {
        let name = entry.first("sAMAccountName").unwrap_or_default();
        let created = entry.first("whenCreated").unwrap_or_default();
        let run = name.strip_suffix('$').unwrap_or(name);
        if truenas_testkit::live::is_run(run, prefix)
            && created.get(..14).is_some_and(|at| at < hour_ago.as_str())
        {
            let left: truenas_ad::Result<()> = wait(lp, |lp, done| directory.leave(lp, &entry.dn, done));
            left.unwrap();
        }
    }
}

/// [MS-ADTS] 3.1.1.3.1.5.1 and 6.1.1.4, and [MS-KILE] 3.1.1.2. The computer's DNS name is not its NetBIOS name,
/// [MS-ADTS] 3.1.1.5.3.1.1.2, and the account holds an entry of its own when it leaves, [MS-ADTS]
/// 3.1.1.3.4.1.15. The default cache holds the administrator's ticket.
pub fn join(lp: &mut Loop, dc: &Dc<'_>, member: &str, rotation: Rotation) {
    let directory = bind(lp, dc, None);
    let container: truenas_ad::Result<String> = wait(lp, |lp, done| directory.computers_container(lp, done));
    let container = container.unwrap();
    assert!(
        container.eq_ignore_ascii_case(&format!("CN=Computers,{}", dc.base)),
        "{container}"
    );
    let mut computer = Computer::new(member, dc.domain, &container).unwrap();
    computer.upn = true;
    computer.os = Some(("TrueNAS".into(), "26.04".into()));
    computer
        .set_dns_host_name(&format!("{}-host.{}", member.to_ascii_lowercase(), dc.domain))
        .unwrap();
    let absent: truenas_ad::Result<Option<ComputerAccount>> =
        wait(lp, |lp, done| directory.computer(lp, &computer, done));
    assert_eq!(absent.unwrap(), None, "{member} is there already");

    let password = MachinePassword::new().unwrap();
    let joined: truenas_ad::Result<ComputerAccount> = wait(lp, |lp, done| {
        directory.join(lp, &computer, password.as_str(), done)
    });
    let joined = joined.unwrap();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        joined_account(lp, dc, &directory, &computer, &joined, &password, rotation)
    }));
    let child = format!("CN=held,{}", joined.dn);
    let text = |name: &str, value: &str| Attribute {
        name: name.to_owned(),
        values: vec![value.as_bytes().to_vec()],
    };
    let held: truenas_ldap::Result<()> = wait(lp, |lp, done| {
        let attributes = [text("objectClass", "serviceConnectionPoint"), text("cn", "held")];
        directory.ldap().add(lp, &child, &attributes, done);
    });
    let left: truenas_ad::Result<()> = wait(lp, |lp, done| directory.leave(lp, &joined.dn, done));
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    held.unwrap();
    left.unwrap();
    let gone: truenas_ad::Result<Option<ComputerAccount>> =
        wait(lp, |lp, done| directory.computer(lp, &computer, done));
    assert_eq!(gone.unwrap(), None);
}

fn joined_account(
    lp: &mut Loop,
    dc: &Dc<'_>,
    directory: &Directory,
    computer: &Computer,
    joined: &ComputerAccount,
    password: &MachinePassword,
    rotation: Rotation,
) {
    assert_eq!(joined.account, computer.account());
    assert!(joined.control & control::WORKSTATION_TRUST_ACCOUNT != 0 && joined.enabled());
    assert_eq!(joined.dns_host_name, Some(computer.dns_host_name()));
    let mut spns = joined.spns.clone();
    let mut wanted = computer.spns();
    spns.sort();
    wanted.sort();
    assert_eq!(spns, wanted);
    assert_eq!(joined.user_principal_name, Some(computer.user_principal_name()));
    assert_eq!(joined.os.as_deref(), Some("TrueNAS"));

    let dir = tempfile::tempdir().unwrap();
    let keytab = format!("FILE:{}", dir.path().join("krb5.keytab").display());
    let kt = Keytab::open(&keytab).unwrap();
    let principals = computer.principals();
    let principals: Vec<&str> = principals.iter().map(String::as_str).collect();
    let salt = computer.salt();
    kt.rotate(&principals, &ENCTYPES, joined.kvno, salted(password, &salt))
        .unwrap();
    let at_dc = InitOptions {
        kdc: Some(dc.server.to_owned()),
        ..InitOptions::default()
    };
    let account = format!("{}@{}", computer.account(), dc.realm);
    let upn = computer.user_principal_name();
    for principal in [&account, &upn] {
        kinit_keytab_with(principal, Some(&keytab), Some("MEMORY:machine"), &at_dc)
            .unwrap_or_else(|err| panic!("{principal}: {err}"));
    }

    // [MS-KILE] 2.2.7: the machine sets its own enctypes once it holds its keys.
    kinit_keytab_with(&account, Some(&keytab), Some("MEMORY:enctypes"), &at_dc).unwrap();
    let machine = bind(lp, dc, Some("MEMORY:enctypes"));
    let set: truenas_ad::Result<()> = wait(lp, |lp, done| {
        machine.set_enctypes(lp, &joined.dn, computer, done)
    });
    set.unwrap();
    let read: truenas_ad::Result<ComputerAccount> =
        wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
    assert_eq!(read.unwrap().enctypes, Some(computer.enctypes));

    let nfs = vec![format!("nfs/{}", computer.dns_host_name())];
    let spns_of = |lp: &mut Loop| {
        let read: truenas_ad::Result<ComputerAccount> =
            wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
        read.unwrap().spns
    };
    let added: truenas_ad::Result<()> = wait(lp, |lp, done| directory.add_spns(lp, &joined.dn, &nfs, done));
    added.unwrap();
    assert!(spns_of(lp).contains(&nfs[0]));
    let removed: truenas_ad::Result<()> =
        wait(lp, |lp, done| directory.remove_spns(lp, &joined.dn, &nfs, done));
    removed.unwrap();
    assert!(!spns_of(lp).contains(&nfs[0]));

    let next = MachinePassword::new().unwrap();
    let changed: truenas_ad::Result<()> = match rotation {
        Rotation::AsTheMachine => {
            kinit_keytab_with(&account, Some(&keytab), Some("MEMORY:machine"), &at_dc).unwrap();
            let machine = bind(lp, dc, Some("MEMORY:machine"));
            wait(lp, |lp, done| {
                machine.change_password(lp, &joined.dn, password.as_str(), next.as_str(), done)
            })
        }
        Rotation::ByAnAdministrator => wait(lp, |lp, done| {
            directory.reset_password(lp, &joined.dn, next.as_str(), done)
        }),
    };
    changed.unwrap();
    let rotated: truenas_ad::Result<ComputerAccount> =
        wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
    let rotated = rotated.unwrap();
    assert_eq!(rotated.kvno, joined.kvno + 1);
    kt.rotate(&principals, &ENCTYPES, rotated.kvno, salted(&next, &salt))
        .unwrap();
    let mut versions: Vec<u32> = kt.entries().unwrap().map(|entry| entry.unwrap().vno).collect();
    versions.sort_unstable();
    versions.dedup();
    assert_eq!(versions, [joined.kvno, rotated.kvno]);
    kinit_keytab_with(&account, Some(&keytab), Some("MEMORY:rotated"), &at_dc).unwrap();

    // RFC 3244: a change through the password service of the DC named lands on that DC.
    let third = MachinePassword::new().unwrap();
    change_password_keytab_at(&account, Some(&keytab), third.as_str(), dc.server).unwrap();
    let pinned: truenas_ad::Result<ComputerAccount> =
        wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
    let pinned = pinned.unwrap();
    assert_eq!(pinned.kvno, rotated.kvno + 1);
    kt.rotate(&principals, &ENCTYPES, pinned.kvno, salted(&third, &salt))
        .unwrap();
    kinit_keytab_with(&account, Some(&keytab), Some("MEMORY:pinned"), &at_dc).unwrap();

    let stale = format!("FILE:{}", dir.path().join("stale.keytab").display());
    Keytab::open(&stale)
        .unwrap()
        .rotate(&[&account], &ENCTYPES, joined.kvno, salted(password, &salt))
        .unwrap();
    let err = kinit_keytab_with(&account, Some(&stale), Some("MEMORY:stale"), &at_dc).unwrap_err();
    assert!(err.kind().is_some(), "{err}");

    let disabled: truenas_ad::Result<()> = wait(lp, |lp, done| directory.disable(lp, &rotated, done));
    disabled.unwrap();
    let read: truenas_ad::Result<ComputerAccount> =
        wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
    assert!(!read.unwrap().enabled());
    let err = kinit_keytab_with(&account, Some(&keytab), Some("MEMORY:disabled"), &at_dc).unwrap_err();
    assert_eq!(err.kind(), Some(ErrCode::KRB5KDC_ERR_CLIENT_REVOKED), "{err}");

    // [MS-ADTS] 2.2.16: a rejoin enables the account and keeps what an administrator set on it.
    let disabled: truenas_ad::Result<ComputerAccount> =
        wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
    let disabled = disabled.unwrap();
    let delegating = disabled.control | control::TRUSTED_TO_AUTH_FOR_DELEGATION;
    let set: truenas_ldap::Result<()> = wait(lp, |lp, done| {
        let change = Modification::Replace(Attribute {
            name: "userAccountControl".to_owned(),
            values: vec![delegating.to_string().into_bytes()],
        });
        directory.ldap().modify(lp, &joined.dn, &[change], done);
    });
    set.unwrap();
    let delegating: truenas_ad::Result<ComputerAccount> =
        wait(lp, |lp, done| directory.computer_at(lp, &joined.dn, done));
    let delegating = delegating.unwrap();
    let again = MachinePassword::new().unwrap();
    let rejoined: truenas_ad::Result<ComputerAccount> = wait(lp, |lp, done| {
        directory.rejoin(lp, &delegating, computer, again.as_str(), done)
    });
    let rejoined = rejoined.unwrap();
    assert!(rejoined.enabled());
    assert_eq!(
        rejoined.control & (control::TRUSTED_TO_AUTH_FOR_DELEGATION | control::WORKSTATION_TRUST_ACCOUNT),
        control::TRUSTED_TO_AUTH_FOR_DELEGATION | control::WORKSTATION_TRUST_ACCOUNT
    );
    kt.rotate(&principals, &ENCTYPES, rejoined.kvno, salted(&again, &salt))
        .unwrap();
    kinit_keytab_with(&account, Some(&keytab), Some("MEMORY:rejoined"), &at_dc).unwrap();
}
