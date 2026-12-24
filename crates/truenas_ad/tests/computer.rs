// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer's account, from [MS-ADTS] and [MS-KILE].

use truenas_ad::computer::{
    COMPUTERS_CONTAINER, Computer, ComputerAccount, container, enctypes, password_change, password_reset,
    spns_added, spns_removed, unicode_pwd, user_salt, well_known,
};
use truenas_ad::{Error, control};
use truenas_ldap::{Attribute, Entry, Modification};

const CONTAINER: &str = "CN=Computers,DC=ad,DC=test";

fn nas1() -> Computer {
    Computer::new("nas1", "AD.test", CONTAINER).unwrap()
}

fn attribute(name: &str, values: &[&str]) -> Attribute {
    Attribute {
        name: name.into(),
        values: values.iter().map(|value| value.as_bytes().to_vec()).collect(),
    }
}

/// [MS-KILE] 3.1.1.2.
#[test]
fn the_salt_of_a_computer() {
    assert_eq!(nas1().salt(), "AD.TESThostnas1.ad.test");
}

/// [MS-ADTS] 3.1.1.3.1.5.1, whose example encodes `new`.
#[test]
fn a_password_as_unicode_pwd() {
    let encoded = unicode_pwd("new");
    assert_eq!(encoded.name, "unicodePwd");
    assert_eq!(
        encoded.values,
        [vec![0x22, 0x00, 0x6e, 0x00, 0x65, 0x00, 0x77, 0x00, 0x22, 0x00]]
    );
}

/// [MS-ADTS] 6.1.1.4 and 3.1.1.3.1.2.4.
#[test]
fn the_computers_container() {
    assert_eq!(
        well_known(COMPUTERS_CONTAINER, "DC=ad,DC=test"),
        "<WKGUID=AA312825768811D1ADED00C04FD8D5CD,DC=ad,DC=test>"
    );
}

/// [MS-KILE] 2.2.7, whose diagram numbers the bits from the most significant, A at 31 to L at 24.
#[test]
fn enctype_bits() {
    assert_eq!(enctypes::DES_CBC_CRC, 1 << (31 - 31));
    assert_eq!(enctypes::DES_CBC_MD5, 1 << (31 - 30));
    assert_eq!(enctypes::RC4_HMAC, 1 << (31 - 29));
    assert_eq!(enctypes::AES128_CTS_HMAC_SHA1_96, 1 << (31 - 28));
    assert_eq!(enctypes::AES256_CTS_HMAC_SHA1_96, 1 << (31 - 27));
    assert_eq!(enctypes::AES256_CTS_HMAC_SHA1_96_SK, 1 << (31 - 26));
    assert_eq!(enctypes::AES128_CTS_HMAC_SHA256_128, 1 << (31 - 25));
    assert_eq!(enctypes::AES256_CTS_HMAC_SHA384_192, 1 << (31 - 24));
}

/// [MS-ADTS] 2.2.16 and [MS-ADA1], [MS-ADA2] and [MS-ADA3]. The entry that creates the account carries the
/// six attributes alone that [MS-ADTS] 3.1.1.5.2.2 lets a quota of machine accounts create. The settings
/// carry the user principal name and the operating system, and the enctypes of [MS-KILE] 2.2.7 are a change
/// of their own.
#[test]
fn the_entry_of_a_computer() {
    let mut computer = nas1();
    computer.upn = true;
    computer.os = Some(("TrueNAS".into(), "26.04".into()));
    assert_eq!(computer.account(), "NAS1$");
    assert_eq!(computer.dn(), "CN=NAS1,CN=Computers,DC=ad,DC=test");
    assert_eq!(computer.dns_host_name(), "nas1.ad.test");
    assert_eq!(
        computer.filter(),
        "(&(objectClass=computer)(sAMAccountName=NAS1$))"
    );
    let entry = computer.entry("new");
    assert_eq!(
        entry,
        [
            attribute("objectClass", &["computer"]),
            attribute("sAMAccountName", &["NAS1$"]),
            attribute("userAccountControl", &["4096"]),
            attribute("dNSHostName", &["nas1.ad.test"]),
            attribute(
                "servicePrincipalName",
                &[
                    "HOST/NAS1",
                    "HOST/nas1.ad.test",
                    "RestrictedKrbHost/NAS1",
                    "RestrictedKrbHost/nas1.ad.test",
                ]
            ),
            unicode_pwd("new"),
        ]
    );
    assert_eq!(
        computer.settings(),
        [
            Modification::Replace(attribute("userPrincipalName", &["host/nas1.ad.test@AD.TEST"])),
            Modification::Replace(attribute("operatingSystem", &["TrueNAS"])),
            Modification::Replace(attribute("operatingSystemVersion", &["26.04"])),
        ]
    );
    assert_eq!(nas1().settings(), []);
    assert_eq!(
        nas1().enctypes_change(),
        [Modification::Replace(attribute(
            "msDS-SupportedEncryptionTypes",
            &["24"]
        ))]
    );
    assert_eq!(
        computer.principals(),
        ["NAS1$@AD.TEST", "host/nas1@AD.TEST", "host/nas1.ad.test@AD.TEST"]
    );
}

/// [MS-ADTS] 3.1.1.5.3.1.1.2 and [MS-KILE] 3.1.1.2: a host whose DNS name is not its NetBIOS name holds that
/// DNS name, its SPNs and its user principal name follow it, and its salt stays that of its account name.
#[test]
fn a_dns_name_of_its_own() {
    let mut computer = nas1();
    computer.upn = true;
    computer.set_dns_host_name("TrueNAS-Prod-01.AD.test").unwrap();
    assert_eq!(computer.dns_host_name(), "truenas-prod-01.ad.test");
    assert_eq!(
        computer.spns(),
        [
            "HOST/NAS1",
            "HOST/truenas-prod-01.ad.test",
            "RestrictedKrbHost/NAS1",
            "RestrictedKrbHost/truenas-prod-01.ad.test",
        ]
    );
    assert_eq!(
        computer.user_principal_name(),
        "host/truenas-prod-01.ad.test@AD.TEST"
    );
    assert_eq!(
        computer.principals(),
        [
            "NAS1$@AD.TEST",
            "host/nas1@AD.TEST",
            "host/truenas-prod-01.ad.test@AD.TEST"
        ]
    );
    assert_eq!(computer.salt(), "AD.TESThostnas1.ad.test");
    assert!(matches!(
        computer.set_dns_host_name("a..test"),
        Err(Error::Invalid(_))
    ));
    assert_eq!(computer.dns_host_name(), "truenas-prod-01.ad.test");
}

const OWN_SPNS: [&str; 4] = [
    "HOST/NAS1",
    "HOST/nas1.ad.test",
    "RestrictedKrbHost/NAS1",
    "RestrictedKrbHost/nas1.ad.test",
];

fn held(control: u32, spns: &[&str]) -> ComputerAccount {
    ComputerAccount {
        dn: "CN=NAS1,CN=Computers,DC=ad,DC=test".into(),
        account: "NAS1$".into(),
        control,
        dns_host_name: Some("nas1.ad.test".into()),
        spns: spns.iter().map(|spn| spn.to_string()).collect(),
        additional_dns_host_names: vec!["files.ad.test".into()],
        user_principal_name: None,
        enctypes: Some(24),
        kvno: 2,
        os: None,
        os_version: None,
    }
}

/// [MS-ADTS] 2.2.16: a rejoin enables the account and makes it a member computer's, and leaves every other
/// bit of `userAccountControl` as it was, its delegation among them. The user principal name, the operating
/// system and the enctypes of [MS-KILE] 2.2.7 are not in the changes that set the password.
#[test]
fn a_rejoin_keeps_the_accounts_other_bits() {
    let control = control::ACCOUNT_DISABLE
        | control::NORMAL_ACCOUNT
        | control::DONT_EXPIRE_PASSWORD
        | control::NOT_DELEGATED
        | control::TRUSTED_TO_AUTH_FOR_DELEGATION;
    let mut computer = nas1();
    computer.upn = true;
    computer.os = Some(("TrueNAS".into(), "26.04".into()));
    let changes = computer.changes(&held(control, &OWN_SPNS), "new");
    assert_eq!(
        changes,
        [
            Modification::Replace(attribute("userAccountControl", &["17895424"])),
            Modification::Replace(attribute("dNSHostName", &["nas1.ad.test"])),
            Modification::Replace(attribute("servicePrincipalName", &OWN_SPNS)),
            Modification::Replace(unicode_pwd("new")),
        ]
    );
    let delegating = nas1().changes(
        &held(
            control::WORKSTATION_TRUST_ACCOUNT | control::TRUSTED_FOR_DELEGATION,
            &OWN_SPNS,
        ),
        "new",
    );
    assert_eq!(
        delegating[0],
        Modification::Replace(attribute("userAccountControl", &["528384"]))
    );
}

/// RFC 4511 §4.6, whose replace leaves only the values that it lists: a rejoin's service principal names are
/// the account's and then those of the computer's that it lacks, a name compared whatever its case, since no
/// two values of an attribute may be equivalent, §4.1.7. `msDS-AdditionalDnsHostName`, [MS-ADTS]
/// 3.1.1.5.3.1.1.3, is replaced only for a computer with aliases.
#[test]
fn a_rejoin_keeps_the_accounts_service_names() {
    let account = held(
        control::WORKSTATION_TRUST_ACCOUNT,
        &["host/NAS1.AD.TEST", "nfs/nas1.ad.test", "HTTP/www.example.com"],
    );
    let kept = ["host/NAS1.AD.TEST", "nfs/nas1.ad.test", "HTTP/www.example.com"];
    let added = [
        "HOST/NAS1",
        "RestrictedKrbHost/NAS1",
        "RestrictedKrbHost/nas1.ad.test",
    ];
    assert_eq!(
        nas1().changes(&account, "new"),
        [
            Modification::Replace(attribute("userAccountControl", &["4096"])),
            Modification::Replace(attribute("dNSHostName", &["nas1.ad.test"])),
            Modification::Replace(attribute(
                "servicePrincipalName",
                &[&kept[..], &added[..]].concat()
            )),
            Modification::Replace(unicode_pwd("new")),
        ]
    );
    let mut aliased = nas1();
    aliased.set_aliases(&["backup"]).unwrap();
    let alias = [
        "HOST/BACKUP",
        "HOST/backup.ad.test",
        "RestrictedKrbHost/BACKUP",
        "RestrictedKrbHost/backup.ad.test",
    ];
    let changes = aliased.changes(&account, "new");
    assert_eq!(
        changes[2..4],
        [
            Modification::Replace(attribute("msDS-AdditionalDnsHostName", &["backup.ad.test"])),
            Modification::Replace(attribute(
                "servicePrincipalName",
                &[&kept[..], &added[..], &alias[..]].concat()
            )),
        ]
    );
}

#[test]
fn computer_names() {
    for good in ["nas1", "n", "nas-1", "N1-2-3", "a23456789012345"] {
        assert!(Computer::new(good, "ad.test", CONTAINER).is_ok(), "{good}");
    }
    for bad in [
        "",
        "a234567890123456",
        "-nas",
        "nas-",
        "1234",
        "nas_1",
        "nas.1",
        "nås",
    ] {
        assert!(
            matches!(Computer::new(bad, "ad.test", CONTAINER), Err(Error::Invalid(_))),
            "{bad}"
        );
    }
    assert!(Computer::new("nas1", "ad..test", CONTAINER).is_err());
}

/// [MS-ADTS] 3.1.1.3.1.5.1.
#[test]
fn password_changes() {
    assert_eq!(
        password_change("old", "new"),
        [
            Modification::Delete(unicode_pwd("old")),
            Modification::Add(unicode_pwd("new"))
        ]
    );
    assert_eq!(password_reset("new"), [Modification::Replace(unicode_pwd("new"))]);
}

#[test]
fn spn_changes() {
    let spns = ["nfs/nas1.ad.test".to_owned()];
    assert_eq!(
        spns_added(&spns),
        [Modification::Add(attribute(
            "servicePrincipalName",
            &["nfs/nas1.ad.test"]
        ))]
    );
    assert_eq!(
        spns_removed(&spns),
        [Modification::Delete(attribute(
            "servicePrincipalName",
            &["nfs/nas1.ad.test"]
        ))]
    );
}

/// [MS-ADA2] 2.365 and 2.481, and [MS-ADTS] 2.2.16.
#[test]
fn an_account_read_back() {
    let mut entry = Entry {
        dn: "CN=NAS1,CN=Computers,DC=ad,DC=test".into(),
        attributes: vec![
            attribute("sAMAccountName", &["NAS1$"]),
            attribute("userAccountControl", &["4098"]),
            attribute("dNSHostName", &["nas1.ad.test"]),
            attribute("servicePrincipalName", &["HOST/NAS1", "HOST/nas1.ad.test"]),
            attribute("msDS-AdditionalDnsHostName", &["files.ad.test"]),
            attribute("msDS-SupportedEncryptionTypes", &["24"]),
            attribute("msDS-KeyVersionNumber", &["3"]),
        ],
    };
    entry
        .attributes
        .retain(|attribute| ComputerAccount::ATTRIBUTES.contains(&attribute.name.as_str()));
    let account = ComputerAccount::from_entry(&entry).unwrap();
    assert_eq!(
        account,
        ComputerAccount {
            dn: "CN=NAS1,CN=Computers,DC=ad,DC=test".into(),
            account: "NAS1$".into(),
            control: control::WORKSTATION_TRUST_ACCOUNT | control::ACCOUNT_DISABLE,
            dns_host_name: Some("nas1.ad.test".into()),
            spns: vec!["HOST/NAS1".into(), "HOST/nas1.ad.test".into()],
            additional_dns_host_names: vec!["files.ad.test".into()],
            user_principal_name: None,
            enctypes: Some(24),
            kvno: 3,
            os: None,
            os_version: None,
        }
    );
    assert!(!account.enabled());
    entry
        .attributes
        .retain(|attribute| attribute.name != "msDS-KeyVersionNumber");
    assert!(matches!(
        ComputerAccount::from_entry(&entry),
        Err(Error::Missing("msDS-KeyVersionNumber"))
    ));
}

#[cfg(feature = "client")]
#[test]
fn machine_passwords() {
    use truenas_ad::client::MachinePassword;

    let one = MachinePassword::new().unwrap();
    let two = MachinePassword::new().unwrap();
    for password in [one.as_str(), two.as_str()] {
        assert_eq!(password.len(), 120);
        assert!(
            password
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !b"\"'`\\".contains(&byte))
        );
        assert!(password.bytes().any(|byte| byte.is_ascii_uppercase()));
        assert!(password.bytes().any(|byte| byte.is_ascii_lowercase()));
        assert!(password.bytes().any(|byte| byte.is_ascii_digit()));
        assert!(password.bytes().any(|byte| byte.is_ascii_punctuation()));
    }
    assert_ne!(one.as_str(), two.as_str());
    assert_eq!(format!("{one:?}"), "MachinePassword(<redacted>)");
}

/// [MS-KILE] 2.2.7, RFC 3962 §6 and RFC 8009 §8.
#[test]
fn the_enctypes_of_the_keys() {
    assert_eq!(enctypes::keys(0x18), [18, 17]);
    assert_eq!(enctypes::keys(0x40), [19]);
    assert_eq!(enctypes::keys(0xff), [20, 19, 18, 17]);
    assert_eq!(enctypes::keys(0x01 | 0x02 | 0x04 | 0x20), Vec::<i32>::new());
}

/// [MS-KILE] 3.1.1.2, with the name of the account's UPN where it has one.
#[test]
fn the_salt_of_a_user() {
    let domain = "ad.example.com";
    assert_eq!(user_salt(domain, "Alice", None), "AD.EXAMPLE.COMAlice");
    for (upn, salt) in [
        ("Alice.Smith@corp.example.com", "AD.EXAMPLE.COMAlice.Smith"),
        (
            "host/svc.ad.example.com@AD.EXAMPLE.COM",
            "AD.EXAMPLE.COMhostsvc.ad.example.com",
        ),
        ("a@b@corp.example.com", "AD.EXAMPLE.COMa@b"),
        ("unqualified", "AD.EXAMPLE.COMunqualified"),
    ] {
        assert_eq!(user_salt(domain, "alice", Some(upn)), salt, "{upn}");
    }
}

/// [MS-ADTS] 3.1.1.5.3.1.1.3: an alias's DNS name goes in `msDS-AdditionalDnsHostName`, and the alias gets
/// the service principal names that the computer's name has. The add that makes the account keeps to the
/// computer's own names, 3.1.1.5.2.2, and a modify adds the aliases'.
#[test]
fn aliases() {
    let mut computer = nas1();
    computer.set_aliases(&["files", "Backup-1"]).unwrap();
    assert_eq!(computer.aliases(), ["FILES", "BACKUP-1"]);
    assert_eq!(
        computer.additional_dns_host_names(),
        ["files.ad.test", "backup-1.ad.test"]
    );
    let aliases = [
        "HOST/FILES",
        "HOST/files.ad.test",
        "RestrictedKrbHost/FILES",
        "RestrictedKrbHost/files.ad.test",
        "HOST/BACKUP-1",
        "HOST/backup-1.ad.test",
        "RestrictedKrbHost/BACKUP-1",
        "RestrictedKrbHost/backup-1.ad.test",
    ];
    let own = [
        "HOST/NAS1",
        "HOST/nas1.ad.test",
        "RestrictedKrbHost/NAS1",
        "RestrictedKrbHost/nas1.ad.test",
    ];
    assert_eq!(computer.spns(), [&own[..], &aliases[..]].concat());
    assert_eq!(
        computer.principals(),
        [
            "NAS1$@AD.TEST",
            "host/nas1@AD.TEST",
            "host/nas1.ad.test@AD.TEST",
            "host/files@AD.TEST",
            "host/files.ad.test@AD.TEST",
            "host/backup-1@AD.TEST",
            "host/backup-1.ad.test@AD.TEST",
        ]
    );
    let entry = computer.entry("pw");
    let spns = entry
        .iter()
        .find(|attribute| attribute.name == "servicePrincipalName")
        .unwrap();
    assert_eq!(spns, &attribute("servicePrincipalName", &own));
    assert_eq!(
        computer.settings(),
        [
            Modification::Replace(attribute(
                "msDS-AdditionalDnsHostName",
                &["files.ad.test", "backup-1.ad.test"]
            )),
            Modification::Add(attribute("servicePrincipalName", &aliases)),
        ]
    );
    let changes = computer.changes(&held(control::WORKSTATION_TRUST_ACCOUNT, &own), "new");
    assert!(changes.contains(&Modification::Replace(attribute(
        "msDS-AdditionalDnsHostName",
        &["files.ad.test", "backup-1.ad.test"]
    ))));
    assert!(changes.contains(&Modification::Replace(attribute(
        "servicePrincipalName",
        &[&own[..], &aliases[..]].concat()
    ))));
    for bad in [
        &["nas1"][..],
        &["files", "FILES"],
        &["-files"],
        &["1234"],
        &["a23456789012345x"],
        &[""],
    ] {
        assert!(
            matches!(nas1().set_aliases(bad), Err(Error::Invalid(_))),
            "{bad:?}"
        );
    }
}

/// RFC 4511 §4.1.7: no two values of an attribute may be equivalent, so an alias whose DNS name is the
/// computer's, which would give `servicePrincipalName` the same SPNs twice, is refused whichever is set
/// first.
#[test]
fn an_alias_that_names_the_computer_itself() {
    let mut named = nas1();
    named.set_dns_host_name("files.AD.test").unwrap();
    assert!(matches!(named.set_aliases(&["Files"]), Err(Error::Invalid(_))));
    assert!(named.aliases().is_empty());
    let mut aliased = nas1();
    aliased.set_aliases(&["files"]).unwrap();
    assert!(matches!(
        aliased.set_dns_host_name("FILES.ad.test"),
        Err(Error::Invalid(_))
    ));
    assert_eq!(aliased.dns_host_name(), "nas1.ad.test");
    aliased.set_dns_host_name("files.other.test").unwrap();
    assert_eq!(aliased.dns_host_name(), "files.other.test");
}

/// RFC 4514 §2.4: each name of a path is escaped, and a DN is taken as it is.
#[test]
fn containers() {
    let base = "DC=ad,DC=test";
    for (ou, dn) in [
        ("TrueNAS/Servers", "OU=Servers,OU=TrueNAS,DC=ad,DC=test"),
        ("Servers", "OU=Servers,DC=ad,DC=test"),
        ("/A//B/", "OU=B,OU=A,DC=ad,DC=test"),
        ("computers", "CN=Computers,DC=ad,DC=test"),
        ("OU=Servers,DC=ad,DC=test", "OU=Servers,DC=ad,DC=test"),
        ("Sales, East/#1", "OU=\\#1,OU=Sales\\, East,DC=ad,DC=test"),
    ] {
        assert_eq!(container(ou, base).unwrap(), dn, "{ou}");
    }
    for bad in ["", "//"] {
        assert!(matches!(container(bad, base), Err(Error::Invalid(_))), "{bad:?}");
    }
}

/// RFC 4514 §3: a DN with spaces around its separators is taken without them, and the spaces inside a value
/// and an escaped space at its end stay.
#[test]
fn a_dn_with_spaces() {
    let base = "DC=ad,DC=test";
    for (ou, dn) in [
        ("OU=Servers, DC=ad, DC=test", "OU=Servers,DC=ad,DC=test"),
        (" OU = Servers ,DC=ad ,  DC=test ", "OU=Servers,DC=ad,DC=test"),
        ("OU=File Servers, DC=ad,DC=test", "OU=File Servers,DC=ad,DC=test"),
        ("CN=a = b,DC=ad,DC=test", "CN=a = b,DC=ad,DC=test"),
        ("OU=a\\ , DC=ad,DC=test", "OU=a\\ ,DC=ad,DC=test"),
        ("OU=a\\, b, DC=ad", "OU=a\\, b,DC=ad"),
        ("OU=x + CN=y, DC=ad", "OU=x+CN=y,DC=ad"),
    ] {
        assert_eq!(container(ou, base).unwrap(), dn, "{ou}");
    }
}

/// RFC 4514 §3: a DN as a server writes it, with a backslash before a character that needs no escape, is read
/// as that DN, and it is given back in the form of §2, which escapes only what §2.4 requires.
#[test]
fn a_dn_as_a_server_writes_it() {
    let base = "DC=ad,DC=test";
    for (ou, dn) in [
        ("OU=Lab\\?,DC=ad,DC=test", "OU=Lab?,DC=ad,DC=test"),
        ("OU=Lab\\?, DC=ad, DC=test", "OU=Lab?,DC=ad,DC=test"),
        (
            "OU=Sub\\?,OU=Lab\\?,DC=ad,DC=test",
            "OU=Sub?,OU=Lab?,DC=ad,DC=test",
        ),
        ("OU=a\\,b\\?,DC=ad,DC=test", "OU=a\\,b?,DC=ad,DC=test"),
        ("OU=\\4C\\61b,DC=ad,DC=test", "OU=Lab,DC=ad,DC=test"),
    ] {
        assert_eq!(container(ou, base).unwrap(), dn, "{ou}");
    }
}
