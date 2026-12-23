// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer's account, from [MS-ADTS] and [MS-KILE].

use truenas_ad::computer::{
    COMPUTERS_CONTAINER, Computer, ComputerAccount, enctypes, password_change, password_reset, spns_added,
    spns_removed, unicode_pwd, well_known,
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

/// [MS-ADTS] 2.2.16 and [MS-ADA1], [MS-ADA2] and [MS-ADA3]. The entry that creates the account carries the six
/// attributes alone that [MS-ADTS] 3.1.1.5.2.2 lets a quota of machine accounts create. The settings carry the
/// user principal name and the operating system, and the enctypes of [MS-KILE] 2.2.7 are a change of their
/// own.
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

/// [MS-ADTS] 3.1.1.5.3.1.1.2 and [MS-KILE] 3.1.1.2: a host whose DNS name is not its NetBIOS name holds that DNS
/// name, its SPNs and its user principal name follow it, and its salt stays that of its account name.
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

/// [MS-ADTS] 2.2.16: a rejoin enables the account and makes it a member computer's, and leaves every other bit
/// of `userAccountControl` as it was, its delegation among them.
#[test]
fn a_rejoin_keeps_the_accounts_other_bits() {
    let control = control::ACCOUNT_DISABLE
        | control::NORMAL_ACCOUNT
        | control::DONT_EXPIRE_PASSWORD
        | control::NOT_DELEGATED
        | control::TRUSTED_TO_AUTH_FOR_DELEGATION;
    let changes = nas1().changes("new", control);
    assert_eq!(
        changes,
        [
            Modification::Replace(attribute("userAccountControl", &["17895424"])),
            Modification::Replace(attribute("dNSHostName", &["nas1.ad.test"])),
            Modification::Replace(attribute(
                "servicePrincipalName",
                &[
                    "HOST/NAS1",
                    "HOST/nas1.ad.test",
                    "RestrictedKrbHost/NAS1",
                    "RestrictedKrbHost/nas1.ad.test",
                ]
            )),
            Modification::Replace(unicode_pwd("new")),
            Modification::Replace(attribute("msDS-SupportedEncryptionTypes", &["24"])),
        ]
    );
    let delegating = nas1().changes(
        "new",
        control::WORKSTATION_TRUST_ACCOUNT | control::TRUSTED_FOR_DELEGATION,
    );
    assert_eq!(
        delegating[0],
        Modification::Replace(attribute("userAccountControl", &["528384"]))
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
            attribute("msDS-SupportedEncryptionTypes", &["24"]),
            attribute("msDS-KeyVersionNumber", &["3"]),
        ],
    };
    let account = ComputerAccount::from_entry(&entry).unwrap();
    assert_eq!(
        account,
        ComputerAccount {
            dn: "CN=NAS1,CN=Computers,DC=ad,DC=test".into(),
            account: "NAS1$".into(),
            control: control::WORKSTATION_TRUST_ACCOUNT | control::ACCOUNT_DISABLE,
            dns_host_name: Some("nas1.ad.test".into()),
            spns: vec!["HOST/NAS1".into(), "HOST/nas1.ad.test".into()],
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
