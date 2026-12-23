// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer's account in a domain, without I/O: the entry that creates it, the changes to its password and
//! to its service principal names, and the salt that its keys are made with.

use truenas_ldap::{Attribute, Entry, Modification};

use crate::directory::{control, escape, optional, required};
use crate::error::{Error, Result};
use crate::schema;

/// The GUID of a domain's well-known Computers container, [MS-ADTS] 6.1.1.4.
pub const COMPUTERS_CONTAINER: &str = "AA312825768811D1ADED00C04FD8D5CD";

/// The bits of `msDS-SupportedEncryptionTypes`, [MS-KILE] 2.2.7.
pub mod enctypes {
    /// DES-CBC-CRC.
    pub const DES_CBC_CRC: u32 = 0x0000_0001;
    /// DES-CBC-MD5.
    pub const DES_CBC_MD5: u32 = 0x0000_0002;
    /// RC4-HMAC.
    pub const RC4_HMAC: u32 = 0x0000_0004;
    /// AES128-CTS-HMAC-SHA1-96.
    pub const AES128_CTS_HMAC_SHA1_96: u32 = 0x0000_0008;
    /// AES256-CTS-HMAC-SHA1-96.
    pub const AES256_CTS_HMAC_SHA1_96: u32 = 0x0000_0010;
    /// AES session keys in place of RC4 ones.
    pub const AES256_CTS_HMAC_SHA1_96_SK: u32 = 0x0000_0020;
    /// AES128-CTS-HMAC-SHA256-128.
    pub const AES128_CTS_HMAC_SHA256_128: u32 = 0x0000_0040;
    /// AES256-CTS-HMAC-SHA384-192.
    pub const AES256_CTS_HMAC_SHA384_192: u32 = 0x0000_0080;
}

/// The DN that names the well-known object `guid` of the naming context `base`, [MS-ADTS] 3.1.1.3.1.2.4.
pub fn well_known(guid: &str, base: &str) -> String {
    format!("<WKGUID={guid},{base}>")
}

/// A computer account to create.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Computer {
    name: String,
    domain: String,
    container: String,
    dns_host_name: String,
    /// The bits of [`enctypes`] that `msDS-SupportedEncryptionTypes` holds.
    pub enctypes: u32,
    /// `operatingSystem` and `operatingSystemVersion`, where they are given.
    pub os: Option<(String, String)>,
    /// Whether the account gets the user principal name `host/<DNS name>@<realm>`.
    pub upn: bool,
}

impl Computer {
    /// The computer `name` of the domain `domain`, whose account goes in the container `container`. The name
    /// must be a DNS label of 1 to 15 letters, digits and hyphens that is not all digits, because the DNS
    /// name of the computer is made of it. The account offers the AES enctypes and no others.
    pub fn new(name: &str, domain: &str, container: &str) -> Result<Computer> {
        let name_ok = (1..=15).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !name.starts_with('-')
            && !name.ends_with('-')
            && !name.bytes().all(|byte| byte.is_ascii_digit());
        if !name_ok {
            return Err(Error::Invalid(
                "a computer name that is not 1 to 15 letters, digits and hyphens",
            ));
        }
        if !truenas_dns::name::is_plain_name(domain) {
            return Err(Error::Invalid("a domain that is not a DNS name"));
        }
        Ok(Computer {
            name: name.to_ascii_uppercase(),
            domain: domain.to_ascii_lowercase(),
            container: container.to_owned(),
            dns_host_name: format!("{}.{}", name.to_ascii_lowercase(), domain.to_ascii_lowercase()),
            enctypes: enctypes::AES128_CTS_HMAC_SHA1_96 | enctypes::AES256_CTS_HMAC_SHA1_96,
            os: None,
            upn: false,
        })
    }

    /// The computer's name, in upper case.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The account's name, `sAMAccountName`, which is the computer's name and `$`.
    pub fn account(&self) -> String {
        format!("{}$", self.name)
    }

    /// The realm, which is the domain's DNS name in upper case.
    pub fn realm(&self) -> String {
        self.domain.to_ascii_uppercase()
    }

    /// The computer's DNS name, `dNSHostName`, which is its name in lower case in the domain unless
    /// [`Computer::set_dns_host_name`] gave another.
    pub fn dns_host_name(&self) -> String {
        self.dns_host_name.clone()
    }

    /// Give the computer the DNS name `name`, as a host whose DNS name is not its NetBIOS name has. Its
    /// service principal names and its user principal name follow it, and its salt does not. A DC lets
    /// the account itself, or one made through a quota of machine accounts, hold only a name under the
    /// computer's name and the domain or an allowed suffix, [MS-ADTS] 3.1.1.5.3.1.1.2.
    pub fn set_dns_host_name(&mut self, name: &str) -> Result<()> {
        if !truenas_dns::name::is_plain_name(name) {
            return Err(Error::Invalid("a DNS host name that is not a DNS name"));
        }
        self.dns_host_name = name.to_ascii_lowercase();
        Ok(())
    }

    /// The DN of the account.
    pub fn dn(&self) -> String {
        format!("CN={},{}", self.name, self.container)
    }

    /// The account's service principal names: `HOST/` and `RestrictedKrbHost/`, each with the computer's name
    /// and with its DNS name.
    pub fn spns(&self) -> Vec<String> {
        let dns = self.dns_host_name();
        ["HOST", "RestrictedKrbHost"]
            .into_iter()
            .flat_map(|class| [format!("{class}/{}", self.name), format!("{class}/{dns}")])
            .collect()
    }

    /// The account's user principal name, `host/<DNS name>@<realm>`.
    pub fn user_principal_name(&self) -> String {
        format!("host/{}@{}", self.dns_host_name(), self.realm())
    }

    /// The salt of the account's keys, [MS-KILE] 3.1.1.2: the realm in upper case, `host`, the computer's
    /// name in lower case, `.` and the realm in lower case.
    pub fn salt(&self) -> String {
        format!(
            "{}host{}.{}",
            self.realm(),
            self.name.to_ascii_lowercase(),
            self.domain
        )
    }

    /// The principals that a key table of the account holds: the account itself and the host principals of
    /// its names, each in the realm.
    pub fn principals(&self) -> Vec<String> {
        let realm = self.realm();
        vec![
            format!("{}@{realm}", self.account()),
            format!("host/{}@{realm}", self.name.to_ascii_lowercase()),
            format!("host/{}@{realm}", self.dns_host_name()),
        ]
    }

    /// The filter for the account by its name.
    pub fn filter(&self) -> String {
        format!(
            "(&(objectClass=computer)({}={}))",
            schema::SAM_ACCOUNT_NAME.name(),
            escape(&self.account())
        )
    }

    /// The attributes of the entry that creates the account, with `password` as its password. They are the
    /// six that [MS-ADTS] 3.1.1.5.2.2 lets a requester give that creates the account through its quota of
    /// machine accounts. [`Computer::settings`] and [`Computer::enctypes_change`] set the rest. A directory
    /// takes the password only over a connection that is sealed or under TLS, [MS-ADTS] 3.1.1.3.1.5.1.
    pub fn entry(&self, password: &str) -> Vec<Attribute> {
        vec![
            text("objectClass", ["computer"]),
            text(schema::SAM_ACCOUNT_NAME.name(), [self.account()]),
            text(
                schema::USER_ACCOUNT_CONTROL.name(),
                [control::WORKSTATION_TRUST_ACCOUNT.to_string()],
            ),
            text(schema::DNS_HOST_NAME.name(), [self.dns_host_name()]),
            text(schema::SERVICE_PRINCIPAL_NAME.name(), self.spns()),
            unicode_pwd(password),
        ]
    }

    /// The changes that set the user principal name and the operating system where they are given, which
    /// [`Computer::entry`] leaves out. There are none where neither is given.
    pub fn settings(&self) -> Vec<Modification> {
        let mut changes = Vec::new();
        if self.upn {
            changes.push(Modification::Replace(text(
                schema::USER_PRINCIPAL_NAME.name(),
                [self.user_principal_name()],
            )));
        }
        if let Some((os, version)) = &self.os {
            changes.push(Modification::Replace(text(
                schema::OPERATING_SYSTEM.name(),
                [os.clone()],
            )));
            changes.push(Modification::Replace(text(
                schema::OPERATING_SYSTEM_VERSION.name(),
                [version.clone()],
            )));
        }
        changes
    }

    /// The change that sets the account's enctypes, `msDS-SupportedEncryptionTypes`, [MS-KILE] 2.2.7. The
    /// account itself may write them, which an account made through a quota of machine accounts needs.
    pub fn enctypes_change(&self) -> Vec<Modification> {
        vec![Modification::Replace(text(
            schema::SUPPORTED_ENCRYPTION_TYPES.name(),
            [self.enctypes.to_string()],
        ))]
    }

    /// The changes that make an existing account this one, with `password` as its password set by an
    /// administrator. `control` is the account's `userAccountControl`, of which the change keeps every bit
    /// but the disabled bit and the bits of the account's type, so that what was set on the account, its
    /// delegation among them, stays as it was, [MS-ADTS] 2.2.16. The account keeps its DN.
    pub fn changes(&self, password: &str, control: u32) -> Vec<Modification> {
        let mut changes = vec![
            Modification::Replace(text(
                schema::USER_ACCOUNT_CONTROL.name(),
                [rejoined(control).to_string()],
            )),
            Modification::Replace(text(schema::DNS_HOST_NAME.name(), [self.dns_host_name()])),
            Modification::Replace(text(schema::SERVICE_PRINCIPAL_NAME.name(), self.spns())),
            Modification::Replace(unicode_pwd(password)),
        ];
        changes.extend(self.enctypes_change());
        changes.extend(self.settings());
        changes
    }
}

/// The `userAccountControl` of an account that a rejoin takes over, from its `control` before: enabled, of a
/// member computer, and with every other bit as it was.
fn rejoined(control: u32) -> u32 {
    let kinds = control::TEMP_DUPLICATE_ACCOUNT
        | control::NORMAL_ACCOUNT
        | control::INTERDOMAIN_TRUST_ACCOUNT
        | control::WORKSTATION_TRUST_ACCOUNT
        | control::SERVER_TRUST_ACCOUNT;
    (control & !(control::ACCOUNT_DISABLE | kinds)) | control::WORKSTATION_TRUST_ACCOUNT
}

/// `unicodePwd` holding `password`: the password in quotation marks as UTF-16LE, [MS-ADTS] 3.1.1.3.1.5.1.
pub fn unicode_pwd(password: &str) -> Attribute {
    let quoted = format!("\"{password}\"");
    Attribute {
        name: schema::UNICODE_PWD.name().into(),
        values: vec![quoted.encode_utf16().flat_map(u16::to_le_bytes).collect()],
    }
}

/// The change of an account's password from `old` to `new` by the account itself, a delete of the old value
/// and an add of the new, [MS-ADTS] 3.1.1.3.1.5.1.
pub fn password_change(old: &str, new: &str) -> Vec<Modification> {
    vec![
        Modification::Delete(unicode_pwd(old)),
        Modification::Add(unicode_pwd(new)),
    ]
}

/// The reset of an account's password to `new` by an administrator, a replace, [MS-ADTS] 3.1.1.3.1.5.1.
pub fn password_reset(new: &str) -> Vec<Modification> {
    vec![Modification::Replace(unicode_pwd(new))]
}

/// The change that adds `spns` to an account's service principal names.
pub fn spns_added(spns: &[String]) -> Vec<Modification> {
    vec![Modification::Add(text(
        schema::SERVICE_PRINCIPAL_NAME.name(),
        spns.to_vec(),
    ))]
}

/// The change that removes `spns` from an account's service principal names.
pub fn spns_removed(spns: &[String]) -> Vec<Modification> {
    vec![Modification::Delete(text(
        schema::SERVICE_PRINCIPAL_NAME.name(),
        spns.to_vec(),
    ))]
}

/// A computer account as a directory holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputerAccount {
    /// The account's DN.
    pub dn: String,
    /// `sAMAccountName`.
    pub account: String,
    /// `userAccountControl`.
    pub control: u32,
    /// `dNSHostName`.
    pub dns_host_name: Option<String>,
    /// `servicePrincipalName`.
    pub spns: Vec<String>,
    /// `userPrincipalName`.
    pub user_principal_name: Option<String>,
    /// `msDS-SupportedEncryptionTypes`.
    pub enctypes: Option<u32>,
    /// The version of the account's current keys, `msDS-KeyVersionNumber`.
    pub kvno: u32,
    /// `operatingSystem`.
    pub os: Option<String>,
    /// `operatingSystemVersion`.
    pub os_version: Option<String>,
}

impl ComputerAccount {
    /// The attributes that [`ComputerAccount::from_entry`] reads.
    pub const ATTRIBUTES: &'static [&'static str] = &[
        "sAMAccountName",
        "userAccountControl",
        "dNSHostName",
        "servicePrincipalName",
        "userPrincipalName",
        "msDS-SupportedEncryptionTypes",
        "msDS-KeyVersionNumber",
        "operatingSystem",
        "operatingSystemVersion",
    ];

    /// The account that `entry` holds, read with [`ComputerAccount::ATTRIBUTES`].
    pub fn from_entry(entry: &Entry) -> Result<ComputerAccount> {
        Ok(ComputerAccount {
            dn: entry.dn.clone(),
            account: required(entry, schema::SAM_ACCOUNT_NAME)?,
            control: required(entry, schema::USER_ACCOUNT_CONTROL)?.cast_unsigned(),
            dns_host_name: optional(entry, schema::DNS_HOST_NAME)?,
            spns: schema::SERVICE_PRINCIPAL_NAME
                .values(entry)
                .map_err(|_| Error::Malformed("a service principal name"))?,
            user_principal_name: optional(entry, schema::USER_PRINCIPAL_NAME)?,
            enctypes: optional(entry, schema::SUPPORTED_ENCRYPTION_TYPES)?.map(i32::cast_unsigned),
            kvno: required(entry, schema::KEY_VERSION_NUMBER)?.cast_unsigned(),
            os: optional(entry, schema::OPERATING_SYSTEM)?,
            os_version: optional(entry, schema::OPERATING_SYSTEM_VERSION)?,
        })
    }

    /// Whether the account may authenticate.
    pub fn enabled(&self) -> bool {
        self.control & control::ACCOUNT_DISABLE == 0
    }
}

fn text<T: Into<String>>(name: &str, values: impl IntoIterator<Item = T>) -> Attribute {
    Attribute {
        name: name.into(),
        values: values
            .into_iter()
            .map(|value| value.into().into_bytes())
            .collect(),
    }
}
