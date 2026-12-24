// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A computer's account in a domain, without I/O: the entry that creates it, the changes to its password and
//! to its service principal names, and the salt that its keys are made with. Each value here that holds a
//! password is one that [`unicode_pwd`] writes, which the caller must burn once it is sent.

use truenas_ldap::dn::{self, Dn};
use truenas_ldap::{Attribute, Entry, Modification};

use crate::directory::{control, escape, optional, required};
use crate::error::{Error, Result};
use crate::schema;

/// The GUID of a domain's well-known Computers container, [MS-ADTS] 6.1.1.4.
pub const COMPUTERS_CONTAINER: &str = "AA312825768811D1ADED00C04FD8D5CD";

/// The bits of `msDS-SupportedEncryptionTypes`, [MS-KILE] 2.2.7.
pub mod enctypes {
    /// Keys of enctype 1, DES-CBC-CRC of RFC 3961.
    pub const DES_CBC_CRC: u32 = 0x0000_0001;
    /// Keys of enctype 3, DES-CBC-MD5 of RFC 3961.
    pub const DES_CBC_MD5: u32 = 0x0000_0002;
    /// Keys of enctype 23, RC4-HMAC of RFC 4757.
    pub const RC4_HMAC: u32 = 0x0000_0004;
    /// Keys of enctype 17, AES128-CTS-HMAC-SHA1-96 of RFC 3962.
    pub const AES128_CTS_HMAC_SHA1_96: u32 = 0x0000_0008;
    /// Keys of enctype 18, AES256-CTS-HMAC-SHA1-96 of RFC 3962.
    pub const AES256_CTS_HMAC_SHA1_96: u32 = 0x0000_0010;
    /// AES session keys in place of RC4 ones.
    pub const AES256_CTS_HMAC_SHA1_96_SK: u32 = 0x0000_0020;
    /// Keys of enctype 19, AES128-CTS-HMAC-SHA256-128 of RFC 8009.
    pub const AES128_CTS_HMAC_SHA256_128: u32 = 0x0000_0040;
    /// Keys of enctype 20, AES256-CTS-HMAC-SHA384-192 of RFC 8009.
    pub const AES256_CTS_HMAC_SHA384_192: u32 = 0x0000_0080;

    /// The enctypes of RFC 3961 whose keys an account that offers the bits `offered` holds, strongest first:
    /// 20 and 19 for the AES-SHA2 bits of RFC 8009, then 18 and 17 for the AES-SHA1 bits of RFC 3962. The DES
    /// and RC4 bits give none.
    pub fn keys(offered: u32) -> Vec<i32> {
        [
            (AES256_CTS_HMAC_SHA384_192, 20),
            (AES128_CTS_HMAC_SHA256_128, 19),
            (AES256_CTS_HMAC_SHA1_96, 18),
            (AES128_CTS_HMAC_SHA1_96, 17),
        ]
        .into_iter()
        .filter(|(bit, _)| offered & bit != 0)
        .map(|(_, enctype)| enctype)
        .collect()
    }
}

/// The salt of the keys of a user account, [MS-KILE] 3.1.1.2: the realm, which is `domain` in upper case,
/// then the account's name. The name is that of `upn`, the account's `userPrincipalName`, where it has one:
/// the part before its last `@`, with every `/` dropped. It is `account`, the `sAMAccountName` as the
/// directory holds it, where it has none. A service account that is a user account takes the same salt. An
/// account renamed since its password was set keeps the salt of its old name, which
/// `truenas_krb5::etype_info` reads from the KDC.
pub fn user_salt(domain: &str, account: &str, upn: Option<&str>) -> String {
    let name = match upn {
        Some(upn) => upn
            .rsplit_once('@')
            .map_or(upn, |(name, _)| name)
            .replace('/', ""),
        None => account.to_owned(),
    };
    format!("{}{name}", domain.to_ascii_uppercase())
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
    aliases: Vec<String>,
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
        if !netbios_name(name) {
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
            aliases: Vec::new(),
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
    /// computer's name and the domain or an allowed suffix, [MS-ADTS] 3.1.1.5.3.1.1.2. A name that an alias's
    /// DNS name is already is refused, since the account's SPNs would hold it twice.
    pub fn set_dns_host_name(&mut self, name: &str) -> Result<()> {
        if !truenas_dns::name::is_plain_name(name) {
            return Err(Error::Invalid("a DNS host name that is not a DNS name"));
        }
        let name = name.to_ascii_lowercase();
        if self.additional_dns_host_names().contains(&name) {
            return Err(Error::Invalid("a DNS host name that an alias has"));
        }
        self.dns_host_name = name;
        Ok(())
    }

    /// Give the computer the NetBIOS aliases `aliases`, each under the rules of [`Computer::new`] for a name,
    /// as a host that answers to more names than its own has. Each alias gets the service principal names
    /// that the computer's name has and a DNS name in the domain, which `msDS-AdditionalDnsHostName` holds,
    /// [MS-ADTS] 3.1.1.5.3.1.1.3. An alias that is the computer's name or another alias is refused, and so is
    /// one whose DNS name is the computer's, since the account's SPNs would hold that name twice.
    pub fn set_aliases(&mut self, aliases: &[&str]) -> Result<()> {
        let mut upper: Vec<String> = Vec::with_capacity(aliases.len());
        for alias in aliases {
            if !netbios_name(alias) {
                return Err(Error::Invalid(
                    "an alias that is not 1 to 15 letters, digits and hyphens",
                ));
            }
            let alias = alias.to_ascii_uppercase();
            if alias == self.name || upper.contains(&alias) {
                return Err(Error::Invalid("an alias that the computer has already"));
            }
            if self.alias_dns_name(&alias) == self.dns_host_name {
                return Err(Error::Invalid("an alias whose DNS name is the computer's"));
            }
            upper.push(alias);
        }
        self.aliases = upper;
        Ok(())
    }

    /// The computer's NetBIOS aliases, in upper case.
    pub fn aliases(&self) -> &[String] {
        &self.aliases
    }

    /// The DNS names of the aliases, which `msDS-AdditionalDnsHostName` holds: each alias in lower case in
    /// the domain.
    pub fn additional_dns_host_names(&self) -> Vec<String> {
        self.aliases
            .iter()
            .map(|alias| self.alias_dns_name(alias))
            .collect()
    }

    fn alias_dns_name(&self, alias: &str) -> String {
        format!("{}.{}", alias.to_ascii_lowercase(), self.domain)
    }

    /// The DN of the account.
    pub fn dn(&self) -> String {
        format!("CN={},{}", self.name, self.container)
    }

    /// The account's service principal names: `HOST/` and `RestrictedKrbHost/`, each with the computer's name
    /// and with its DNS name, and then each with every alias and with the alias's DNS name.
    pub fn spns(&self) -> Vec<String> {
        let mut spns = self.own_spns();
        spns.extend(self.alias_spns());
        spns
    }

    fn own_spns(&self) -> Vec<String> {
        let dns = self.dns_host_name();
        ["HOST", "RestrictedKrbHost"]
            .into_iter()
            .flat_map(|class| [format!("{class}/{}", self.name), format!("{class}/{dns}")])
            .collect()
    }

    fn alias_spns(&self) -> Vec<String> {
        let mut spns = Vec::new();
        for alias in &self.aliases {
            let dns = self.alias_dns_name(alias);
            for class in ["HOST", "RestrictedKrbHost"] {
                spns.push(format!("{class}/{alias}"));
                spns.push(format!("{class}/{dns}"));
            }
        }
        spns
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
    /// its names and of its aliases, each in the realm.
    pub fn principals(&self) -> Vec<String> {
        let realm = self.realm();
        let mut principals = vec![
            format!("{}@{realm}", self.account()),
            format!("host/{}@{realm}", self.name.to_ascii_lowercase()),
            format!("host/{}@{realm}", self.dns_host_name()),
        ];
        for alias in &self.aliases {
            principals.push(format!("host/{}@{realm}", alias.to_ascii_lowercase()));
            principals.push(format!("host/{}@{realm}", self.alias_dns_name(alias)));
        }
        principals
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
            text(schema::SERVICE_PRINCIPAL_NAME.name(), self.own_spns()),
            unicode_pwd(password),
        ]
    }

    /// The changes that set the user principal name, the operating system and the aliases where they are
    /// given, which [`Computer::entry`] leaves out. There are none where none is given.
    pub fn settings(&self) -> Vec<Modification> {
        let mut changes = self.named();
        if !self.aliases.is_empty() {
            changes.push(self.additional_dns_host_names_change());
            changes.push(Modification::Add(text(
                schema::SERVICE_PRINCIPAL_NAME.name(),
                self.alias_spns(),
            )));
        }
        changes
    }

    fn additional_dns_host_names_change(&self) -> Modification {
        Modification::Replace(text(
            schema::ADDITIONAL_DNS_HOST_NAME.name(),
            self.additional_dns_host_names(),
        ))
    }

    pub(crate) fn named(&self) -> Vec<Modification> {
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

    /// The changes that make `account`, which exists, this one, with `password` as its password set by an
    /// administrator. Of the account's `userAccountControl` they keep every bit but the disabled bit and the
    /// bits of the account's type, so that what was set on the account, its delegation among them, stays as
    /// it was, [MS-ADTS] 2.2.16. The service principal names become those that the account holds and the
    /// computer's, a name compared whatever its case, so that one set for another service or host stays.
    /// `msDS-AdditionalDnsHostName` becomes the aliases' DNS names where the computer has aliases and is left
    /// as it is where it has none. The user principal name, the operating system and the enctypes are left
    /// out, since a DC may refuse them to the creator of an account that a quota made. The account keeps its
    /// DN.
    pub fn changes(&self, account: &ComputerAccount, password: &str) -> Vec<Modification> {
        let mut changes = vec![
            Modification::Replace(text(
                schema::USER_ACCOUNT_CONTROL.name(),
                [rejoined(account.control).to_string()],
            )),
            Modification::Replace(text(schema::DNS_HOST_NAME.name(), [self.dns_host_name()])),
        ];
        if !self.aliases.is_empty() {
            changes.push(self.additional_dns_host_names_change());
        }
        let mut spns = account.spns.clone();
        for spn in self.spns() {
            if !spns.iter().any(|held| held.to_lowercase() == spn.to_lowercase()) {
                spns.push(spn);
            }
        }
        changes.push(Modification::Replace(text(
            schema::SERVICE_PRINCIPAL_NAME.name(),
            spns,
        )));
        changes.push(Modification::Replace(unicode_pwd(password)));
        changes
    }
}

fn netbios_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.bytes().all(|byte| byte.is_ascii_digit())
}

/// The DN of the container that `ou` names in the domain whose naming context is `base`. A DN is taken
/// without the spaces around its commas and plus signs and around the equals sign after each attribute type,
/// since RFC 4514 §3 lets a reader take forms other than its own. It is read as a server writes one, with a
/// backslash allowed before a character that needs no escape. It is given back in the form of RFC 4514 §2,
/// so `OU=Lab\?` comes back as `OU=Lab?`. `Computers` is `CN=Computers` of the domain. Any other value is
/// a path of organizational units that `/` separates, outermost first, so `A/B` is `OU=B,OU=A,<base>`. Each
/// name of a path is the organizational unit's name as it is, which the function escapes as RFC 4514 §2.4
/// requires, and an empty name is passed over. An empty `ou` is refused, since the container a computer goes
/// in by default is the one that `Directory::computers_container` finds.
pub fn container(ou: &str, base: &str) -> Result<String> {
    if ou.contains('=') {
        let dn = unspaced(ou);
        if let Ok(read) = Dn::parse_received(&dn) {
            return Ok(read.to_string());
        }
    }
    if ou.eq_ignore_ascii_case("Computers") {
        return Ok(format!("CN=Computers,{base}"));
    }
    let names: Vec<&str> = ou.split('/').filter(|name| !name.is_empty()).collect();
    if names.is_empty() {
        return Err(Error::Invalid("an organizational unit with no name"));
    }
    let mut container = String::new();
    for name in names.iter().rev() {
        container.push_str("OU=");
        container.push_str(&dn::escape(name.as_bytes()));
        container.push(',');
    }
    container.push_str(base);
    Ok(container)
}

fn unspaced(dn: &str) -> String {
    let mut out = String::with_capacity(dn.len());
    let mut spaces = 0;
    let mut after_separator = true;
    let mut in_type = true;
    let mut chars = dn.chars();
    while let Some(c) = chars.next() {
        if c == ' ' {
            spaces += 1;
            continue;
        }
        if matches!(c, ',' | '+') || (c == '=' && in_type) {
            out.push(c);
            spaces = 0;
            after_separator = true;
            in_type = c != '=';
            continue;
        }
        if !after_separator {
            out.extend(std::iter::repeat_n(' ', spaces));
        }
        spaces = 0;
        after_separator = false;
        out.push(c);
        if c == '\\'
            && let Some(escaped) = chars.next()
        {
            out.push(escaped);
        }
    }
    out
}

fn rejoined(control: u32) -> u32 {
    let kinds = control::TEMP_DUPLICATE_ACCOUNT
        | control::NORMAL_ACCOUNT
        | control::INTERDOMAIN_TRUST_ACCOUNT
        | control::WORKSTATION_TRUST_ACCOUNT
        | control::SERVER_TRUST_ACCOUNT;
    (control & !(control::ACCOUNT_DISABLE | kinds)) | control::WORKSTATION_TRUST_ACCOUNT
}

/// `unicodePwd` holding `password`: the password in quotation marks as UTF-16LE, [MS-ADTS] 3.1.1.3.1.5.1. The
/// value is written once into a buffer of its final length, so that no other copy of the password is left in
/// freed memory. The caller must burn the value once it is sent.
pub fn unicode_pwd(password: &str) -> Attribute {
    let quote = u16::from(b'"');
    let units = || {
        std::iter::once(quote)
            .chain(password.encode_utf16())
            .chain(std::iter::once(quote))
    };
    let mut value = Vec::with_capacity(2 * units().count());
    for unit in units() {
        value.extend_from_slice(&unit.to_le_bytes());
    }
    Attribute {
        name: schema::UNICODE_PWD.name().into(),
        values: vec![value],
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
    /// `msDS-AdditionalDnsHostName`.
    pub additional_dns_host_names: Vec<String>,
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
        "msDS-AdditionalDnsHostName",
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
            additional_dns_host_names: schema::ADDITIONAL_DNS_HOST_NAME
                .values(entry)
                .map_err(|_| Error::Malformed("an additional DNS host name"))?,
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
