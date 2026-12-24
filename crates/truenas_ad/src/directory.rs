// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::borrow::Cow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use truenas_dns::name::is_in_domain;
use truenas_ldap::dn::Dn;

use truenas_ldap::ber::{self, Node, tag};
use truenas_ldap::syntax::{self, AttributeType, Syntax};
use truenas_ldap::{Control, Entry};

use crate::Sid;
use crate::error::{Error, Result, codec};
use crate::schema;

/// The `userAccountControl` bits of [MS-ADTS] 2.2.16 that this crate reads and writes.
pub mod control {
    /// The account may not authenticate.
    pub const ACCOUNT_DISABLE: u32 = 0x0000_0002;
    /// The account is locked out, as `msDS-User-Account-Control-Computed`
    /// reports it.
    pub const LOCKOUT: u32 = 0x0000_0010;
    /// The account of a user whose primary account is in another domain.
    pub const TEMP_DUPLICATE_ACCOUNT: u32 = 0x0000_0100;
    /// An ordinary account.
    pub const NORMAL_ACCOUNT: u32 = 0x0000_0200;
    /// The account of a trusting domain.
    pub const INTERDOMAIN_TRUST_ACCOUNT: u32 = 0x0000_0800;
    /// The account of a member computer.
    pub const WORKSTATION_TRUST_ACCOUNT: u32 = 0x0000_1000;
    /// The account of a domain controller.
    pub const SERVER_TRUST_ACCOUNT: u32 = 0x0000_2000;
    /// The password never expires.
    pub const DONT_EXPIRE_PASSWORD: u32 = 0x0001_0000;
    /// The account logs on with a smartcard.
    pub const SMARTCARD_REQUIRED: u32 = 0x0004_0000;
    /// Services of the account may act for any user that it holds a ticket of.
    pub const TRUSTED_FOR_DELEGATION: u32 = 0x0008_0000;
    /// The account's tickets may not be delegated.
    pub const NOT_DELEGATED: u32 = 0x0010_0000;
    /// Services of the account may get tickets for users without their passwords, [MS-SFU].
    pub const TRUSTED_TO_AUTH_FOR_DELEGATION: u32 = 0x0100_0000;
    /// The password has expired or must be changed, as
    /// `msDS-User-Account-Control-Computed` reports it.
    pub const PASSWORD_EXPIRED: u32 = 0x0080_0000;
}

mod class {
    pub const USER: &str = "user";
    pub const GROUP: &str = "group";
}

const NEVER: [i64; 2] = [0, i64::MAX];

const FILETIME_TO_UNIX: i64 = 11_644_473_600;

const TICKS_PER_SECOND: i128 = 10_000_000;
const NANOS_PER_TICK: u32 = 100;

/// LDAP_SERVER_DOMAIN_SCOPE_OID, which has a DC send no continuation reference and keep a search within the
/// naming context that holds its base, [MS-ADTS] 3.1.1.3.4.1.4. It carries no value.
pub fn domain_scope() -> Control<'static> {
    Control {
        oid: Cow::Borrowed("1.2.840.113556.1.4.1339"),
        critical: false,
        value: None,
    }
}

/// The OID of LDAP_SERVER_NOTIFICATION_OID, [MS-ADTS] 3.1.1.3.4.1.9.
pub const NOTIFICATION: &str = "1.2.840.113556.1.4.528";

/// The change notification control of [MS-ADTS] 3.1.1.3.4.1.9, which is critical and carries no value.
pub fn notification() -> Control<'static> {
    Control {
        oid: Cow::Borrowed(NOTIFICATION),
        critical: true,
        value: None,
    }
}

/// The OID of LDAP_SERVER_DIRSYNC_OID, [MS-ADTS] 3.1.1.3.4.1.3.
pub const DIRSYNC: &str = "1.2.840.113556.1.4.841";

/// The flags of a DirSync request, [MS-ADTS] 3.1.1.3.4.1.3.
pub mod dirsync_flags {
    /// LDAP_DIRSYNC_OBJECT_SECURITY: the client sees only the objects and attributes that it may read, and
    /// needs no right to read the changes of the naming context.
    pub const OBJECT_SECURITY: u32 = 0x0000_0001;
    /// LDAP_DIRSYNC_ANCESTORS_FIRST_ORDER: a parent comes before its children.
    pub const ANCESTORS_FIRST_ORDER: u32 = 0x0000_0800;
    /// LDAP_DIRSYNC_INCREMENTAL_VALUES: a forward link gives only the values that changed.
    pub const INCREMENTAL_VALUES: u32 = 0x8000_0000;
}

/// The DirSync request control of [MS-ADTS] 3.1.1.3.4.1.3, which is critical. Its value is the
/// DirSyncRequestValue of `flags`, `max_bytes` and `cookie`, the cookie of the last response or none for the
/// first. The flags are written as the 32-bit signed INTEGER that their bits make.
pub fn dirsync(flags: u32, max_bytes: u32, cookie: &[u8]) -> Control<'static> {
    let value = Node::Constructed(
        tag::SEQUENCE,
        vec![
            Node::integer(tag::INTEGER, i64::from(flags.cast_signed())),
            Node::integer(tag::INTEGER, i64::from(max_bytes)),
            Node::octets(tag::OCTET_STRING, cookie),
        ],
    );
    Control {
        oid: Cow::Borrowed(DIRSYNC),
        critical: true,
        value: Some(Cow::Owned(value.encode())),
    }
}

/// What the DirSync response control said, [MS-ADTS] 3.1.1.3.4.1.3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirSync {
    /// MoreResults: there are more changes to read, with [`DirSync::cookie`] in the next request.
    pub more: bool,
    /// CookieServer, for the next request.
    pub cookie: Vec<u8>,
}

impl DirSync {
    /// The DirSyncResponseValue of the DirSync control among `controls`, those of a search's done. A done
    /// without the control is [`Error::Missing`].
    pub fn from_controls(controls: &[Control<'_>]) -> Result<DirSync> {
        let value = controls
            .iter()
            .find(|control| control.oid == DIRSYNC)
            .ok_or(Error::Missing("the DirSync response control"))?
            .value
            .as_deref()
            .ok_or(Error::Malformed("a DirSync response without a value"))?;
        let mut outer = ber::Reader::new(value);
        let mut fields = outer
            .constructed(tag::SEQUENCE, "a DirSyncResponseValue")
            .map_err(codec)?;
        let more = fields.integer(tag::INTEGER, "MoreResults").map_err(codec)?;
        fields.integer(tag::INTEGER, "the unused field").map_err(codec)?;
        let cookie = fields.expect(tag::OCTET_STRING, "CookieServer").map_err(codec)?;
        if !fields.is_empty() || !outer.is_empty() {
            return Err(Error::Malformed("a DirSync response with more than its fields"));
        }
        Ok(DirSync {
            more: more != 0,
            cookie: cookie.to_vec(),
        })
    }
}

/// A user's or a computer's account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The entry's DN.
    pub dn: String,
    /// The account's name. A computer's ends with `$`.
    pub sam_account_name: String,
    /// The account's SID.
    pub sid: Sid,
    /// `userAccountControl`, of the bits in [`control`].
    pub user_account_control: u32,
    /// `msDS-User-Account-Control-Computed` of [MS-ADTS] 3.1.1.4.5.17, which
    /// the DC works out as it answers. It holds the lockout and the expiry
    /// of the password.
    pub computed_control: u32,
    /// When the account expires, as a FILETIME of 100 ns intervals from
    /// 1601. `None` is never, which the directory writes as 0 or as
    /// `i64::MAX`.
    pub expires: Option<i64>,
    /// `pwdLastSet`, when the password was last set, as a FILETIME. Zero
    /// or none says it must be changed at the next logon.
    pub password_last_set: Option<i64>,
    /// The RID of the account's primary group.
    pub primary_group: u32,
    /// The account's user principal name, if it has one.
    pub user_principal_name: Option<String>,
}

impl Account {
    /// The attributes that [`Account::from_entry`] reads.
    pub const ATTRIBUTES: &[&str] = &[
        schema::SAM_ACCOUNT_NAME.name(),
        schema::OBJECT_SID.name(),
        schema::USER_ACCOUNT_CONTROL.name(),
        schema::USER_ACCOUNT_CONTROL_COMPUTED.name(),
        schema::ACCOUNT_EXPIRES.name(),
        schema::PWD_LAST_SET.name(),
        schema::PRIMARY_GROUP_ID.name(),
        schema::USER_PRINCIPAL_NAME.name(),
    ];

    /// The filter for the account named `name`, a user's name or a computer's with its `$`.
    pub fn filter(name: &str) -> String {
        named(class::USER, name)
    }

    /// The account that `entry` holds. The entry is read at base scope with [`Account::ATTRIBUTES`], so that
    /// the DC works out the lockout and the expiry of the password as it answers. An attribute that the
    /// account's state rests on and that the entry lacks is [`Error::Missing`], as when the reader may not
    /// read it.
    pub fn from_entry(entry: Entry) -> Result<Account> {
        Ok(Account {
            sam_account_name: required(&entry, schema::SAM_ACCOUNT_NAME)?,
            sid: required(&entry, schema::OBJECT_SID)?,
            user_account_control: required(&entry, schema::USER_ACCOUNT_CONTROL)?.cast_unsigned(),
            computed_control: required(&entry, schema::USER_ACCOUNT_CONTROL_COMPUTED)?.cast_unsigned(),
            expires: optional(&entry, schema::ACCOUNT_EXPIRES)?.filter(|expires| !NEVER.contains(expires)),
            password_last_set: optional(&entry, schema::PWD_LAST_SET)?,
            primary_group: required(&entry, schema::PRIMARY_GROUP_ID)?.cast_unsigned(),
            user_principal_name: optional(&entry, schema::USER_PRINCIPAL_NAME)?,
            dn: entry.dn,
        })
    }

    /// Whether the account may not authenticate.
    pub fn disabled(&self) -> bool {
        self.user_account_control & control::ACCOUNT_DISABLE != 0
    }

    /// Whether the account is locked out now.
    pub fn locked_out(&self) -> bool {
        self.computed_control & control::LOCKOUT != 0
    }

    /// Whether the account's password has expired or must be changed.
    pub fn password_expired(&self) -> bool {
        self.computed_control & control::PASSWORD_EXPIRED != 0
    }

    /// Whether the password must be changed at the next logon, which the
    /// DC also reports as an expired password. An account that logs on with
    /// a smartcard, whose password never expires, or that is a trust
    /// account is exempt, as [MS-ADTS] 3.1.1.4.5.17 has it.
    pub fn must_change_password(&self) -> bool {
        let exempt = control::SMARTCARD_REQUIRED
            | control::DONT_EXPIRE_PASSWORD
            | control::INTERDOMAIN_TRUST_ACCOUNT
            | control::WORKSTATION_TRUST_ACCOUNT
            | control::SERVER_TRUST_ACCOUNT;
        self.user_account_control & exempt == 0 && matches!(self.password_last_set, None | Some(0))
    }

    /// Whether the account has expired at `now`, which is once `now` is
    /// past the moment it expires.
    pub fn expired(&self, now: SystemTime) -> bool {
        self.expires
            .is_some_and(|expires| i128::from(expires) < filetime(now))
    }
}

fn filetime(time: SystemTime) -> i128 {
    let ticks = |span: Duration| {
        i128::from(span.as_secs()) * TICKS_PER_SECOND + i128::from(span.subsec_nanos() / NANOS_PER_TICK)
    };
    let unix = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => ticks(after),
        Err(before) => -ticks(before.duration()),
    };
    unix + i128::from(FILETIME_TO_UNIX) * TICKS_PER_SECOND
}

/// A group's account, which [`Group::from_entry`] reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    /// The entry's DN.
    pub dn: String,
    /// The group's name.
    pub sam_account_name: String,
    /// The group's SID.
    pub sid: Sid,
    /// `groupType`, whose bits say the group's scope and whether it is for
    /// security.
    pub group_type: i32,
}

impl Group {
    /// The attributes that [`Group::from_entry`] reads.
    pub const ATTRIBUTES: &[&str] = &[
        schema::SAM_ACCOUNT_NAME.name(),
        schema::OBJECT_SID.name(),
        schema::GROUP_TYPE.name(),
    ];

    /// The filter for the group named `name`.
    pub fn filter(name: &str) -> String {
        named(class::GROUP, name)
    }

    /// The group that `entry` holds, read with [`Group::ATTRIBUTES`]. An attribute that the entry lacks is
    /// [`Error::Missing`].
    pub fn from_entry(entry: Entry) -> Result<Group> {
        Ok(Group {
            sam_account_name: required(&entry, schema::SAM_ACCOUNT_NAME)?,
            sid: required(&entry, schema::OBJECT_SID)?,
            group_type: required(&entry, schema::GROUP_TYPE)?,
            dn: entry.dn,
        })
    }
}

/// TRUST_DIRECTION_INBOUND of `trustDirection`, [MS-ADTS] 6.1.6.7.12: the trusted domain trusts this one to
/// perform operations such as name lookups and authentication.
pub const TRUST_DIRECTION_INBOUND: u32 = 0x0000_0001;

/// TRUST_DIRECTION_OUTBOUND of `trustDirection`: this domain trusts the trusted domain.
pub const TRUST_DIRECTION_OUTBOUND: u32 = 0x0000_0002;

/// TRUST_ATTRIBUTE_FOREST_TRANSITIVE of `trustAttributes`, [MS-ADTS] 6.1.6.7.9: a trust between the root
/// domains of two forests.
pub const TRUST_ATTRIBUTE_FOREST_TRANSITIVE: u32 = 0x0000_0008;

/// TRUST_ATTRIBUTE_WITHIN_FOREST of `trustAttributes`: the trusted domain is in this domain's forest.
pub const TRUST_ATTRIBUTE_WITHIN_FOREST: u32 = 0x0000_0020;

/// The `trustType` of an Active Directory domain.
pub const TRUST_TYPE_UPLEVEL: u32 = 2;

const FOREST_TRUST_INFO_VERSION: u32 = 1;

const FOREST_TRUST_DOMAIN_INFO: u8 = 2;
const FOREST_TRUST_TOP_LEVEL_NAME: u8 = 0;
const FOREST_TRUST_TOP_LEVEL_NAME_EX: u8 = 1;
const TLN_DISABLED: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;
const NETBIOS_DISABLED: u32 = 0x0000_0004 | 0x0000_0008;

const SID_DISABLED: u32 = 0x0000_0001 | 0x0000_0002;

const TIMESTAMP_LEN: usize = 8;

/// A trust of the domain's, a `trustedDomain` object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trust {
    /// The trusted domain's DNS name, `trustPartner`.
    pub dns_name: String,
    /// Its NetBIOS name, `flatName`.
    pub netbios_name: Option<String>,
    /// Its SID, `securityIdentifier`.
    pub sid: Option<Sid>,
    /// `trustDirection`: 1 inbound, 2 outbound, 3 both.
    pub direction: u32,
    /// `trustType`: 1 a domain before Active Directory, 2 an Active
    /// Directory domain, 3 a Kerberos realm.
    pub kind: u32,
    /// `trustAttributes`.
    pub attributes: u32,
    /// The domains of the other forest, from `msDS-TrustForestTrustInfo`, which a forest trust holds on the
    /// forest root's DC.
    pub forest: Vec<ForestDomain>,
}

impl Trust {
    /// The attributes that [`Trust::from_entry`] reads.
    pub const ATTRIBUTES: &[&str] = &[
        schema::TRUST_PARTNER.name(),
        schema::FLAT_NAME.name(),
        schema::SECURITY_IDENTIFIER.name(),
        schema::TRUST_DIRECTION.name(),
        schema::TRUST_TYPE.name(),
        schema::TRUST_ATTRIBUTES.name(),
        schema::TRUST_FOREST_TRUST_INFO.name(),
    ];

    /// The filter for the `trustedDomain` objects of [MS-ADSC].
    pub const FILTER: &str = "(objectClass=trustedDomain)";

    /// The container of the domain whose naming context is `base` that holds its trusts, its `CN=System`, as
    /// [MS-ADTS] 6.1.6.7 has it. The trusts are the objects one level below.
    pub fn container(base: &str) -> String {
        format!("CN=System,{base}")
    }

    /// The trust that `entry` holds, read with [`Trust::ATTRIBUTES`]. Only `trustPartner` must be there, and
    /// a number that is not is 0. A forest's trust information that does not decode is refused.
    pub fn from_entry(entry: &Entry) -> Result<Trust> {
        let number =
            |attribute| -> Result<u32> { Ok(optional(entry, attribute)?.map_or(0, i32::cast_unsigned)) };
        let forest = match optional(entry, schema::TRUST_FOREST_TRUST_INFO)? {
            Some(bytes) => forest_domains(&bytes)?,
            None => Vec::new(),
        };
        Ok(Trust {
            dns_name: required(entry, schema::TRUST_PARTNER)?,
            netbios_name: optional(entry, schema::FLAT_NAME)?,
            sid: optional(entry, schema::SECURITY_IDENTIFIER)?,
            direction: number(schema::TRUST_DIRECTION)?,
            kind: number(schema::TRUST_TYPE)?,
            attributes: number(schema::TRUST_ATTRIBUTES)?,
            forest,
        })
    }

    /// Whether the trusted domain trusts this one, so that this domain's accounts can authenticate there.
    pub fn trusts_us(&self) -> bool {
        self.direction & TRUST_DIRECTION_INBOUND != 0
    }

    /// Whether the trust is to the root domain of another forest, whose domains [`Trust::forest`] lists.
    pub fn is_forest(&self) -> bool {
        self.attributes & TRUST_ATTRIBUTE_FOREST_TRANSITIVE != 0
    }
}

/// A domain of another forest, as a forest trust's `msDS-TrustForestTrustInfo` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForestDomain {
    /// The domain's DNS name.
    pub dns_name: String,
    /// Its NetBIOS name.
    pub netbios_name: String,
    /// Its SID.
    pub sid: Sid,
    /// The record's flags: LSA_SID_DISABLED_ADMIN 0x1, LSA_SID_DISABLED_CONFLICT 0x2, LSA_NB_DISABLED_ADMIN
    /// 0x4 and LSA_NB_DISABLED_CONFLICT 0x8.
    pub flags: u32,
    routed: bool,
}

impl ForestDomain {
    /// Whether the forest routes the domain's names and SIDs, [MS-ADTS] 6.1.6.9.3.2. An enabled top-level
    /// name of the forest must hold the domain's DNS name, and no disabled top-level name and no enabled
    /// exclusion may hold it. Neither the domain's record nor the record of a domain above it may be disabled
    /// for SIDs, which an administrator or a conflict with another trust may do.
    pub fn enabled(&self) -> bool {
        self.routed
    }

    /// Whether the forest also routes the domain's NetBIOS name, which a flag of its record may disable
    /// alone.
    pub fn netbios_enabled(&self) -> bool {
        self.routed && self.flags & NETBIOS_DISABLED == 0
    }
}

/// The domains that `bytes`, a value of `msDS-TrustForestTrustInfo`, lists, [MS-ADTS] 6.1.6.9.3.
///
/// The value is its version, 1, and its count of records, and then each record as its length, its flags, its
/// timestamp, its type and its data. A top-level name's record and an exclusion's hold the name after its
/// length. A domain's record, of type ForestTrustDomainInfo, holds the domain's SID, DNS name and NetBIOS
/// name in that order, each after its length. Each name is UTF-8. Every number is four bytes little-endian
/// but the timestamp, which is eight, and nothing is padded. Records of the types that name no domain are
/// passed over. A value with bytes to spare, at its end or in a record that names a domain, is refused.
/// Whether the forest routes each domain comes from all of the records together, as [`ForestDomain::enabled`]
/// says.
pub fn forest_domains(bytes: &[u8]) -> Result<Vec<ForestDomain>> {
    let mut value = Reader(bytes);
    if value.u32()? != FOREST_TRUST_INFO_VERSION {
        return Err(Error::Malformed(
            "a forest's trust information of another version",
        ));
    }
    let count = value.u32()?;
    let mut names: Vec<(String, u32)> = Vec::new();
    let mut exclusions: Vec<(String, u32)> = Vec::new();
    let mut domains = Vec::new();
    for _ in 0..count {
        let length = value.u32()?;
        let mut record = Reader(value.take(length)?);
        let flags = record.u32()?;
        record.take(TIMESTAMP_LEN as u32)?;
        let kind = record.take(1)?[0];
        match kind {
            FOREST_TRUST_TOP_LEVEL_NAME | FOREST_TRUST_TOP_LEVEL_NAME_EX => {
                let name = record.text()?;
                if !record.0.is_empty() {
                    return Err(Error::Malformed("a forest's name record with bytes to spare"));
                }
                if kind == FOREST_TRUST_TOP_LEVEL_NAME {
                    names.push((name, flags));
                } else {
                    exclusions.push((name, flags));
                }
            }
            FOREST_TRUST_DOMAIN_INFO => {
                let sid_length = record.u32()?;
                let sid = Sid::from_bytes(record.take(sid_length)?)?;
                let dns_name = record.text()?;
                let netbios_name = record.text()?;
                if !record.0.is_empty() {
                    return Err(Error::Malformed("a forest's domain record with bytes to spare"));
                }
                domains.push(ForestDomain {
                    dns_name,
                    netbios_name,
                    sid,
                    flags,
                    routed: false,
                });
            }
            _ => {}
        }
    }
    if !value.0.is_empty() {
        return Err(Error::Malformed(
            "a forest's trust information with bytes to spare",
        ));
    }
    let disabled: Vec<String> = domains
        .iter()
        .filter(|domain| domain.flags & SID_DISABLED != 0)
        .map(|domain| domain.dns_name.clone())
        .collect();
    for domain in &mut domains {
        let name = &domain.dns_name;
        let held = |(root, _): &&(String, u32)| is_in_domain(name, root);
        domain.routed = domain.flags & SID_DISABLED == 0
            && names
                .iter()
                .filter(held)
                .any(|(_, flags)| flags & TLN_DISABLED == 0)
            && !names
                .iter()
                .filter(held)
                .any(|(_, flags)| flags & TLN_DISABLED != 0)
            && !exclusions
                .iter()
                .filter(held)
                .any(|(_, flags)| flags & TLN_DISABLED == 0)
            && !disabled.iter().any(|above| is_in_domain(name, above));
    }
    Ok(domains)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: u32) -> Result<&'a [u8]> {
        let count =
            usize::try_from(count).map_err(|_| Error::Malformed("a length past the address space"))?;
        let (taken, rest) = self
            .0
            .split_at_checked(count)
            .ok_or(Error::Malformed("a forest's trust information cut short"))?;
        self.0 = rest;
        Ok(taken)
    }

    fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(size_of::<u32>() as u32)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap_or_default()))
    }

    fn text(&mut self) -> Result<String> {
        let length = self.u32()?;
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| Error::Malformed("a forest's domain name that is not UTF-8"))
    }
}

/// A domain of this forest, as the `crossRef` object of its naming context in the configuration's
/// `CN=Partitions` gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForestMember {
    /// The domain's DNS name, `dnsRoot`.
    pub dns_name: String,
    /// Its NetBIOS name, `nETBIOSName`.
    pub netbios_name: String,
}

impl ForestMember {
    /// The attributes that [`ForestMember::from_entry`] reads.
    pub const ATTRIBUTES: &[&str] = &[schema::DNS_ROOT.name(), schema::NETBIOS_NAME.name()];

    /// The filter for the `crossRef` objects of the forest's domains: those whose `systemFlags` hold both
    /// FLAG_CR_NTDS_NC, 0x1, and FLAG_CR_NTDS_DOMAIN, 0x2, through the matching rule of a bitwise AND.
    pub const FILTER: &str = "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=3))";

    /// The container of the forest's `crossRef` objects, `CN=Partitions` of the configuration naming context
    /// `configuration`. The objects are one level below.
    pub fn container(configuration: &str) -> String {
        format!("CN=Partitions,{configuration}")
    }

    /// The domain that `entry` holds, read with [`ForestMember::ATTRIBUTES`]. Both names must be there.
    pub fn from_entry(entry: &Entry) -> Result<ForestMember> {
        Ok(ForestMember {
            dns_name: required(entry, schema::DNS_ROOT)?,
            netbios_name: required(entry, schema::NETBIOS_NAME)?,
        })
    }
}

/// The SIDs of the groups that the object of `entry` is in, directly or through other groups, its primary
/// group among them. This is `tokenGroups` of [MS-ADTS] 3.1.1.4.5.19, which the DC works out and gives only
/// to a search of the object itself. An entry without it is [`Error::Missing`], as from a DC that no global
/// catalog answers.
pub fn token_groups(entry: &Entry) -> Result<Vec<Sid>> {
    if entry.get(schema::TOKEN_GROUPS.name()).is_none() {
        return Err(Error::Missing(schema::TOKEN_GROUPS.name()));
    }
    schema::TOKEN_GROUPS.values(entry).map_err(codec)
}

fn named(class: &str, name: &str) -> String {
    format!(
        "(&(objectClass={class})({}={}))",
        schema::SAM_ACCOUNT_NAME.name(),
        escape(name)
    )
}

/// The DNS name of the domain whose naming context is `naming_context`, whose RDNs are each `DC=` and a
/// label, [MS-ADTS] 3.1.1.1.5, or `None` where the DN is not of that form. The DN is read as
/// [`Dn::parse_received`] reads a DN that a server sent.
pub fn dns_name(naming_context: &str) -> Option<String> {
    let dn = Dn::parse_received(naming_context).ok()?;
    let mut labels = Vec::with_capacity(dn.rdns.len());
    for rdn in &dn.rdns {
        let [value] = &rdn.values[..] else {
            return None;
        };
        if !value.attribute.eq_ignore_ascii_case("DC") || value.ber || value.value.is_empty() {
            return None;
        }
        labels.push(std::str::from_utf8(&value.value).ok()?.to_ascii_lowercase());
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

/// The time of a `currentTime` of the root DSE, [MS-ADTS] 3.1.1.3.2.2, as seconds since the Unix epoch. A DC
/// writes it as a Generalized Time of RFC 4517 §3.3.13 in UTC, `YYYYMMDDHHMMSS` with a fraction of a second
/// and `Z`, and the fraction is passed over. A time with an offset from UTC is refused. The leap second that
/// §3.3.13 writes as second 60 is the first second of the next minute, since Unix time counts no leap
/// seconds.
pub fn current_time(value: &str) -> Result<i64> {
    syntax::unix_time(value.as_bytes()).ok_or(Error::Malformed(
        "a currentTime that is not a Generalized Time in UTC",
    ))
}

/// `value` with the characters that RFC 4515 §3 reserves in a filter
/// written as a backslash and two hex digits.
pub fn escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '*' | '(' | ')' | '\\' | '\0' => {
                escaped.push_str(&format!("\\{:02x}", u32::from(character)));
            }
            other => escaped.push(other),
        }
    }
    escaped
}

pub(crate) fn required<S: Syntax>(entry: &Entry, attribute: AttributeType<S>) -> Result<S::Value> {
    optional(entry, attribute)?.ok_or(Error::Missing(attribute.name()))
}

pub(crate) fn optional<S: Syntax>(entry: &Entry, attribute: AttributeType<S>) -> Result<Option<S::Value>> {
    attribute.first(entry).map_err(codec)
}
