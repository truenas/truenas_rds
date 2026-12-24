// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The attributes of Active Directory's schema that this workspace reads, each with its syntax.
//!
//! Active Directory speaks plain LDAP. What it adds is its schema, whose syntaxes [MS-ADTS] 3.1.1.2.2.2 lists
//! with the form that each takes over LDAP. A SID travels in its binary form, a GUID as 16 bytes, and a word
//! of flags or a FILETIME as a number in decimal text. Each constant below is one attribute and its syntax,
//! as the schema's `attributeSchema` object gives it, so that its values decode as that syntax says.
//! [`ATTRIBUTES`] is the same table as names and `attributeSyntax` OIDs.

use truenas_ldap::syntax::{self, DirectoryString, Syntax};

use crate::Sid;

const GUID_LEN: usize = 16;

/// Integer and Enumeration (2.5.5.9): a signed 32-bit number, written as an INTEGER of RFC 2252 §6.16. A word
/// of flags such as `userAccountControl` has this syntax, and a flag in its top bit makes the number
/// negative.
#[derive(Clone, Copy, Debug)]
pub struct Integer;

impl Syntax for Integer {
    const OID: &'static str = "2.5.5.9";
    type Value = i32;

    fn decode(value: &[u8]) -> truenas_ldap::Result<i32> {
        let number = syntax::decimal(value, "an Integer not written as RFC 2252 §6.16 has it")?;
        i32::try_from(number).map_err(|_| truenas_ldap::Error::Malformed("an Integer past 32 bits"))
    }
}

/// LargeInteger (2.5.5.16): a signed 64-bit number, written as [`Integer`] is. A FILETIME of [MS-DTYP] 2.3.3,
/// such as `pwdLastSet`, has this syntax.
#[derive(Clone, Copy, Debug)]
pub struct LargeInteger;

impl Syntax for LargeInteger {
    const OID: &'static str = "2.5.5.16";
    type Value = i64;

    fn decode(value: &[u8]) -> truenas_ldap::Result<i64> {
        syntax::decimal(value, "a LargeInteger not written as RFC 2252 §6.16 has it")
    }
}

/// String(Unicode) (2.5.5.12): a Directory String of RFC 2252 §6.10, which is UTF-8.
#[derive(Clone, Copy, Debug)]
pub struct UnicodeString;

impl Syntax for UnicodeString {
    const OID: &'static str = "2.5.5.12";
    type Value = String;

    fn decode(value: &[u8]) -> truenas_ldap::Result<String> {
        DirectoryString::decode(value)
    }
}

/// String(Sid) (2.5.5.17): a SID in the binary form of [MS-DTYP] 2.4.2.2, [MS-ADTS] 3.1.1.2.2.2.7.
#[derive(Clone, Copy, Debug)]
pub struct SidString;

impl Syntax for SidString {
    const OID: &'static str = "2.5.5.17";
    type Value = Sid;

    fn decode(value: &[u8]) -> truenas_ldap::Result<Sid> {
        Sid::from_bytes(value).map_err(|_| truenas_ldap::Error::Malformed("a SID that does not decode"))
    }
}

/// String(Octet) (2.5.5.10): bytes, as `msDS-TrustForestTrustInfo` holds them.
#[derive(Clone, Copy, Debug)]
pub struct Octets;

impl Syntax for Octets {
    const OID: &'static str = "2.5.5.10";
    type Value = Vec<u8>;

    fn decode(value: &[u8]) -> truenas_ldap::Result<Vec<u8>> {
        Ok(value.to_vec())
    }
}

/// String(Octet) (2.5.5.10) that holds a GUID, the 16 bytes of [MS-DTYP] 2.3.4, as `objectGUID` does.
#[derive(Clone, Copy, Debug)]
pub struct Guid;

impl Syntax for Guid {
    const OID: &'static str = "2.5.5.10";
    type Value = [u8; GUID_LEN];

    fn decode(value: &[u8]) -> truenas_ldap::Result<[u8; GUID_LEN]> {
        value
            .try_into()
            .map_err(|_| truenas_ldap::Error::Malformed("a GUID that is not 16 bytes"))
    }
}

truenas_ldap::attribute_types! {
    /// When the account expires, as a FILETIME. Both 0 and `i64::MAX` say never.
    ACCOUNT_EXPIRES: LargeInteger = "accountExpires";
    /// The other DNS names of a computer, [MS-ADTS] 3.1.1.5.3.1.1.3.
    ADDITIONAL_DNS_HOST_NAME: UnicodeString = "msDS-AdditionalDnsHostName";
    /// The account's display name.
    DISPLAY_NAME: UnicodeString = "displayName";
    /// The DNS name of a computer, [MS-ADA1] 2.185.
    DNS_HOST_NAME: UnicodeString = "dNSHostName";
    /// The DNS name of a naming context, on its `crossRef`.
    DNS_ROOT: UnicodeString = "dnsRoot";
    /// A trusted domain's NetBIOS name.
    FLAT_NAME: UnicodeString = "flatName";
    /// A group's scope and whether it is for security, [MS-ADTS] 2.2.12.
    GROUP_TYPE: Integer = "groupType";
    /// The version of the account's current keys, which the DC works out as it answers, [MS-ADA2] 2.365.
    KEY_VERSION_NUMBER: Integer = "msDS-KeyVersionNumber";
    /// The object's GUID, which never changes.
    OBJECT_GUID: Guid = "objectGUID";
    /// The SID of an account, a group or a domain.
    OBJECT_SID: SidString = "objectSid";
    /// A domain's NetBIOS name, on the `crossRef` of its naming context.
    NETBIOS_NAME: UnicodeString = "nETBIOSName";
    /// A computer's operating system, [MS-ADA3] 2.53.
    OPERATING_SYSTEM: UnicodeString = "operatingSystem";
    /// The version of a computer's operating system, [MS-ADA3] 2.56.
    OPERATING_SYSTEM_VERSION: UnicodeString = "operatingSystemVersion";
    /// The RID of the account's primary group.
    PRIMARY_GROUP_ID: Integer = "primaryGroupID";
    /// When the password was last set, as a FILETIME.
    PWD_LAST_SET: LargeInteger = "pwdLastSet";
    /// The name of an account or a group.
    SAM_ACCOUNT_NAME: UnicodeString = "sAMAccountName";
    /// A trusted domain's SID.
    SECURITY_IDENTIFIER: SidString = "securityIdentifier";
    /// The SIDs that an account or a group held in the domains that it was migrated from, which a DC resolves
    /// to it, [MS-LSAT] 3.1.1.1.7.
    SID_HISTORY: SidString = "sIDHistory";
    /// The account's service principal names, [MS-ADA3] 2.253.
    SERVICE_PRINCIPAL_NAME: UnicodeString = "servicePrincipalName";
    /// The encryption types that the account's keys may be of, [MS-ADA2] 2.481 and [MS-KILE] 2.2.7.
    SUPPORTED_ENCRYPTION_TYPES: Integer = "msDS-SupportedEncryptionTypes";
    /// The SIDs of the groups that an object is in, [MS-ADTS] 3.1.1.4.5.19.
    TOKEN_GROUPS: SidString = "tokenGroups";
    /// The SIDs of the groups that an object is in, which a DC gives without a global catalog, [MS-ADTS]
    /// 3.1.1.4.5.19.
    TOKEN_GROUPS_NO_GC_ACCEPTABLE: SidString = "tokenGroupsNoGCAcceptable";
    /// The flags of a trust, [MS-ADTS] 6.1.6.7.9.
    TRUST_ATTRIBUTES: Integer = "trustAttributes";
    /// The domains of the forest that a forest trust reaches, [MS-ADTS] 6.1.6.9.3.
    TRUST_FOREST_TRUST_INFO: Octets = "msDS-TrustForestTrustInfo";
    /// A trust's direction: 1 inbound, 2 outbound, 3 both.
    TRUST_DIRECTION: Integer = "trustDirection";
    /// A trusted domain's DNS name.
    TRUST_PARTNER: UnicodeString = "trustPartner";
    /// A trust's type: 1 a domain before Active Directory, 2 an Active Directory domain, 3 a Kerberos realm.
    TRUST_TYPE: Integer = "trustType";
    /// The account's flags, [MS-ADTS] 2.2.16.
    USER_ACCOUNT_CONTROL: Integer = "userAccountControl";
    /// The flags that the DC works out as it answers, [MS-ADTS] 3.1.1.4.5.17.
    USER_ACCOUNT_CONTROL_COMPUTED: Integer = "msDS-User-Account-Control-Computed";
    /// The account's password, which may only be written, [MS-ADA3] 2.332 and [MS-ADTS] 3.1.1.3.1.5.1.
    UNICODE_PWD: Octets = "unicodePwd";
    /// The account's user principal name.
    USER_PRINCIPAL_NAME: UnicodeString = "userPrincipalName";
}
