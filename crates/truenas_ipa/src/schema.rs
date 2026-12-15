// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The attributes of FreeIPA's schema that this crate reads, each with the syntax of RFC 4517 that the
//! schema gives it.
//!
//! FreeIPA speaks plain LDAP, and its syntaxes are the common ones. What is its own is which syntax each
//! attribute has. A SID is text of IA5, a principal is IA5 and not a Directory String, and the CA
//! certificates are an Octet String that travels with the `;binary` option of RFC 4522. Each constant below
//! is one attribute and its syntax, and [`ATTRIBUTES`] is the same table as names and syntax OIDs.

use truenas_ldap::syntax::{
    DirectoryString, DistinguishedName, GeneralizedTime, Ia5String, Integer, OctetString,
};

truenas_ldap::attribute_types! {
    /// The domain's CA certificates in DER, asked for with the `;binary` option.
    CA_CERTIFICATE: OctetString = "cACertificate;binary";
    /// A common name, which is the DNS name of the domain in its trust configuration.
    CN: DirectoryString = "cn";
    /// A host's name.
    FQDN: DirectoryString = "fqdn";
    /// The first id of a range.
    IPA_BASE_ID: Integer = "ipaBaseID";
    /// How many ids a range holds.
    IPA_ID_RANGE_SIZE: Integer = "ipaIDRangeSize";
    /// Whether the domain trusts a CA certificate: `trusted`, `distrusted` or `unknown`.
    IPA_KEY_TRUST: DirectoryString = "ipaKeyTrust";
    /// The domain's NetBIOS name.
    IPA_NT_FLAT_NAME: DirectoryString = "ipaNTFlatName";
    /// A SID in the text form of [MS-DTYP] 2.4.2.1.
    IPA_NT_SECURITY_IDENTIFIER: Ia5String = "ipaNTSecurityIdentifier";
    /// A principal's canonical name.
    KRB_CANONICAL_NAME: Ia5String = "krbCanonicalName";
    /// When the principal's keys were last set, which a principal without keys lacks.
    KRB_LAST_PWD_CHANGE: GeneralizedTime = "krbLastPwdChange";
    /// A principal's names.
    KRB_PRINCIPAL_NAME: Ia5String = "krbPrincipalName";
    /// The DNs of the hosts that manage an entry.
    MANAGED_BY: DistinguishedName = "managedBy";
}
