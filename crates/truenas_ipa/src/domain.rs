// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ops::RangeInclusive;

use truenas_krb5::{KeySpec, Keytab};
use truenas_ldap::{Attribute, Entry, Extended, Modification};

use crate::error::{Error, Result};
use crate::getkeytab::{self, Key, Reply};
use crate::{names, schema};

const DNA_MAGIC: &[u8] = b"-1";
const AUTOGENERATE: &[u8] = b"autogenerate";
const MAGIC_REGEN: &[u8] = b"MagicRegen";

const HOST_CLASSES: &[&[u8]] = &[
    b"ipaobject",
    b"nshost",
    b"ipahost",
    b"pkiuser",
    b"ipaservice",
    b"krbprincipalaux",
    b"krbprincipal",
    b"ieee802device",
    b"ipasshhost",
];

const SERVICE_CLASSES: &[&[u8]] = &[
    b"krbprincipal",
    b"krbprincipalaux",
    b"krbticketpolicyaux",
    b"ipaobject",
    b"ipaservice",
    b"pkiuser",
    b"ipakrbprincipal",
];

const SMB_CLASSES: &[&[u8]] = &[b"ipaidobject", b"posixaccount"];

const PRINCIPAL_CLASSES: &[&[u8]] = &[b"krbprincipalaux", b"krbprincipal"];

fn attribute(name: &str, values: &[&[u8]]) -> Attribute {
    Attribute {
        name: name.into(),
        values: values.iter().map(|value| value.to_vec()).collect(),
    }
}

fn malformed(entry: &Entry, err: truenas_ldap::Error) -> Error {
    Error::Malformed(format!("{}: {err}", entry.dn))
}

/// A FreeIPA domain: its Kerberos realm and the DN that its directory is rooted at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    realm: String,
    base: String,
}

impl Domain {
    /// The domain of the realm `realm`, whose directory is rooted at `base`. IPA's `default.conf` names both.
    pub fn new(realm: &str, base: &str) -> Result<Domain> {
        names::realm(realm)?;
        Ok(Domain {
            realm: realm.into(),
            base: base.into(),
        })
    }

    /// The domain's realm.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The DN the domain's directory is rooted at.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// The DN of the entry of the host `fqdn`.
    pub fn host_dn(&self, fqdn: &str) -> String {
        format!("fqdn={fqdn},cn=computers,cn=accounts,{}", self.base)
    }

    /// The DN of the entry of the service `principal`, which has its realm.
    pub fn service_dn(&self, principal: &str) -> String {
        format!(
            "krbprincipalname={principal},cn=services,cn=accounts,{}",
            self.base
        )
    }

    /// The DN of the entry that makes the host `fqdn` one of the domain's IPA servers, under
    /// `cn=masters,cn=ipa,cn=etc`.
    pub fn server_dn(&self, fqdn: &str) -> String {
        format!("cn={fqdn},cn=masters,cn=ipa,cn=etc,{}", self.base)
    }

    /// The principal `<kind>/<fqdn>@<realm>`, which is the host's own where `kind` is `host`.
    pub fn principal_of(&self, kind: &str, fqdn: &str) -> String {
        format!("{kind}/{fqdn}@{}", self.realm)
    }

    /// The container of the services, and the filter for those of the host `fqdn`.
    pub fn services_of(&self, fqdn: &str) -> (String, String) {
        (
            format!("cn=services,cn=accounts,{}", self.base),
            format!("(krbPrincipalName=*/{fqdn}@{})", self.realm),
        )
    }

    /// The store of the domain's CA certificates, and the filter for the certificates in it.
    pub fn certificate_store(&self) -> (String, &'static str) {
        (
            format!("cn=certificates,cn=ipa,cn=etc,{}", self.base),
            "(&(objectClass=ipaCertificate)(objectClass=pkiCA))",
        )
    }

    /// The one entry that holds the domain's CA certificate where the store does not exist.
    pub fn certificate_entry(&self) -> String {
        format!("cn=CAcert,cn=ipa,cn=etc,{}", self.base)
    }

    /// The container of the trust configuration that `ipa-adtrust-install` writes, and the filter for the
    /// domain's own entry in it.
    pub fn trust_configuration(&self) -> (String, &'static str) {
        (
            format!("cn=ad,cn=etc,{}", self.base),
            "(objectClass=ipaNTDomainAttrs)",
        )
    }

    /// The DN of the domain's own range of ids, `<realm>_id_range`.
    pub fn id_range_dn(&self) -> String {
        format!("cn={}_id_range,cn=ranges,cn=etc,{}", self.realm, self.base)
    }

    /// The entry that `host_add` writes for the host `fqdn`, with its principal.
    pub fn host_entry(&self, fqdn: &str) -> Vec<Attribute> {
        let dn = self.host_dn(fqdn);
        let principal = self.principal_of("host", fqdn);
        let short = fqdn.split('.').next().unwrap_or(fqdn);
        vec![
            attribute("objectClass", HOST_CLASSES),
            attribute("fqdn", &[fqdn.as_bytes()]),
            attribute("cn", &[fqdn.as_bytes()]),
            attribute("serverHostName", &[short.as_bytes()]),
            attribute("krbPrincipalName", &[principal.as_bytes()]),
            attribute("krbCanonicalName", &[principal.as_bytes()]),
            attribute("managedBy", &[dn.as_bytes()]),
            attribute("ipaUniqueID", &[AUTOGENERATE]),
        ]
    }

    /// The changes that give the entry of the host `fqdn`, whose object classes are `classes`, its principal,
    /// as `join` does for a host made for enrollment with a one-time password.
    pub fn principal_changes(&self, fqdn: &str, classes: &[Vec<u8>]) -> Vec<Modification> {
        let principal = self.principal_of("host", fqdn);
        let mut changes = Vec::new();
        for class in PRINCIPAL_CLASSES {
            if !classes.iter().any(|held| held.eq_ignore_ascii_case(class)) {
                changes.push(Modification::Add(attribute("objectClass", &[class])));
            }
        }
        for name in ["krbPrincipalName", "krbCanonicalName"] {
            changes.push(Modification::Add(attribute(name, &[principal.as_bytes()])));
        }
        changes
    }

    /// The entry that `service_add` writes for the service `principal` of the host whose entry is `host_dn`.
    pub fn service_entry(&self, principal: &str, host_dn: &str) -> Vec<Attribute> {
        vec![
            attribute("objectClass", SERVICE_CLASSES),
            attribute("krbPrincipalName", &[principal.as_bytes()]),
            attribute("krbCanonicalName", &[principal.as_bytes()]),
            attribute("ipaKrbPrincipalAlias", &[principal.as_bytes()]),
            attribute("managedBy", &[host_dn.as_bytes()]),
            attribute("ipaUniqueID", &[AUTOGENERATE]),
        ]
    }

    /// The entry that `service_add_smb` writes for the SMB service of the host `fqdn`, whose entry is
    /// `host_dn`. The service is a POSIX account that the domain gives ids and a SID, and its second
    /// principal is the account `<netbios_name>$@<realm>`.
    pub fn smb_service_entry(&self, fqdn: &str, netbios_name: &str, host_dn: &str) -> Vec<Attribute> {
        let principal = self.principal_of("cifs", fqdn);
        let account = format!("{netbios_name}$");
        let alias = format!("{account}@{}", self.realm);
        let spn = format!("cifs/{fqdn}");
        let classes: Vec<&[u8]> = SERVICE_CLASSES.iter().chain(SMB_CLASSES).copied().collect();
        vec![
            attribute("objectClass", &classes),
            attribute("krbPrincipalName", &[principal.as_bytes(), alias.as_bytes()]),
            attribute("krbCanonicalName", &[principal.as_bytes()]),
            attribute("ipaKrbPrincipalAlias", &[principal.as_bytes()]),
            attribute("uid", &[spn.as_bytes(), account.as_bytes()]),
            attribute("cn", &[netbios_name.as_bytes()]),
            attribute("homeDirectory", &[b"/dev/null"]),
            attribute("uidNumber", &[DNA_MAGIC]),
            attribute("gidNumber", &[DNA_MAGIC]),
            attribute("managedBy", &[host_dn.as_bytes()]),
            attribute("ipaUniqueID", &[AUTOGENERATE]),
        ]
    }
}

/// The change that makes the domain derive the NT hash of an SMB service from its RC4 key, as
/// `ipa-client-samba` does after making the keys.
pub fn nt_hash_regeneration() -> Vec<Modification> {
    vec![Modification::Add(attribute("ipaNTHash", &[MAGIC_REGEN]))]
}

/// The changes that clear a principal's keys, as IPA's `remove_principal_key` does.
pub fn key_removal() -> Vec<Modification> {
    vec![
        Modification::Replace(attribute("krbPrincipalKey", &[])),
        Modification::Replace(attribute("krbLastPwdChange", &[])),
    ]
}

/// The attributes that [`ca_certificates`] reads.
pub const CERTIFICATE_ATTRIBUTES: &[&str] = &[schema::IPA_KEY_TRUST.name(), schema::CA_CERTIFICATE.name()];

/// The CA certificates in DER of the store's `entries` that the domain has not marked distrusted. IPA
/// writes `ipaKeyTrust` as `trusted`, `distrusted` or `unknown`, and leaves it out where no one said.
pub fn ca_certificates(entries: &[Entry]) -> Result<Vec<Vec<u8>>> {
    let mut certificates = Vec::new();
    for entry in entries {
        let trust = schema::IPA_KEY_TRUST
            .first(entry)
            .map_err(|err| malformed(entry, err))?;
        if trust.is_some_and(|trust| trust.eq_ignore_ascii_case("distrusted")) {
            continue;
        }
        certificates.extend(
            schema::CA_CERTIFICATE
                .values(entry)
                .map_err(|err| malformed(entry, err))?,
        );
    }
    Ok(certificates)
}

/// A host's entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// The entry's DN, which is
    /// `fqdn=<name>,cn=computers,cn=accounts,<base>`.
    pub dn: String,
    /// The host's name.
    pub fqdn: String,
    /// The host's principal `host/<name>@<realm>`, if the entry has one.
    pub principal: Option<String>,
    /// Whether the KDC holds keys for the principal, as far as the
    /// connection is allowed to see.
    pub has_keys: bool,
}

impl Host {
    /// The attributes that [`Host::from_entry`] reads.
    pub const ATTRIBUTES: &[&str] = &[
        schema::FQDN.name(),
        schema::KRB_CANONICAL_NAME.name(),
        schema::KRB_PRINCIPAL_NAME.name(),
        schema::KRB_LAST_PWD_CHANGE.name(),
    ];

    /// The host that `entry` holds, read with [`Host::ATTRIBUTES`] for the host `fqdn`. The principal is the
    /// canonical name where the entry has one.
    pub fn from_entry(entry: Entry, fqdn: &str) -> Result<Host> {
        let read =
            |result: truenas_ldap::Result<Option<String>>| result.map_err(|err| malformed(&entry, err));
        let canonical = read(schema::KRB_CANONICAL_NAME.first(&entry))?;
        let principal = match canonical {
            Some(canonical) => Some(canonical),
            None => read(schema::KRB_PRINCIPAL_NAME.first(&entry))?,
        };
        Ok(Host {
            fqdn: read(schema::FQDN.first(&entry))?.unwrap_or_else(|| fqdn.to_owned()),
            principal,
            has_keys: read(schema::KRB_LAST_PWD_CHANGE.first(&entry))?.is_some(),
            dn: entry.dn,
        })
    }
}

/// A service's entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    /// The entry's DN, which is
    /// `krbprincipalname=<principal>,cn=services,cn=accounts,<base>`.
    pub dn: String,
    /// The service's principal `<service>/<host>@<realm>`.
    pub principal: String,
    /// Whether the KDC holds keys for the principal, as far as the
    /// connection is allowed to see.
    pub has_keys: bool,
    /// The DNs of the hosts that manage the service.
    pub managed_by: Vec<String>,
}

impl Service {
    /// The attributes that [`Service::from_entry`] reads.
    pub const ATTRIBUTES: &[&str] = &[
        schema::KRB_CANONICAL_NAME.name(),
        schema::KRB_PRINCIPAL_NAME.name(),
        schema::KRB_LAST_PWD_CHANGE.name(),
        schema::MANAGED_BY.name(),
    ];

    /// The service that `entry` holds, read with [`Service::ATTRIBUTES`] for the service `principal`. The
    /// principal is the canonical name where the entry has one.
    pub fn from_entry(entry: Entry, principal: &str) -> Result<Service> {
        let canonical = schema::KRB_CANONICAL_NAME
            .first(&entry)
            .map_err(|err| malformed(&entry, err))?;
        let has_keys = schema::KRB_LAST_PWD_CHANGE
            .first(&entry)
            .map_err(|err| malformed(&entry, err))?
            .is_some();
        let managed_by = schema::MANAGED_BY
            .values(&entry)
            .map_err(|err| malformed(&entry, err))?;
        Ok(Service {
            principal: canonical.unwrap_or_else(|| principal.to_owned()),
            has_keys,
            managed_by,
            dn: entry.dn,
        })
    }
}

/// A principal's keys as the keytab operation returned them.
#[derive(Clone, Debug)]
pub struct Keys {
    /// The principal, with its realm.
    pub principal: String,
    /// The key version.
    pub vno: u32,
    /// The keys, one for each enctype.
    pub keys: Vec<Key>,
}

impl Keys {
    /// The keys of `principal` in `response`, the response of the keytab operation, whose reply comes as a
    /// control of the operation's own OID on an otherwise empty response.
    pub fn from_response(principal: &str, response: &Extended) -> Result<Keys> {
        let reply = response
            .controls
            .iter()
            .find(|control| control.oid == getkeytab::OID)
            .and_then(|control| control.value.as_deref())
            .ok_or_else(|| Error::Malformed("the response holds no keytab reply".into()))
            .and_then(Reply::decode)?;
        let vno = u32::try_from(reply.vno)
            .map_err(|_| Error::Malformed(format!("a key version of {}", reply.vno)))?;
        Ok(Keys {
            principal: principal.to_owned(),
            vno,
            keys: reply.keys,
        })
    }

    /// Write each key into `keytab` for the principal at the key version.
    pub fn add_to(&self, keytab: &Keytab) -> Result<()> {
        for key in &self.keys {
            let enctype = key.key.enc_type().ok_or_else(|| {
                Error::Malformed(format!("enctype {} is not one libkrb5 names", key.key.enctype))
            })?;
            keytab.add_entry(
                &self.principal,
                enctype,
                self.vno,
                KeySpec::Key(&key.key.contents),
            )?;
        }
        Ok(())
    }
}

/// The SMB domain that `ipa-adtrust-install` set up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmbDomain {
    /// The domain's NetBIOS name.
    pub netbios_name: String,
    /// The domain's SID.
    pub sid: String,
    /// The domain's DNS name.
    pub dns_name: String,
    /// The ids of the domain's own range `<realm>_id_range`.
    pub ids: RangeInclusive<u32>,
}

impl SmbDomain {
    /// The attributes that [`SmbDomain::from_entries`] reads from the domain's entry in the trust
    /// configuration.
    pub const ATTRIBUTES: &[&str] = &[
        schema::CN.name(),
        schema::IPA_NT_FLAT_NAME.name(),
        schema::IPA_NT_SECURITY_IDENTIFIER.name(),
    ];

    /// The attributes that [`SmbDomain::from_entries`] reads from the domain's range of ids.
    pub const RANGE_ATTRIBUTES: &[&str] = &[schema::IPA_BASE_ID.name(), schema::IPA_ID_RANGE_SIZE.name()];

    /// The SMB domain of the domain's entry in the trust configuration, `domain`, and of its own range of
    /// ids, `range`. Each attribute must be there, and the range must hold at least one id.
    pub fn from_entries(domain: &Entry, range: &Entry) -> Result<SmbDomain> {
        let text = |attribute: truenas_ldap::syntax::AttributeType<_>| -> Result<String> {
            attribute
                .first(domain)
                .map_err(|err| malformed(domain, err))?
                .ok_or_else(|| Error::Malformed(format!("{} has no {}", domain.dn, attribute.name())))
        };
        let dns_name = text(schema::CN)?;
        let netbios_name = text(schema::IPA_NT_FLAT_NAME)?;
        let sid = schema::IPA_NT_SECURITY_IDENTIFIER
            .first(domain)
            .map_err(|err| malformed(domain, err))?
            .ok_or_else(|| Error::Malformed(format!("{} has no ipaNTSecurityIdentifier", domain.dn)))?;
        let number = |attribute: truenas_ldap::syntax::AttributeType<truenas_ldap::syntax::Integer>| {
            attribute
                .first(range)
                .ok()
                .flatten()
                .and_then(|number| u32::try_from(number).ok())
                .ok_or_else(|| {
                    Error::Malformed(format!("{} has a {} that is no id", range.dn, attribute.name()))
                })
        };
        let (first, size) = (number(schema::IPA_BASE_ID)?, number(schema::IPA_ID_RANGE_SIZE)?);
        let last = size
            .checked_sub(1)
            .and_then(|span| first.checked_add(span))
            .ok_or_else(|| Error::Malformed(format!("{} is a range of no ids", range.dn)))?;
        Ok(SmbDomain {
            netbios_name,
            sid,
            dns_name,
            ids: first..=last,
        })
    }
}
