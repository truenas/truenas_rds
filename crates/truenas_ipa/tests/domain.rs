// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The entries and changes that IPA's own commands write, and what the entries that come back say.

use std::collections::HashSet;

use truenas_ipa::schema::ATTRIBUTES;
use truenas_ipa::{Domain, Error, Host, Keys, Service, SmbDomain, ca_certificates, getkeytab};
use truenas_ldap::{Attribute, Control, Entry, Extended, Modification};

const REALM: &str = "EXAMPLE.TEST";
const BASE: &str = "dc=example,dc=test";
const FQDN: &str = "nas.example.test";
const HOST_DN: &str = "fqdn=nas.example.test,cn=computers,cn=accounts,dc=example,dc=test";

fn domain() -> Domain {
    Domain::new(REALM, BASE).unwrap()
}

fn entry(dn: &str, attributes: &[(&str, &[&[u8]])]) -> Entry {
    Entry {
        dn: dn.into(),
        attributes: attributes
            .iter()
            .map(|(name, values)| Attribute {
                name: (*name).into(),
                values: values.iter().map(|value| value.to_vec()).collect(),
            })
            .collect(),
    }
}

fn values<'a>(attributes: &'a [Attribute], name: &str) -> Vec<&'a [u8]> {
    attributes
        .iter()
        .find(|attribute| attribute.name == name)
        .map(|attribute| attribute.values.iter().map(Vec::as_slice).collect())
        .unwrap_or_default()
}

#[test]
fn entries_as_ipa_writes_them() {
    let domain = domain();
    assert_eq!(domain.host_dn(FQDN), HOST_DN);
    let host = domain.host_entry(FQDN);
    let principal = b"host/nas.example.test@EXAMPLE.TEST".as_slice();
    assert_eq!(values(&host, "krbPrincipalName"), [principal]);
    assert_eq!(values(&host, "krbCanonicalName"), [principal]);
    assert_eq!(values(&host, "serverHostName"), [b"nas".as_slice()]);
    assert_eq!(values(&host, "managedBy"), [HOST_DN.as_bytes()]);
    assert_eq!(values(&host, "ipaUniqueID"), [b"autogenerate".as_slice()]);
    assert!(values(&host, "objectClass").contains(&b"krbprincipalaux".as_slice()));

    let smb = domain.smb_service_entry(FQDN, "NAS", HOST_DN);
    assert_eq!(
        values(&smb, "krbPrincipalName"),
        [
            b"cifs/nas.example.test@EXAMPLE.TEST".as_slice(),
            b"NAS$@EXAMPLE.TEST"
        ]
    );
    assert_eq!(
        values(&smb, "uid"),
        [b"cifs/nas.example.test".as_slice(), b"NAS$"]
    );
    assert_eq!(values(&smb, "uidNumber"), [b"-1".as_slice()]);
    assert_eq!(values(&smb, "gidNumber"), [b"-1".as_slice()]);
    let classes = values(&smb, "objectClass");
    assert!(classes.contains(&b"ipaidobject".as_slice()) && classes.contains(&b"posixaccount".as_slice()));
    assert_eq!(
        domain.service_dn("cifs/nas.example.test@EXAMPLE.TEST"),
        "krbprincipalname=cifs/nas.example.test@EXAMPLE.TEST,cn=services,cn=accounts,dc=example,dc=test"
    );
}

#[test]
fn a_host_gains_its_principal() {
    let changes = domain().principal_changes(FQDN, &[b"top".to_vec(), b"KrbPrincipalAux".to_vec()]);
    let added: Vec<(&str, &[u8])> = changes
        .iter()
        .map(|change| match change {
            Modification::Add(attribute) => (attribute.name.as_str(), attribute.values[0].as_slice()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        added,
        [
            ("objectClass", b"krbprincipal".as_slice()),
            ("krbPrincipalName", b"host/nas.example.test@EXAMPLE.TEST"),
            ("krbCanonicalName", b"host/nas.example.test@EXAMPLE.TEST"),
        ]
    );
}

#[test]
fn distrusted_certificates_are_left_out() {
    let ca = |certificate: &[u8], trust: Option<&str>| {
        let mut ca = entry(
            "cn=CA,cn=certificates,cn=ipa,cn=etc,dc=example,dc=test",
            &[("cACertificate;binary", &[certificate])],
        );
        if let Some(trust) = trust {
            ca.attributes.push(Attribute {
                name: "ipaKeyTrust".into(),
                values: vec![trust.as_bytes().to_vec()],
            });
        }
        ca
    };
    let entries = [
        ca(b"\x30\x01", Some("trusted")),
        ca(b"\x30\x02", Some("distrusted")),
        ca(b"\x30\x03", Some("unknown")),
        ca(b"\x30\x04", None),
        ca(b"\x30\x05", Some("DISTRUSTED")),
    ];
    assert_eq!(
        ca_certificates(&entries).unwrap(),
        [b"\x30\x01".to_vec(), b"\x30\x03".to_vec(), b"\x30\x04".to_vec()]
    );
}

#[test]
fn hosts_and_services_from_their_entries() {
    let host = Host::from_entry(
        entry(
            HOST_DN,
            &[
                ("krbPrincipalName", &[b"host/nas.example.test@EXAMPLE.TEST"]),
                ("krbCanonicalName", &[b"host/NAS.example.test@EXAMPLE.TEST"]),
                ("krbLastPwdChange", &[b"20261215101112Z"]),
            ],
        ),
        FQDN,
    )
    .unwrap();
    assert_eq!(host.fqdn, FQDN);
    assert_eq!(
        host.principal.as_deref(),
        Some("host/NAS.example.test@EXAMPLE.TEST")
    );
    assert!(host.has_keys);
    let bare = Host::from_entry(entry(HOST_DN, &[("fqdn", &[FQDN.as_bytes()])]), FQDN).unwrap();
    assert_eq!((bare.principal, bare.has_keys), (None, false));

    let principal = "nfs/nas.example.test@EXAMPLE.TEST";
    let service = Service::from_entry(
        entry(
            "krbprincipalname=nfs/nas.example.test@EXAMPLE.TEST,cn=services,cn=accounts,dc=example,dc=test",
            &[("managedBy", &[HOST_DN.as_bytes()])],
        ),
        principal,
    )
    .unwrap();
    assert_eq!((service.principal.as_str(), service.has_keys), (principal, false));
    assert_eq!(service.managed_by, [HOST_DN]);
    let bad = entry(HOST_DN, &[("managedBy", &[b"not a dn"])]);
    assert!(matches!(
        Service::from_entry(bad, principal),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn the_smb_domain_and_its_range() {
    let domain = entry(
        "cn=example.test,cn=ad,cn=etc,dc=example,dc=test",
        &[
            ("cn", &[b"example.test"]),
            ("ipaNTFlatName", &[b"EXAMPLE"]),
            ("ipaNTSecurityIdentifier", &[b"S-1-5-21-1-2-3"]),
        ],
    );
    let range = |base: &[u8], size: &[u8]| {
        entry(
            "cn=EXAMPLE.TEST_id_range,cn=ranges,cn=etc,dc=example,dc=test",
            &[("ipaBaseID", &[base]), ("ipaIDRangeSize", &[size])],
        )
    };
    let smb = SmbDomain::from_entries(&domain, &range(b"1000", b"200000")).unwrap();
    assert_eq!(smb.ids, 1000..=200_999);
    assert_eq!(
        (smb.netbios_name.as_str(), smb.sid.as_str()),
        ("EXAMPLE", "S-1-5-21-1-2-3")
    );
    assert_eq!(smb.dns_name, "example.test");
    for (base, size) in [(&b"1000"[..], &b"0"[..]), (b"4294967295", b"2"), (b"-1", b"10")] {
        assert!(SmbDomain::from_entries(&domain, &range(base, size)).is_err());
    }
    let unnamed = entry(
        "cn=example.test,cn=ad,cn=etc,dc=example,dc=test",
        &[("cn", &[b"example.test"])],
    );
    assert!(matches!(
        SmbDomain::from_entries(&unnamed, &range(b"1000", b"10")),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn keys_from_a_response() {
    // A reply of key version 2 and no keys.
    let reply = vec![0xa2, 0x07, 0x30, 0x05, 0x02, 0x01, 0x02, 0x30, 0x00];
    let response = |value: Vec<u8>| Extended {
        oid: None,
        value: Some(vec![0x30, 0x00]),
        controls: vec![Control {
            oid: getkeytab::OID.into(),
            critical: false,
            value: Some(value.into()),
        }],
    };
    let keys = Keys::from_response("host/nas.example.test@EXAMPLE.TEST", &response(reply)).unwrap();
    assert_eq!((keys.vno, keys.keys.len()), (2, 0));
    let negative = vec![0xa2, 0x07, 0x30, 0x05, 0x02, 0x01, 0xff, 0x30, 0x00];
    assert!(Keys::from_response(FQDN, &response(negative)).is_err());
    let bare = Extended {
        oid: None,
        value: None,
        controls: Vec::new(),
    };
    assert!(matches!(
        Keys::from_response(FQDN, &bare),
        Err(Error::Malformed(_))
    ));
}

/// RFC 4517.
#[test]
fn the_table() {
    let mut names = HashSet::new();
    for (name, _) in ATTRIBUTES {
        assert!(names.insert(name.to_ascii_lowercase()), "{name} twice");
    }
    for row in [
        ("cACertificate;binary", "1.3.6.1.4.1.1466.115.121.1.40"),
        ("ipaBaseID", "1.3.6.1.4.1.1466.115.121.1.27"),
        ("ipaNTSecurityIdentifier", "1.3.6.1.4.1.1466.115.121.1.26"),
        ("krbLastPwdChange", "1.3.6.1.4.1.1466.115.121.1.24"),
        ("krbPrincipalName", "1.3.6.1.4.1.1466.115.121.1.26"),
        ("managedBy", "1.3.6.1.4.1.1466.115.121.1.12"),
        ("ipaKeyTrust", "1.3.6.1.4.1.1466.115.121.1.15"),
    ] {
        assert!(ATTRIBUTES.contains(&row), "{row:?}");
    }
}
