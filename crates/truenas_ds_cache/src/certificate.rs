// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use openssl::nid::Nid;
use openssl::sha::sha256;
use openssl::x509::{X509, X509ExtendedKeyUsage, X509KeyUsage};
use truenas_rds_common::sid::Sid;

use crate::error::{Error, Result};
use crate::model::User;

const SID_URI: &str = "tag:microsoft.com,2022-09-14:sid:";

const SID_EXTENSION: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02];

const SID_NAME: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02, 0x01];

/// The user that a client certificate maps to, and by which mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    /// The user.
    pub user: User,
    /// How the certificate maps to the user.
    pub by: Mapping,
}

/// How a client certificate maps to its user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    /// The certificate is published on the user.
    Published,
    /// One of the user's `altSecurityIdentities` names the certificate's issuer and serial number.
    IssuerSerial,
    /// One of the user's `altSecurityIdentities` names the certificate's subject key identifier.
    SubjectKeyIdentifier,
    /// The certificate carries the user's SID.
    Sid,
}

pub(crate) fn mapping_of(key: &[u8]) -> Mapping {
    match key.first() {
        Some(b'p') => Mapping::Published,
        Some(b'i') => Mapping::IssuerSerial,
        _ => Mapping::SubjectKeyIdentifier,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Presented {
    pub(crate) keys: Vec<Vec<u8>>,
    pub(crate) sids: Vec<Sid>,
}

pub(crate) fn published(der: &[u8]) -> Vec<u8> {
    [b"p".as_slice(), &sha256(der)].concat()
}

pub(crate) fn alt_security(value: &str) -> Option<Vec<u8>> {
    let rest = value.strip_prefix("X509:")?;
    if let Some(ski) = rest.strip_prefix("<SKI>") {
        return hex_key(ski).map(|hex| [b"k".as_slice(), hex.as_bytes()].concat());
    }
    let issuer = rest.strip_prefix("<I>")?;
    let (issuer, serial) = issuer.split_once("<SR>")?;
    if serial.is_empty() || !serial.bytes().all(|b| b.is_ascii_hexdigit()) || !serial.len().is_multiple_of(2)
    {
        return None;
    }
    let issuer = written_issuer(issuer)?;
    Some(issuer_serial(&issuer, &serial.to_ascii_uppercase()))
}

pub(crate) fn presented(der: &[u8]) -> Result<Presented> {
    let certificate = X509::from_der(der).map_err(|_| Error::Certificate("it is no X.509 certificate"))?;
    let signs = certificate
        .key_usage()
        .is_some_and(|usage| usage.contains(X509KeyUsage::DIGITAL_SIGNATURE));
    let client = certificate
        .extended_key_usage()
        .is_some_and(|usage| usage.contains(X509ExtendedKeyUsage::SSL_CLIENT));
    if !signs || !client {
        return Err(Error::Certificate(
            "it does not allow digital signatures and client authentication",
        ));
    }
    let mut keys = vec![published(der)];
    let issuer = certificate_issuer(&certificate);
    let serial = certificate
        .serial_number()
        .to_bn()
        .map_err(|_| Error::Certificate("its serial number does not parse"))?
        .to_vec();
    let mut reversed: Vec<u8> = serial.iter().rev().copied().collect();
    keys.push(issuer_serial(&issuer, &hex(&reversed).to_ascii_uppercase()));
    if serial.first().is_some_and(|first| first & 0x80 != 0) {
        reversed.push(0);
        keys.push(issuer_serial(&issuer, &hex(&reversed).to_ascii_uppercase()));
    }
    if let Some(ski) = certificate.subject_key_id() {
        keys.push([b"k".as_slice(), hex(ski.as_slice()).as_bytes()].concat());
    }
    let mut named = Vec::new();
    if let Some(names) = certificate.subject_alt_names() {
        for name in &names {
            if let Some(sid) = name.uri().and_then(|uri| uri.strip_prefix(SID_URI)) {
                named.extend(sid.parse::<Sid>().ok());
            }
        }
    }
    named.extend(sid_extension(der));
    let mut sids: Vec<Sid> = Vec::new();
    for sid in named {
        if !sids.contains(&sid) {
            sids.push(sid);
        }
    }
    Ok(Presented { keys, sids })
}

fn issuer_serial(issuer: &str, serial: &str) -> Vec<u8> {
    let mut key = vec![b'i'];
    key.extend_from_slice(issuer.as_bytes());
    key.push(0);
    key.extend_from_slice(serial.as_bytes());
    key
}

fn hex_key(text: &str) -> Option<String> {
    (!text.is_empty() && text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| text.to_ascii_lowercase())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn attribute_name(name: &str) -> String {
    match name.to_ascii_uppercase().as_str() {
        "ST" | "S" | "STATEORPROVINCENAME" => "S".to_owned(),
        "E" | "EMAIL" | "EMAILADDRESS" => "E".to_owned(),
        "STREET" | "STREETADDRESS" => "STREET".to_owned(),
        "T" | "TITLE" => "T".to_owned(),
        "G" | "GN" | "GIVENNAME" => "G".to_owned(),
        "I" | "INITIALS" => "I".to_owned(),
        "SN" | "SURNAME" => "SN".to_owned(),
        "SERIALNUMBER" => "SERIALNUMBER".to_owned(),
        other => other.to_owned(),
    }
}

fn certificate_issuer(certificate: &X509) -> String {
    let mut rdns = Vec::new();
    for entry in certificate.issuer_name().entries() {
        let object = entry.object();
        let name = match object.nid() {
            Nid::UNDEF => object.to_string(),
            nid => nid
                .short_name()
                .map_or_else(|_| object.to_string(), str::to_owned),
        };
        let value = entry.data().to_string().unwrap_or_default();
        rdns.push(format!("{}={}", attribute_name(&name), value.trim()));
    }
    rdns.join(",").to_lowercase()
}

fn written_issuer(text: &str) -> Option<String> {
    let mut rdns = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => current.push(chars.next()?),
            ',' => rdns.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    rdns.push(current);
    let mut written = Vec::new();
    for rdn in rdns {
        let (name, value) = rdn.split_once('=')?;
        let name = name.trim();
        if name.is_empty() {
            return None;
        }
        written.push(format!("{}={}", attribute_name(name), value.trim()));
    }
    Some(written.join(",").to_lowercase())
}

fn sid_extension(der: &[u8]) -> Vec<Sid> {
    let mut sids = Vec::new();
    let Some(extensions) = extensions(der) else {
        return sids;
    };
    let mut rest = extensions;
    while let Some((0x30, extension, after)) = tlv(rest) {
        rest = after;
        let Some((0x06, oid, mut fields)) = tlv(extension) else {
            continue;
        };
        if oid != SID_EXTENSION {
            continue;
        }
        if let Some((0x01, _, after)) = tlv(fields) {
            fields = after;
        }
        let Some((0x04, value, _)) = tlv(fields) else {
            continue;
        };
        let Some((0x30, mut names, _)) = tlv(value) else {
            continue;
        };
        while let Some((tag, name, after)) = tlv(names) {
            names = after;
            if tag != 0xa0 {
                continue;
            }
            let Some((0x06, type_id, held)) = tlv(name) else {
                continue;
            };
            let Some((0xa0, explicit, _)) = tlv(held) else {
                continue;
            };
            if type_id != SID_NAME {
                continue;
            }
            let Some((0x04, text, _)) = tlv(explicit) else {
                continue;
            };
            if let Some(sid) = std::str::from_utf8(text)
                .ok()
                .and_then(|text| text.parse::<Sid>().ok())
            {
                sids.push(sid);
            }
        }
    }
    sids
}

fn extensions(der: &[u8]) -> Option<&[u8]> {
    let (0x30, certificate, _) = tlv(der)? else {
        return None;
    };
    let (0x30, mut tbs, _) = tlv(certificate)? else {
        return None;
    };
    while let Some((tag, field, after)) = tlv(tbs) {
        if tag == 0xa3 {
            let (0x30, extensions, _) = tlv(field)? else {
                return None;
            };
            return Some(extensions);
        }
        tbs = after;
    }
    None
}

fn tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let length = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, after) = rest.split_at_checked(count)?;
        rest = after;
        bytes
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte))
    };
    let (contents, after) = rest.split_at_checked(length)?;
    Some((tag, contents, after))
}

#[cfg(test)]
mod tests {
    use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{
        ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier,
    };
    use openssl::x509::{X509Builder, X509Extension, X509NameBuilder};

    use super::*;

    fn certificate(serial: &[u8], client: bool, more: Vec<X509Extension>) -> Vec<u8> {
        certificate_for(serial, client, client, more)
    }

    fn certificate_for(serial: &[u8], signs: bool, client: bool, more: Vec<X509Extension>) -> Vec<u8> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut issuer = X509NameBuilder::new().unwrap();
        issuer.append_entry_by_text("DC", "com").unwrap();
        issuer.append_entry_by_text("DC", "contoso").unwrap();
        issuer.append_entry_by_text("CN", "CONTOSO-DC-CA").unwrap();
        let issuer = issuer.build();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", "alice").unwrap();
        let subject = subject.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_slice(serial).unwrap()).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_issuer_name(&issuer).unwrap();
        builder.set_subject_name(&subject).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let usage = if signs {
            KeyUsage::new().digital_signature().build().unwrap()
        } else {
            KeyUsage::new().key_encipherment().build().unwrap()
        };
        builder.append_extension(usage).unwrap();
        let extended = if client {
            ExtendedKeyUsage::new().client_auth().build().unwrap()
        } else {
            ExtendedKeyUsage::new().server_auth().build().unwrap()
        };
        builder.append_extension(extended).unwrap();
        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(ski).unwrap();
        for extension in more {
            builder.append_extension(extension).unwrap();
        }
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        builder.build().to_der().unwrap()
    }

    /// [MS-WCCE] 2.2.2.7.7.4.
    fn sid_extension_of(sid: &str) -> X509Extension {
        let other_name = |type_id: &[u8], text: &[u8]| -> Vec<u8> {
            let octets = [&[0x04, text.len() as u8][..], text].concat();
            let explicit = [&[0xa0, octets.len() as u8][..], &octets].concat();
            let type_id = [&[0x06, type_id.len() as u8][..], type_id].concat();
            [
                &[0xa0, (type_id.len() + explicit.len()) as u8][..],
                &type_id,
                &explicit,
            ]
            .concat()
        };
        let other_type: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02, 0x02];
        let decoy = other_name(other_type, b"S-1-5-21-9-9-9-9");
        let others = [decoy, other_name(SID_NAME, sid.as_bytes())].concat();
        let names = [&[0x30, others.len() as u8][..], &others].concat();
        let oid = Asn1Object::from_str("1.3.6.1.4.1.311.25.2").unwrap();
        let value = Asn1OctetString::new_from_bytes(&names).unwrap();
        X509Extension::new_from_der(&oid, false, &value).unwrap()
    }

    #[test]
    fn the_issuer_and_serial_number_of_kb5014754() {
        let serial = [0x2b, 0, 0, 0, 0, 0x11, 0xac, 0, 0, 0, 0, 0x12];
        let der = certificate(&serial, true, Vec::new());
        let presented = presented(&der).unwrap();
        let value = "X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>1200000000AC11000000002B";
        let key = alt_security(value).unwrap();
        assert_eq!(
            key,
            b"idc=com,dc=contoso,cn=contoso-dc-ca\x001200000000AC11000000002B"
        );
        assert!(presented.keys.contains(&key), "{presented:?}");
        let lower = alt_security("X509:<I>dc=COM, dc=contoso , cn=contoso-dc-ca<SR>1200000000ac11000000002b");
        assert_eq!(lower, Some(key));
        let display = "X509:<I>CN=CONTOSO-DC-CA,DC=contoso,DC=com<SR>1200000000AC11000000002B";
        assert!(!presented.keys.contains(&alt_security(display).unwrap()));
    }

    #[test]
    fn a_serial_number_whose_first_bit_is_set() {
        let der = certificate(&[0x81, 0x02], true, Vec::new());
        let presented = presented(&der).unwrap();
        for written in ["0281", "028100"] {
            let value = format!("X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>{written}");
            assert!(
                presented.keys.contains(&alt_security(&value).unwrap()),
                "{written}"
            );
        }
    }

    #[test]
    fn the_keys_and_sids_that_a_certificate_gives() {
        let sid = "S-1-5-21-1-2-3-1104";
        let uri = SubjectAlternativeName::new()
            .uri("tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-1105")
            .build(&X509Builder::new().unwrap().x509v3_context(None, None))
            .unwrap();
        let der = certificate(&[7], true, vec![sid_extension_of(sid), uri]);
        let presented = presented(&der).unwrap();
        assert_eq!(presented.keys[0], published(&der));
        let ski = presented
            .keys
            .iter()
            .find(|key| key.first() == Some(&b'k'))
            .unwrap();
        let written = format!(
            "X509:<SKI>{}",
            String::from_utf8_lossy(&ski[1..]).to_ascii_uppercase()
        );
        assert_eq!(alt_security(&written).as_ref(), Some(ski));
        let sids: Vec<String> = presented.sids.iter().map(ToString::to_string).collect();
        assert_eq!(sids, ["S-1-5-21-1-2-3-1105", sid]);
        for weak in [
            "X509:<I>DC=com,CN=CA<S>CN=alice",
            "X509:<S>CN=alice",
            "X509:<RFC822>alice@example.com",
            "X509:<SHA1-PUKEY>00112233445566778899aabbccddeeff00112233",
            "X509:<SKI>abc",
            "X509:<I>DC=com,CN=CA<SR>123",
            "X509:<I><SR>12",
        ] {
            assert_eq!(alt_security(weak), None, "{weak}");
        }
    }

    #[test]
    fn a_certificate_for_another_use_is_refused() {
        for (signs, client) in [(false, false), (true, false), (false, true)] {
            let der = certificate_for(&[7], signs, client, Vec::new());
            assert!(
                matches!(presented(&der), Err(Error::Certificate(_))),
                "{signs} {client}"
            );
        }
        assert!(matches!(
            presented(b"not a certificate"),
            Err(Error::Certificate(_))
        ));
    }

    fn store(
        users: &[(&str, &str)],
        mapped: &[(usize, Vec<u8>)],
        reads: bool,
    ) -> (tempfile::TempDir, crate::Cache) {
        use crate::model::{Identity, User};
        use crate::store::{Naming, NamingKind, Staging};
        let dir = tempfile::tempdir().unwrap();
        let mut staging = Staging::begin(dir.path()).unwrap();
        let held: Vec<(String, User)> = users
            .iter()
            .enumerate()
            .map(|(at, (name, sid))| {
                let user = User {
                    domain: "ad.example".into(),
                    name: (*name).into(),
                    uid: 1000 + at as u32,
                    gid: 1000,
                    gecos: String::new(),
                    home: "/var/empty".into(),
                    shell: "/bin/sh".into(),
                    display_name: None,
                    identity: Identity::Ad {
                        sid: sid.parse().unwrap(),
                        guid: [at as u8; 16],
                    },
                };
                (format!("cn={name}"), user)
            })
            .collect();
        staging.add_users(&held).unwrap();
        let keys: Vec<(Vec<u8>, String)> = mapped
            .iter()
            .map(|(at, key)| (key.clone(), held[*at].1.name.clone()))
            .collect();
        staging.add_certificates(&keys).unwrap();
        staging.index_users().unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        let naming = Naming {
            domain: "ad.example".into(),
            kind: NamingKind::Ad {
                netbios: "AD".into(),
                realm: "AD.EXAMPLE".into(),
                bare: false,
            },
        };
        let cas = if reads {
            vec![("ad.example".to_owned(), vec![vec![0x30, 0x01]])]
        } else {
            Vec::new()
        };
        staging.commit(&[naming], &cas).unwrap();
        let cache = crate::Cache::open(dir.path()).unwrap();
        (dir, cache)
    }

    #[test]
    fn a_certificate_maps_to_its_user() {
        use crate::Mapping;
        let alice = "S-1-5-21-1-2-3-1104";
        let bob = "S-1-5-21-1-2-3-1105";
        let published_der = certificate(&[1], true, Vec::new());
        let named_der = certificate(&[2], true, Vec::new());
        let shared_der = certificate(&[3], true, Vec::new());
        let lying_der = certificate(&[4], true, vec![sid_extension_of(bob)]);
        let sid_der = certificate(&[5], true, vec![sid_extension_of(alice)]);
        let serial = alt_security("X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>02").unwrap();
        let mapped = vec![
            (0, published(&published_der)),
            (1, serial),
            (0, published(&shared_der)),
            (1, published(&shared_der)),
            (0, published(&lying_der)),
        ];
        let (_dir, cache) = store(&[("ad\\alice", alice), ("ad\\bob", bob)], &mapped, true);
        let by = |der: &[u8]| {
            cache
                .user_by_certificate(der)
                .unwrap()
                .map(|mapped| (mapped.user.name, mapped.by))
        };
        assert_eq!(by(&published_der), Some(("ad\\alice".into(), Mapping::Published)));
        assert_eq!(by(&named_der), Some(("ad\\bob".into(), Mapping::IssuerSerial)));
        assert_eq!(by(&shared_der), None);
        assert_eq!(by(&lying_der), None);
        assert_eq!(by(&sid_der), Some(("ad\\alice".into(), Mapping::Sid)));
        assert_eq!(
            cache.trusted_cas("ad.example").unwrap(),
            Some(vec![vec![0x30, 0x01]])
        );
        assert_eq!(cache.trusted_cas("other.example").unwrap(), None);

        let (_dir, unread) = store(&[("ad\\alice", alice)], &[], false);
        assert_eq!(unread.user_by_certificate(&sid_der).unwrap(), None);
        assert_eq!(unread.trusted_cas("ad.example").unwrap(), None);
    }

    /// [MS-WCCE] 2.2.2.7.7.4, whose extension is the SID that the CA writes for the requester, beside a SAN
    /// URI of KB5014754 that names another.
    #[test]
    fn a_certificate_that_names_two_users_maps_to_no_one() {
        let alice = "S-1-5-21-1-2-3-1104";
        let bob = "S-1-5-21-1-2-3-1105";
        let uri = |sid: &str| {
            SubjectAlternativeName::new()
                .uri(&format!("tag:microsoft.com,2022-09-14:sid:{sid}"))
                .build(&X509Builder::new().unwrap().x509v3_context(None, None))
                .unwrap()
        };
        let claimed = certificate(&[6], true, vec![sid_extension_of(bob), uri(alice)]);
        let agreed = certificate(&[7], true, vec![sid_extension_of(alice), uri(alice)]);
        let both = certificate(&[8], true, Vec::new());
        let serial = alt_security("X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>08").unwrap();
        let mapped = vec![(0, published(&both)), (1, serial)];
        let (_dir, cache) = store(&[("ad\\alice", alice), ("ad\\bob", bob)], &mapped, true);
        let by = |der: &[u8]| {
            cache
                .user_by_certificate(der)
                .unwrap()
                .map(|mapped| mapped.user.name)
        };
        assert_eq!(by(&claimed), None);
        assert_eq!(by(&agreed), Some("ad\\alice".into()));
        assert_eq!(by(&both), None);
    }

    #[test]
    fn a_sid_maps_in_active_directory_alone() {
        use crate::model::{Identity, User};
        use crate::store::{Naming, NamingKind, Staging};
        let sid = "S-1-5-21-1-2-3-1104";
        let der = certificate(&[9], true, vec![sid_extension_of(sid)]);
        let dir = tempfile::tempdir().unwrap();
        let commit = |reads: bool| {
            let mut staging = Staging::begin(dir.path()).unwrap();
            staging.prepare().unwrap();
            let user = User {
                domain: "ipa.example".into(),
                name: "alice".into(),
                uid: 1000,
                gid: 1000,
                gecos: String::new(),
                home: "/home/alice".into(),
                shell: "/bin/sh".into(),
                display_name: None,
                identity: Identity::Ipa {
                    unique_id: Some("u".into()),
                    sid: Some(sid.parse().unwrap()),
                },
            };
            staging.add_users(&[("uid=alice".into(), user)]).unwrap();
            staging.index_users().unwrap();
            staging.end_domain().unwrap();
            staging.finish().unwrap();
            let naming = Naming {
                domain: "ipa.example".into(),
                kind: NamingKind::Ipa,
            };
            let cas = if reads {
                vec![("ipa.example".to_owned(), vec![vec![0x30, 0x02]])]
            } else {
                Vec::new()
            };
            staging.commit(&[naming], &cas).unwrap();
        };
        commit(true);
        let cache = crate::Cache::open(dir.path()).unwrap();
        assert_eq!(cache.user_by_certificate(&der).unwrap(), None);
        assert_eq!(
            cache.trusted_cas("ipa.example").unwrap(),
            Some(vec![vec![0x30, 0x02]])
        );
        drop(cache);
        commit(false);
        let cache = crate::Cache::open(dir.path()).unwrap();
        assert_eq!(cache.trusted_cas("ipa.example").unwrap(), None);
    }
}
