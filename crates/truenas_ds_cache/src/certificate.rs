// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::sha::sha256;
use openssl::x509::{X509, X509ExtendedKeyUsage, X509KeyUsage, X509VerifyResult};
use truenas_rds_common::sid::Sid;

use crate::error::{Error, Result};
use crate::model::User;

const SID_URI: &str = "tag:microsoft.com,2022-09-14:sid:";

const SID_EXTENSION: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02];

const SID_NAME: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02, 0x01];

/// The user that a client certificate maps to, and by which mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapped {
    /// The user, as the cache holds the entry.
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Presented {
    pub(crate) certificate: X509,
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
        .is_none_or(|usage| usage.contains(X509KeyUsage::DIGITAL_SIGNATURE));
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
    Ok(Presented {
        certificate,
        keys,
        sids,
    })
}

pub(crate) fn issued_by(certificate: &X509, cas: &[&[u8]]) -> bool {
    let issued = cas.iter().filter_map(|ca| X509::from_der(ca).ok()).any(|ca| {
        ca.issued(certificate) == X509VerifyResult::OK
            && ca
                .public_key()
                .and_then(|key| certificate.verify(&key))
                .unwrap_or(false)
    });
    drop(ErrorStack::get());
    issued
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
    let mut current = Vec::new();
    let mut quoted = false;
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'"' if quoted && rest.first() == Some(&b'"') => {
                current.push(b'"');
                rest = &rest[1..];
            }
            b'"' => quoted = !quoted,
            b'\\' => match rest
                .get(..2)
                .filter(|pair| pair.iter().all(u8::is_ascii_hexdigit))
            {
                Some(pair) => {
                    current.push(u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?);
                    rest = &rest[2..];
                }
                None => {
                    let (&escaped, after) = rest.split_first()?;
                    current.push(escaped);
                    rest = after;
                }
            },
            b',' if !quoted => rdns.push(std::mem::take(&mut current)),
            byte => current.push(byte),
        }
    }
    if quoted {
        return None;
    }
    rdns.push(current);
    let mut written = Vec::new();
    for rdn in rdns {
        let rdn = String::from_utf8(rdn).ok()?;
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
    use std::sync::OnceLock;

    use openssl::pkey::{PKeyRef, Private};
    use openssl::x509::extension::{
        BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName, SubjectKeyIdentifier,
    };
    use openssl::x509::{X509Builder, X509Extension, X509Name, X509NameBuilder, X509NameRef};

    use super::*;

    struct Authority {
        certificate: X509,
        key: PKey<Private>,
    }

    fn key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    fn name(entries: &[(&str, &str)]) -> X509Name {
        let mut name = X509NameBuilder::new().unwrap();
        for (field, value) in entries {
            name.append_entry_by_text(field, value).unwrap();
        }
        name.build()
    }

    fn signed(
        issuer: &X509NameRef,
        signer: &PKeyRef<Private>,
        subject: &X509NameRef,
        key: &PKeyRef<Private>,
        serial: &[u8],
        extensions: Vec<X509Extension>,
    ) -> X509 {
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_slice(serial).unwrap()).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_issuer_name(issuer).unwrap();
        builder.set_subject_name(subject).unwrap();
        builder.set_pubkey(key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(ski).unwrap();
        for extension in extensions {
            builder.append_extension(extension).unwrap();
        }
        builder.sign(signer, MessageDigest::sha256()).unwrap();
        builder.build()
    }

    fn authority(subject: &[(&str, &str)], above: Option<&Authority>) -> Authority {
        let key = key();
        let subject = name(subject);
        let constraints = vec![
            BasicConstraints::new().critical().ca().build().unwrap(),
            KeyUsage::new().critical().key_cert_sign().build().unwrap(),
        ];
        let certificate = match above {
            Some(above) => signed(
                above.certificate.subject_name(),
                &above.key,
                &subject,
                &key,
                &[1],
                constraints,
            ),
            None => signed(&subject, &key, &subject, &key, &[1], constraints),
        };
        Authority { certificate, key }
    }

    fn contoso() -> &'static Authority {
        static CONTOSO: OnceLock<Authority> = OnceLock::new();
        CONTOSO.get_or_init(|| authority(&[("DC", "com"), ("DC", "contoso"), ("CN", "CONTOSO-DC-CA")], None))
    }

    fn issued(by: &Authority, serial: &[u8], extensions: Vec<X509Extension>) -> Vec<u8> {
        let subject = name(&[("CN", "alice")]);
        let certificate = signed(
            by.certificate.subject_name(),
            &by.key,
            &subject,
            &key(),
            serial,
            extensions,
        );
        certificate.to_der().unwrap()
    }

    fn certificate(serial: &[u8], client: bool, more: Vec<X509Extension>) -> Vec<u8> {
        certificate_for(serial, client, client, more)
    }

    fn certificate_for(serial: &[u8], signs: bool, client: bool, more: Vec<X509Extension>) -> Vec<u8> {
        let usage = if signs {
            KeyUsage::new().digital_signature().build().unwrap()
        } else {
            KeyUsage::new().key_encipherment().build().unwrap()
        };
        let extended = if client {
            ExtendedKeyUsage::new().client_auth().build().unwrap()
        } else {
            ExtendedKeyUsage::new().server_auth().build().unwrap()
        };
        let mut extensions = vec![usage, extended];
        extensions.extend(more);
        issued(contoso(), serial, extensions)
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

    /// [MS-PKCA] 3.1.5.2.1.3, whose issuer is written as a name string: a value that holds a comma is quoted,
    /// with a quotation mark in it doubled, or escaped as RFC 4514 §2.4 escapes it, by its character or by
    /// the hexadecimal digits of its UTF-8 bytes.
    #[test]
    fn the_written_forms_of_an_issuer() {
        let ca = authority(
            &[
                ("DC", "com"),
                ("DC", "contoso"),
                ("O", "Contoso, \"Inc\""),
                ("CN", "Café CA"),
            ],
            None,
        );
        let der = issued(
            &ca,
            &[2],
            vec![
                KeyUsage::new().digital_signature().build().unwrap(),
                ExtendedKeyUsage::new().client_auth().build().unwrap(),
            ],
        );
        let presented = presented(&der).unwrap();
        for written in [
            r#"X509:<I>DC=com,DC=contoso,O="Contoso, ""Inc""",CN=Café CA<SR>02"#,
            r#"X509:<I>DC=com,DC=contoso,O=Contoso\, \"Inc\",CN=Caf\C3\A9 CA<SR>02"#,
            r#"X509:<I>DC=com, DC=contoso, O=Contoso\2C \22Inc\22, CN="Café CA"<SR>02"#,
        ] {
            let key = alt_security(written).unwrap();
            assert!(presented.keys.contains(&key), "{written}");
        }
        for unread in [
            r#"X509:<I>DC=com,O="Contoso, Inc.,CN=CA<SR>02"#,
            r#"X509:<I>DC=com,CN=Caf\C3 CA<SR>02"#,
            r#"X509:<I>DC=com,CN=CA\<SR>02"#,
        ] {
            assert_eq!(alt_security(unread), None, "{unread}");
        }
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

    /// RFC 5280 §4.2.1.3, under which a certificate without the key usage extension puts no limit on its
    /// key's uses, and the rule of `Cache::user_by_certificate` that the purposes of §4.2.1.12 name client
    /// authentication.
    #[test]
    fn a_certificate_for_another_use_is_refused() {
        for (signs, client) in [(false, false), (true, false), (false, true)] {
            let der = certificate_for(&[7], signs, client, Vec::new());
            assert!(
                matches!(presented(&der), Err(Error::Certificate(_))),
                "{signs} {client}"
            );
        }
        let any_use = issued(
            contoso(),
            &[7],
            vec![ExtendedKeyUsage::new().client_auth().build().unwrap()],
        );
        assert!(presented(&any_use).is_ok());
        let no_purpose = issued(
            contoso(),
            &[7],
            vec![KeyUsage::new().digital_signature().build().unwrap()],
        );
        assert!(matches!(presented(&no_purpose), Err(Error::Certificate(_))));
        assert!(matches!(
            presented(b"not a certificate"),
            Err(Error::Certificate(_))
        ));
    }

    fn trusted() -> Option<Vec<Vec<u8>>> {
        Some(vec![contoso().certificate.to_der().unwrap()])
    }

    fn store(
        users: &[(&str, &str)],
        mapped: &[(usize, Vec<u8>)],
        cas: Option<Vec<Vec<u8>>>,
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
                    principal: None,
                    identity: Identity::Ad {
                        sid: sid.parse().unwrap(),
                        guid: [at as u8; 16],
                        history: Vec::new(),
                    },
                };
                (format!("cn={name}"), user)
            })
            .collect();
        staging.add_users(&held, &[]).unwrap();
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
        let cas: Vec<(String, Vec<Vec<u8>>)> = cas
            .into_iter()
            .map(|cas| ("ad.example".to_owned(), cas))
            .collect();
        staging.commit(&[naming], &cas, &[]).unwrap();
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
        let claimed_der = certificate(&[4], true, vec![sid_extension_of(bob)]);
        let sid_der = certificate(&[5], true, vec![sid_extension_of(alice)]);
        let serial = alt_security("X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>02").unwrap();
        let mapped = vec![
            (0, published(&published_der)),
            (1, serial),
            (0, published(&shared_der)),
            (1, published(&shared_der)),
            (0, published(&claimed_der)),
        ];
        let (_dir, cache) = store(&[("ad\\alice", alice), ("ad\\bob", bob)], &mapped, trusted());
        let by = |der: &[u8]| {
            cache
                .user_by_certificate(der)
                .unwrap()
                .map(|mapped| (mapped.user.name, mapped.by))
        };
        assert_eq!(by(&published_der), Some(("ad\\alice".into(), Mapping::Published)));
        assert_eq!(by(&named_der), Some(("ad\\bob".into(), Mapping::IssuerSerial)));
        assert_eq!(by(&shared_der), None);
        assert_eq!(by(&claimed_der), Some(("ad\\bob".into(), Mapping::Sid)));
        assert_eq!(by(&sid_der), Some(("ad\\alice".into(), Mapping::Sid)));
        assert_eq!(cache.trusted_cas("ad.example").unwrap(), trusted());
        assert_eq!(cache.trusted_cas("other.example").unwrap(), None);

        let (_dir, unread) = store(&[("ad\\alice", alice)], &[], None);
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
        let (_dir, cache) = store(&[("ad\\alice", alice), ("ad\\bob", bob)], &[], trusted());
        let by = |der: &[u8]| {
            cache
                .user_by_certificate(der)
                .unwrap()
                .map(|mapped| mapped.user.name)
        };
        assert_eq!(by(&claimed), None);
        assert_eq!(by(&agreed), Some("ad\\alice".into()));
    }

    /// [MS-PKCA] 3.1.5.2.1.5, whose strong mappings are the issuer and serial number, the subject key
    /// identifier and the SID, and the rule of `Cache::user_by_certificate` that a certificate maps by its
    /// publication only where none of them maps it.
    #[test]
    fn a_strong_mapping_outweighs_a_publication() {
        let alice = "S-1-5-21-1-2-3-1104";
        let bob = "S-1-5-21-1-2-3-1105";
        let by_serial = certificate(&[0x21], true, Vec::new());
        let by_ski = certificate(&[0x22], true, Vec::new());
        let by_sid = certificate(&[0x23], true, vec![sid_extension_of(bob)]);
        let split = certificate(&[0x24], true, Vec::new());
        let shared = certificate(&[0x25], true, Vec::new());
        let serial = |written: &str| {
            alt_security(&format!(
                "X509:<I>DC=com,DC=contoso,CN=CONTOSO-DC-CA<SR>{written}"
            ))
            .unwrap()
        };
        let ski = |der: &[u8]| {
            presented(der)
                .unwrap()
                .keys
                .into_iter()
                .find(|key| key.first() == Some(&b'k'))
                .unwrap()
        };
        let mapped = vec![
            (1, serial("21")),
            (0, published(&by_serial)),
            (1, ski(&by_ski)),
            (0, published(&by_ski)),
            (0, published(&by_sid)),
            (1, serial("24")),
            (0, ski(&split)),
            (0, published(&shared)),
            (1, published(&shared)),
        ];
        let (_dir, cache) = store(&[("ad\\alice", alice), ("ad\\bob", bob)], &mapped, trusted());
        let by = |der: &[u8]| {
            cache
                .user_by_certificate(der)
                .unwrap()
                .map(|mapped| (mapped.user.name, mapped.by))
        };
        assert_eq!(by(&by_serial), Some(("ad\\bob".into(), Mapping::IssuerSerial)));
        assert_eq!(
            by(&by_ski),
            Some(("ad\\bob".into(), Mapping::SubjectKeyIdentifier))
        );
        assert_eq!(by(&by_sid), Some(("ad\\bob".into(), Mapping::Sid)));
        assert_eq!(by(&split), None);
        assert_eq!(by(&shared), None);
    }

    /// `Cache::trusted_cas`, of which the CA that issued an Active Directory user's certificate must be one
    /// itself, as its name and key identifier and the certificate's signature show, checked without leaving
    /// an error in OpenSSL's queue.
    #[test]
    fn an_active_directory_user_maps_only_from_a_ca_of_its_domain() {
        let administrator = "S-1-5-21-1-2-3-500";
        let root = authority(
            &[("DC", "com"), ("DC", "contoso"), ("CN", "Contoso Root CA")],
            None,
        );
        let below = authority(&[("DC", "com"), ("DC", "contoso"), ("CN", "VPN CA")], Some(&root));
        let namesake = authority(
            &[("DC", "com"), ("DC", "contoso"), ("CN", "Contoso Root CA")],
            None,
        );
        let client = |sid: bool| {
            let mut extensions = vec![
                KeyUsage::new().digital_signature().build().unwrap(),
                ExtendedKeyUsage::new().client_auth().build().unwrap(),
            ];
            if sid {
                extensions.push(sid_extension_of(administrator));
            }
            extensions
        };
        let from_root = issued(&root, &[0x31], client(true));
        let named_from_root = issued(&root, &[0x32], client(false));
        let from_below = issued(&below, &[0x33], client(true));
        let named_from_below = issued(&below, &[0x34], client(false));
        let from_namesake = issued(&namesake, &[0x35], client(true));
        let misnamed = signed(
            below.certificate.subject_name(),
            &root.key,
            &name(&[("CN", "alice")]),
            &key(),
            &[0x36],
            client(true),
        )
        .to_der()
        .unwrap();
        let mapped = vec![
            (
                0,
                alt_security("X509:<I>DC=com,DC=contoso,CN=Contoso Root CA<SR>32").unwrap(),
            ),
            (
                0,
                alt_security("X509:<I>DC=com,DC=contoso,CN=VPN CA<SR>34").unwrap(),
            ),
        ];
        let cas = Some(vec![root.certificate.to_der().unwrap()]);
        let (_dir, cache) = store(&[("ad\\administrator", administrator)], &mapped, cas);
        drop(ErrorStack::get());
        let by = |der: &[u8]| {
            cache
                .user_by_certificate(der)
                .unwrap()
                .map(|mapped| (mapped.user.name, mapped.by))
        };
        assert_eq!(by(&from_root), Some(("ad\\administrator".into(), Mapping::Sid)));
        assert_eq!(
            by(&named_from_root),
            Some(("ad\\administrator".into(), Mapping::IssuerSerial))
        );
        for (refused, der) in [
            ("below", &from_below),
            ("named below", &named_from_below),
            ("namesake", &from_namesake),
            ("misnamed", &misnamed),
        ] {
            assert_eq!(by(der), None, "{refused}");
        }
        assert!(ErrorStack::get().errors().is_empty());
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
                principal: None,
                identity: Identity::Ipa {
                    unique_id: Some("u".into()),
                    sid: Some(sid.parse().unwrap()),
                },
            };
            staging.add_users(&[("uid=alice".into(), user)], &[]).unwrap();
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
            staging.commit(&[naming], &cas, &[]).unwrap();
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
