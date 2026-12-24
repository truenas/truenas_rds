// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use openssl::asn1::Asn1Object;
use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslMethod, SslStream};
use openssl::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Extension, X509v3Context};
use truenas_testkit::tls;
use truenas_testkit::tlv as der;

/// RFC 4556 §3.2.2 and §3.2.4.
const ID_PKINIT_SAN: &str = "1.3.6.1.5.2.2";
const ID_PKINIT_KPCLIENTAUTH: &str = "1.3.6.1.5.2.3.4";
const ID_PKINIT_KPKDC: &str = "1.3.6.1.5.2.3.5";

pub struct Pki {
    pub ca: PathBuf,
    pub stranger: PathBuf,
    pub client: String,
    proxy: (X509, PKey<Private>),
}

/// RFC 4556 §3.2.2, KRB5PrincipalName.
fn principal_name(realm: &str, name_type: u8, parts: &[&str]) -> Vec<u8> {
    let parts: Vec<u8> = parts.iter().flat_map(|part| der(0x1b, part.as_bytes())).collect();
    let name = [der(0xa0, &der(0x02, &[name_type])), der(0xa1, &der(0x30, &parts))].concat();
    der(
        0x30,
        &[
            der(0xa0, &der(0x1b, realm.as_bytes())),
            der(0xa1, &der(0x30, &name)),
        ]
        .concat(),
    )
}

fn signed(
    subject: &str,
    key: &PKey<Private>,
    serial: u32,
    issuer: Option<(&X509, &PKey<Private>)>,
    extensions: impl Fn(&X509v3Context<'_>) -> Vec<X509Extension>,
) -> X509 {
    let mut builder = tls::certificate(subject, key);
    builder
        .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    if let Some((certificate, _)) = issuer {
        builder.set_issuer_name(certificate.subject_name()).unwrap();
    }
    let made = extensions(&builder.x509v3_context(issuer.map(|(certificate, _)| &**certificate), None));
    for extension in made {
        builder.append_extension(extension).unwrap();
    }
    builder
        .sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha256())
        .unwrap();
    builder.build()
}

fn authority(subject: &str) -> (X509, PKey<Private>) {
    let key = tls::key();
    let certificate = signed(subject, &key, 1, None, |_| {
        vec![
            BasicConstraints::new().critical().ca().build().unwrap(),
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        ]
    });
    (certificate, key)
}

fn write(dir: &Path, name: &str, certificate: &X509, key: Option<&PKey<Private>>) -> PathBuf {
    let path = dir.join(format!("{name}.pem"));
    std::fs::write(&path, certificate.to_pem().unwrap()).unwrap();
    if let Some(key) = key {
        std::fs::write(
            dir.join(format!("{name}-key.pem")),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
    }
    path
}

/// RFC 4556 §3.2.2 and §3.2.4, and RFC 2818 §3.1.
pub fn issue(dir: &Path, realm: &str, user: &str) {
    let (ca, ca_key) = authority("Test CA");
    let issuer = Some((&ca, &ca_key));
    let pkinit_san = |name: Vec<u8>| {
        move |ctx: &X509v3Context<'_>| {
            SubjectAlternativeName::new()
                .other_name2(Asn1Object::from_str(ID_PKINIT_SAN).unwrap(), &name)
                .build(ctx)
                .unwrap()
        }
    };
    let kdc_key = tls::key();
    let kdc_san = pkinit_san(principal_name(realm, 2, &["krbtgt", realm]));
    let kdc = signed("KDC", &kdc_key, 2, issuer, |ctx| {
        vec![
            KeyUsage::new()
                .critical()
                .digital_signature()
                .key_encipherment()
                .build()
                .unwrap(),
            ExtendedKeyUsage::new().other(ID_PKINIT_KPKDC).build().unwrap(),
            kdc_san(ctx),
        ]
    });
    let client_key = tls::key();
    let client_san = pkinit_san(principal_name(realm, 1, &[user]));
    let client = signed(user, &client_key, 3, issuer, |ctx| {
        vec![
            KeyUsage::new().critical().digital_signature().build().unwrap(),
            ExtendedKeyUsage::new()
                .other(ID_PKINIT_KPCLIENTAUTH)
                .build()
                .unwrap(),
            client_san(ctx),
        ]
    });
    let proxy_key = tls::key();
    let proxy = signed("KDC proxy", &proxy_key, 4, issuer, |ctx| {
        vec![
            ExtendedKeyUsage::new().server_auth().build().unwrap(),
            SubjectAlternativeName::new().ip("127.0.0.1").build(ctx).unwrap(),
        ]
    });
    let (stranger, _) = authority("Another CA");
    write(dir, "ca", &ca, None);
    write(dir, "stranger", &stranger, None);
    write(dir, "kdc", &kdc, Some(&kdc_key));
    write(dir, "client", &client, Some(&client_key));
    write(dir, "proxy", &proxy, Some(&proxy_key));
}

pub fn read(dir: &Path) -> Pki {
    let file = |name: &str| dir.join(name).display().to_string();
    let proxy = X509::from_pem(&std::fs::read(dir.join("proxy.pem")).unwrap()).unwrap();
    let proxy_key = PKey::private_key_from_pem(&std::fs::read(dir.join("proxy-key.pem")).unwrap()).unwrap();
    Pki {
        ca: dir.join("ca.pem"),
        stranger: dir.join("stranger.pem"),
        client: format!("FILE:{},{}", file("client.pem"), file("client-key.pem")),
        proxy: (proxy, proxy_key),
    }
}

pub struct Proxy {
    pub port: u16,
    pub realms: Arc<Mutex<Vec<String>>>,
}

/// [MS-KKDCP] 3.2.5.
pub fn proxy(pki: &Pki, kdc: SocketAddr) -> Proxy {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor.set_certificate(&pki.proxy.0).unwrap();
    acceptor.set_private_key(&pki.proxy.1).unwrap();
    let acceptor = acceptor.build();
    let realms = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&realms);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if let Ok(mut tls) = acceptor.accept(stream)
                && let Some(realm) = relay(&mut tls, kdc)
            {
                seen.lock().unwrap().push(realm);
            }
        }
    });
    Proxy { port, realms }
}

fn tlv(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = bytes.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => (usize::from(*rest.first()?), &rest[1..]),
        0x82 => (
            usize::from(*rest.first()?) << 8 | usize::from(*rest.get(1)?),
            rest.get(2..)?,
        ),
        _ => return None,
    };
    Some((tag, rest.get(..length)?, &rest[length..]))
}

/// [MS-KKDCP] 2.2.2.
fn relay(tls: &mut SslStream<TcpStream>, kdc: SocketAddr) -> Option<String> {
    let (_, body) = truenas_testkit::http_request(tls)?;
    let (0x30, fields, _) = tlv(&body)? else {
        return None;
    };
    let (0xa0, message, rest) = tlv(fields)? else {
        return None;
    };
    let (0x04, message, _) = tlv(message)? else {
        return None;
    };
    let (0xa1, realm, _) = tlv(rest)? else {
        return None;
    };
    let (0x1b, realm, _) = tlv(realm)? else {
        return None;
    };
    let mut upstream = TcpStream::connect(kdc).ok()?;
    upstream.write_all(message).ok()?;
    let mut length = [0; 4];
    upstream.read_exact(&mut length).ok()?;
    let mut reply = length.to_vec();
    reply.resize(4 + u32::from_be_bytes(length) as usize, 0);
    upstream.read_exact(&mut reply[4..]).ok()?;
    let answer = der(0x30, &der(0xa0, &der(0x04, &reply)));
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/kerberos\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        answer.len()
    );
    tls.write_all(head.as_bytes()).ok()?;
    tls.write_all(&answer).ok()?;
    let _ = tls.shutdown();
    Some(String::from_utf8_lossy(realm).into_owned())
}
