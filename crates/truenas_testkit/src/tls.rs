// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Keys and certificates for the TLS servers of the suites, from the `openssl` crate.

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};

/// A new key on the curve P-256.
pub fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
    PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a key")
}

/// A version 3 certificate of `key` whose subject is the common name `cn`, under a random serial of 64 bits
/// and valid from now for a day. It names its subject as its issuer, and it is not signed yet.
pub fn certificate(cn: &str, key: &PKey<Private>) -> X509Builder {
    let mut name = X509NameBuilder::new().expect("a name");
    name.append_entry_by_nid(Nid::COMMONNAME, cn)
        .expect("a common name");
    let name = name.build();
    let mut builder = X509Builder::new().expect("a certificate");
    builder.set_version(2).expect("version 3");
    let mut serial = BigNum::new().expect("a serial");
    serial.rand(64, MsbOption::MAYBE_ZERO, false).expect("a serial");
    builder
        .set_serial_number(&serial.to_asn1_integer().expect("a serial"))
        .expect("a serial");
    builder.set_subject_name(&name).expect("a subject");
    builder.set_issuer_name(&name).expect("an issuer");
    builder.set_pubkey(key).expect("a public key");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("a time"))
        .expect("a start");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("a time"))
        .expect("an end");
    builder
}

/// A CA of a new key, whose certificate for the common name `cn` it signs itself. Its basic constraints of
/// RFC 5280 §4.2.1.9 make it a CA, and its key usage of §4.2.1.3 is the signing of certificates. Both
/// extensions are critical.
pub fn authority(cn: &str) -> (X509, PKey<Private>) {
    let key = key();
    let mut builder = certificate(cn, &key);
    let constraints = BasicConstraints::new().critical().ca().build();
    builder
        .append_extension(constraints.expect("basic constraints"))
        .expect("basic constraints");
    let usage = KeyUsage::new().critical().key_cert_sign().build();
    builder
        .append_extension(usage.expect("a key usage"))
        .expect("a key usage");
    builder.sign(&key, MessageDigest::sha256()).expect("a signature");
    (builder.build(), key)
}

/// A certificate of a new key for the common name `cn`, which the CA `ca` signs with `ca_key`. Its subject's
/// alternative names of RFC 5280 §4.2.1.6 are the addresses `ips` and the DNS names `dns`, and it has no such
/// extension where both are empty.
pub fn issued(
    ca: &X509,
    ca_key: &PKey<Private>,
    cn: &str,
    ips: &[&str],
    dns: &[&str],
) -> (X509, PKey<Private>) {
    let key = key();
    let mut builder = certificate(cn, &key);
    builder.set_issuer_name(ca.subject_name()).expect("an issuer");
    if !ips.is_empty() || !dns.is_empty() {
        let mut names = SubjectAlternativeName::new();
        for ip in ips {
            names.ip(ip);
        }
        for name in dns {
            names.dns(name);
        }
        let names = names.build(&builder.x509v3_context(Some(ca), None));
        builder
            .append_extension(names.expect("the alternative names"))
            .expect("the alternative names");
    }
    builder
        .sign(ca_key, MessageDigest::sha256())
        .expect("a signature");
    (builder.build(), key)
}
