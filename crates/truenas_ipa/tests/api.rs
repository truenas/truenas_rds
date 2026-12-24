// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! FreeIPA's JSON API without I/O: the envelope of a call, the request that carries it, Negotiate's fields
//! (RFC 4559), the reasons of RFC 5280 §5.3.1, and a host's certificate request.

use openssl::bn::BigNum;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509Req;
use serde_json::{Value, json};
use truenas_ipa::Error;
use truenas_ipa::api::{
    CertificateRequest, Challenge, Issued, PATH, Reason, answer, authorization, body, certificate_request,
    certificate_revocation, challenge, request,
};
use truenas_rds_common::base64;
use truenas_rds_common::http::Response;
use truenas_testkit::tls;

fn decoded(body: &[u8]) -> Value {
    serde_json::from_slice(body).unwrap()
}

fn response(fields: &str) -> Response {
    Response::decode(format!("HTTP/1.1 401 Unauthorized\r\n{fields}Content-Length: 0\r\n\r\n").as_bytes())
        .unwrap()
}

/// [`body`] and [`PATH`]: a call is `method`, `params` of the positional arguments and the named options, and
/// an `id`, and it is posted to `/ipa/json`.
#[test]
fn the_envelope_of_a_call() {
    let options = serde_json::Map::from_iter([("all".to_owned(), Value::Bool(true))]);
    let call = body("host_show", vec![Value::from("host.ipa.example")], options);
    assert_eq!(
        decoded(&call),
        json!({"method": "host_show", "params": [["host.ipa.example"], {"all": true}], "id": 0})
    );
    assert_eq!(PATH, "/ipa/json");
}

/// RFC 9112 §3 and RFC 4559 §4.2: the POST that carries a call, with FreeIPA's own page as its Referer and
/// the token under Negotiate.
#[test]
fn the_request_of_a_call() {
    let call = br#"{"id":0}"#;
    let posted = request("ipa.example.com", Some(&[0xfb, 0xff]), call).unwrap();
    assert_eq!(
        posted,
        b"POST /ipa/json HTTP/1.1\r\nHost: ipa.example.com\r\nReferer: https://ipa.example.com/ipa\r\n\
          Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Negotiate +/8=\r\n\
          Content-Length: 8\r\n\r\n{\"id\":0}"
    );
    let bare = request("ipa.example.com", None, call).unwrap();
    assert!(!bare.windows(14).any(|window| window == b"Authorization:"));
    assert!(matches!(request("ipa example", None, call), Err(Error::Http(_))));
}

/// RFC 4559 §4.2 and §5: the Authorization field of the example's first token, which is base64, as it was
/// sent.
#[test]
fn rfc4559_4_2_the_authorization_field() {
    let token = base64::decode(b"a87421000492aa874209af8bc028").unwrap();
    assert_eq!(authorization(&token), b"Negotiate a87421000492aa874209af8bc028");
}

/// RFC 4559 §4.1 and §5, and RFC 9110 §11.1: a first 401 carries the scheme alone, a later one or a 200 a
/// token, the scheme matches without regard to case beside other challenges, and two Negotiate challenges or
/// a token that is not base64 are refused. The example's second token is an illustration that is not base64.
#[test]
fn rfc4559_4_1_the_challenge() {
    assert_eq!(
        challenge(&response("WWW-Authenticate: Negotiate\r\n")).unwrap(),
        Challenge::Bare
    );
    assert_eq!(
        challenge(&response("WWW-Authenticate: Negotiate +/8=\r\n")).unwrap(),
        Challenge::Token(vec![0xfb, 0xff])
    );
    assert_eq!(
        challenge(&response(
            "WWW-Authenticate: Basic realm=\"x\", negotiate YQ==\r\n"
        ))
        .unwrap(),
        Challenge::Token(b"a".to_vec())
    );
    assert_eq!(
        challenge(&response("WWW-Authenticate: Basic realm=\"x\"\r\n")).unwrap(),
        Challenge::None
    );
    assert_eq!(challenge(&response("")).unwrap(), Challenge::None);
    for refused in [
        "WWW-Authenticate: Negotiate 749efa7b23409c20b92356\r\n",
        "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: Negotiate YQ==\r\n",
    ] {
        assert!(
            matches!(challenge(&response(refused)), Err(Error::Malformed(_))),
            "{refused}"
        );
    }
}

/// [`answer`]: an answer gives its `result`, or its `error` as `Error::Api`. One that is not a JSON object,
/// that holds neither or whose `error` is not an object is refused.
#[test]
fn the_answer_of_a_call() {
    let found =
        answer(br#"{"result": {"value": "x"}, "error": null, "id": 0, "principal": "admin@IPA.EXAMPLE"}"#);
    assert_eq!(found.unwrap(), json!({"value": "x"}));
    let failed = answer(
        br#"{"result": null, "error": {"code": 4001, "name": "NotFound", "message": "no such entry"}}"#,
    );
    match failed {
        Err(Error::Api { code, name, message }) => {
            assert_eq!(
                (code, name.as_str(), message.as_str()),
                (Some(4001), "NotFound", "no such entry")
            )
        }
        other => panic!("{other:?}"),
    }
    for refused in [
        &br#"not JSON"#[..],
        br#"[1, 2]"#,
        br#"{"id": 0}"#,
        br#"{"error": "a string"}"#,
    ] {
        assert!(
            matches!(answer(refused), Err(Error::Malformed(_))),
            "{}",
            String::from_utf8_lossy(refused)
        );
    }
}

/// RFC 5280 §5.3.1: the CRLReason numbers, where 7 is unused.
#[test]
fn rfc5280_5_3_1_the_reasons() {
    let reasons = [
        (Reason::Unspecified, 0),
        (Reason::KeyCompromise, 1),
        (Reason::CaCompromise, 2),
        (Reason::AffiliationChanged, 3),
        (Reason::Superseded, 4),
        (Reason::CessationOfOperation, 5),
        (Reason::CertificateHold, 6),
        (Reason::RemoveFromCrl, 8),
        (Reason::PrivilegeWithdrawn, 9),
        (Reason::AaCompromise, 10),
    ];
    for (reason, code) in reasons {
        assert_eq!(reason.code(), code, "{reason:?}");
    }
}

/// [`certificate_request`] and [`certificate_revocation`]: `cert_request` carries the request and its
/// principal and asks for the chain, and `cert_revoke` carries the serial number in hexadecimal and the
/// reason's number. A request that is not UTF-8 is refused.
#[test]
fn the_certificate_calls() {
    let pem = b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n";
    let call = certificate_request(pem, "host/host.ipa.example@IPA.EXAMPLE").unwrap();
    assert_eq!(
        decoded(&call),
        json!({
            "method": "cert_request",
            "params": [
                [String::from_utf8(pem.to_vec()).unwrap()],
                {"principal": "host/host.ipa.example@IPA.EXAMPLE", "chain": true}
            ],
            "id": 0
        })
    );
    assert!(matches!(
        certificate_request(b"\xff", "x"),
        Err(Error::Invalid(_))
    ));
    let call = certificate_revocation(&[0x01, 0xab, 0x00], Reason::CessationOfOperation);
    assert_eq!(
        decoded(&call),
        json!({"method": "cert_revoke", "params": [["0x01AB00"], {"revocation_reason": 5}], "id": 0})
    );
}

fn certificate(key: &PKey<Private>, serial: &[u8], name: &str) -> Vec<u8> {
    let mut builder = tls::certificate(name, key);
    let serial = BigNum::from_slice(serial).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.sign(key, MessageDigest::sha256()).unwrap();
    builder.build().to_der().unwrap()
}

/// [`Issued::from_result`]: a `cert_request` result gives the certificate, its serial number from the
/// certificate itself since a serial of 128 bits is past a JSON number, and the chain above it without the
/// certificate that heads it. A result whose certificate is missing, is not base64 or is not DER, or whose
/// chain is not a list, is refused.
#[test]
fn an_issued_certificate() {
    let serial = [
        0x7f, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
    ];
    let key = tls::key();
    let issued = certificate(&key, &serial, "host.ipa.example");
    let ca = certificate(&key, &[0x01], "Certificate Authority");
    let encoded = |der: &[u8]| Value::String(base64::encode(der));
    let result = json!({
        "result": {
            "certificate": encoded(&issued),
            "certificate_chain": [{"__base64__": encoded(&issued)}, {"__base64__": encoded(&ca)}],
            "serial_number": 1.0,
        },
        "value": "1",
    });
    assert_eq!(
        Issued::from_result(&result).unwrap(),
        Issued {
            certificate: issued.clone(),
            serial: serial.to_vec(),
            chain: vec![ca],
        }
    );
    let alone = json!({"result": {"certificate": encoded(&issued)}});
    assert!(Issued::from_result(&alone).unwrap().chain.is_empty());
    for refused in [
        json!({"certificate": encoded(&issued)}),
        json!({"result": {"certificate": "not base64!"}}),
        json!({"result": {"certificate": {"__base64__": 7}}}),
        json!({"result": {"certificate": base64::encode(b"not DER")}}),
        json!({"result": {"certificate": encoded(&issued), "certificate_chain": "x"}}),
    ] {
        assert!(
            matches!(Issued::from_result(&refused), Err(Error::Malformed(_))),
            "{refused}"
        );
    }
}

/// [`CertificateRequest::new`]: a host's request names it as its subject's CN and in its subject alternative
/// name, is signed by its new key, and is refused for a name that is not a host's.
#[test]
fn a_hosts_certificate_request() {
    let made = CertificateRequest::new("Host.IPA.Example").unwrap();
    let request = X509Req::from_pem(made.request()).unwrap();
    let key = PKey::private_key_from_pem(made.key()).unwrap();
    assert!(request.verify(&key).unwrap());
    assert!(request.public_key().unwrap().public_eq(&key));
    let cn: Vec<String> = request
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .map(|entry| entry.data().to_string().unwrap())
        .collect();
    assert_eq!(cn, ["host.ipa.example"]);
    let text = String::from_utf8(request.to_text().unwrap()).unwrap();
    assert!(text.contains("DNS:host.ipa.example"), "{text}");
    assert_eq!(key.bits(), 2048);
    assert!(made.key().starts_with(b"-----BEGIN PRIVATE KEY-----"));
    assert!(matches!(
        CertificateRequest::new("not a host"),
        Err(Error::Invalid(_))
    ));
}
