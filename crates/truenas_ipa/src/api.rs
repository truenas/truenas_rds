// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! FreeIPA's JSON API, which a client reaches over HTTPS with Negotiate, without I/O.
//!
//! A call is a POST to [`PATH`] of `{"method", "params": [args, options], "id"}`, and the answer holds the
//! command's `result`, or its `error`. FreeIPA refuses a POST whose Referer is not its own API's page, so
//! [`request`] sets one. A request authenticates with Negotiate (RFC 4559), whose fields [`authorization`]
//! writes and [`challenge`] reads.
//!
//! [`CertificateRequest::new`] makes a key and a request for a host's certificate, [`Issued`] reads what
//! `cert_request` gives back, and [`Reason`] is why a certificate is revoked.

use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::x509::extension::SubjectAlternativeName;
use openssl::x509::{X509, X509NameBuilder, X509ReqBuilder};
use serde_json::{Map, Value};
use truenas_rds_common::base64;
use truenas_rds_common::http::{Request, Response};
use truenas_ros::secrets::scrub_vec;

use crate::error::{Error, Result};
use crate::names;

/// Where a client posts its calls.
pub const PATH: &str = "/ipa/json";

/// The body of a call of `method` with the positional `args` and the named `options`.
pub fn body(method: &str, args: Vec<Value>, options: Map<String, Value>) -> Vec<u8> {
    let call = Value::Object(Map::from_iter([
        ("method".to_owned(), Value::String(method.to_owned())),
        (
            "params".to_owned(),
            Value::Array(vec![Value::Array(args), Value::Object(options)]),
        ),
        ("id".to_owned(), Value::from(0)),
    ]));
    serde_json::to_vec(&call).expect("JSON values are written")
}

/// The HTTP request of a call to the server `server`, which carries `body` and, under Negotiate, `token`. The
/// Referer is the server's own API page.
pub fn request(server: &str, token: Option<&[u8]>, body: &[u8]) -> Result<Vec<u8>> {
    let referer = format!("https://{server}/ipa");
    let authorization = token.map(authorization);
    let mut fields: Vec<(&str, &[u8])> = vec![
        ("Referer", referer.as_bytes()),
        ("Content-Type", b"application/json"),
        ("Accept", b"application/json"),
    ];
    if let Some(value) = &authorization {
        fields.push(("Authorization", value));
    }
    let request = Request {
        method: "POST",
        target: PATH,
        host: server,
        fields,
        body: Some(body),
    };
    request.encode().map_err(Error::Http)
}

/// The value of an Authorization field that carries `token` under Negotiate (RFC 4559 §4.2).
pub fn authorization(token: &[u8]) -> Vec<u8> {
    format!("Negotiate {}", base64::encode(token)).into_bytes()
}

/// The Negotiate challenge of a response (RFC 4559 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Challenge {
    /// The response's WWW-Authenticate fields hold no Negotiate challenge.
    None,
    /// The challenge has no token, as the first 401 has it.
    Bare,
    /// The challenge carries this token, which continues or completes the context.
    Token(Vec<u8>),
}

/// The Negotiate challenge among the WWW-Authenticate fields of `response`. The scheme compares without
/// regard to case (RFC 9110 §11.1), and the token is base64 (RFC 4559 §4.1). A token that is not base64, and
/// more than one Negotiate challenge, are refused.
pub fn challenge(response: &Response) -> Result<Challenge> {
    let mut found = Challenge::None;
    for part in response.list("www-authenticate") {
        let (scheme, rest) = part.split_at(part.iter().position(|&b| b == b' ').unwrap_or(part.len()));
        if !scheme.eq_ignore_ascii_case(b"Negotiate") {
            continue;
        }
        if found != Challenge::None {
            return Err(Error::Malformed(
                "a response with two Negotiate challenges".into(),
            ));
        }
        let token = &rest[rest.iter().take_while(|&&b| matches!(b, b' ' | b'\t')).count()..];
        found = if token.is_empty() {
            Challenge::Bare
        } else {
            Challenge::Token(
                base64::decode(token)
                    .ok_or_else(|| Error::Malformed("a Negotiate token that is not base64".into()))?,
            )
        };
    }
    Ok(found)
}

/// The `result` of the answer `body`, or the command's `error` as [`Error::Api`].
pub fn answer(body: &[u8]) -> Result<Value> {
    let answer: Value = serde_json::from_slice(body)
        .map_err(|err| Error::Malformed(format!("an answer that is not JSON: {err}")))?;
    let Value::Object(mut answer) = answer else {
        return Err(Error::Malformed("an answer that is not an object".into()));
    };
    match answer.remove("error") {
        None | Some(Value::Null) => answer
            .remove("result")
            .ok_or_else(|| Error::Malformed("an answer with neither a result nor an error".into())),
        Some(Value::Object(error)) => Err(Error::Api {
            code: error.get("code").and_then(Value::as_i64),
            name: error
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        }),
        Some(_) => Err(Error::Malformed("an error that is not an object".into())),
    }
}

/// Why a certificate is revoked, the CRLReason of RFC 5280 §5.3.1, which `cert_revoke` takes by its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// `unspecified` (0).
    Unspecified,
    /// `keyCompromise` (1).
    KeyCompromise,
    /// `cACompromise` (2).
    CaCompromise,
    /// `affiliationChanged` (3).
    AffiliationChanged,
    /// `superseded` (4).
    Superseded,
    /// `cessationOfOperation` (5).
    CessationOfOperation,
    /// `certificateHold` (6).
    CertificateHold,
    /// `removeFromCRL` (8), which takes a certificate off hold.
    RemoveFromCrl,
    /// `privilegeWithdrawn` (9).
    PrivilegeWithdrawn,
    /// `aACompromise` (10).
    AaCompromise,
}

impl Reason {
    /// The number of the reason.
    pub fn code(self) -> u8 {
        match self {
            Reason::Unspecified => 0,
            Reason::KeyCompromise => 1,
            Reason::CaCompromise => 2,
            Reason::AffiliationChanged => 3,
            Reason::Superseded => 4,
            Reason::CessationOfOperation => 5,
            Reason::CertificateHold => 6,
            Reason::RemoveFromCrl => 8,
            Reason::PrivilegeWithdrawn => 9,
            Reason::AaCompromise => 10,
        }
    }
}

/// The body of a `cert_request` of `csr`, a request in PEM, for the principal `principal`. It asks for the
/// chain of CAs above the certificate, which the server gives only when asked.
pub fn certificate_request(csr: &[u8], principal: &str) -> Result<Vec<u8>> {
    let csr = std::str::from_utf8(csr).map_err(|_| Error::Invalid("a request that is not PEM".into()))?;
    let options = Map::from_iter([
        ("principal".to_owned(), Value::String(principal.to_owned())),
        ("chain".to_owned(), Value::Bool(true)),
    ]);
    Ok(body("cert_request", vec![Value::String(csr.to_owned())], options))
}

/// The body of a `cert_revoke` of the certificate whose serial number is `serial`, its bytes from the most
/// significant, for `reason`.
pub fn certificate_revocation(serial: &[u8], reason: Reason) -> Vec<u8> {
    let hex: String = serial.iter().map(|byte| format!("{byte:02X}")).collect();
    let options = Map::from_iter([("revocation_reason".to_owned(), Value::from(reason.code()))]);
    body("cert_revoke", vec![Value::String(format!("0x{hex}"))], options)
}

/// A certificate that `cert_request` issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    /// The certificate in DER.
    pub certificate: Vec<u8>,
    /// Its serial number, its bytes from the most significant.
    pub serial: Vec<u8>,
    /// The certificates of the CAs above it in DER, nearest first, where the server gives them.
    pub chain: Vec<Vec<u8>>,
}

impl Issued {
    /// The certificate that the `result` of a `cert_request` holds. The serial number is the certificate's
    /// own, since FreeIPA's may be past what a JSON number holds. A certificate is base64, as text or as the
    /// `{"__base64__": text}` in which FreeIPA writes a binary value, which is how it writes the chain.
    pub fn from_result(result: &Value) -> Result<Issued> {
        let issued = result
            .get("result")
            .ok_or_else(|| Error::Malformed("a cert_request result without its certificate".into()))?;
        let der = |value: &Value| -> Result<Vec<u8>> {
            let text = match value {
                Value::Object(binary) => binary.get("__base64__").and_then(Value::as_str),
                text => text.as_str(),
            };
            text.and_then(|text| base64::decode(text.as_bytes()))
                .ok_or_else(|| Error::Malformed("a certificate that is not base64".into()))
        };
        let certificate = der(issued
            .get("certificate")
            .ok_or_else(|| Error::Malformed("a cert_request result without its certificate".into()))?)?;
        let serial = X509::from_der(&certificate)
            .and_then(|parsed| parsed.serial_number().to_bn())
            .map(|serial| serial.to_vec())
            .map_err(|err| Error::Malformed(format!("a certificate that does not parse: {err}")))?;
        let chain = match issued.get("certificate_chain") {
            None => Vec::new(),
            Some(Value::Array(chain)) => chain.iter().skip(1).map(der).collect::<Result<_>>()?,
            Some(_) => return Err(Error::Malformed("a certificate chain that is not a list".into())),
        };
        Ok(Issued {
            certificate,
            serial,
            chain,
        })
    }
}

/// A new key and the request for a host's certificate. The key is burned when this is dropped.
pub struct CertificateRequest {
    key: Vec<u8>,
    request: Vec<u8>,
}

impl CertificateRequest {
    /// A new RSA key of 2048 bits and a request in PEM for the host `fqdn`, whose subject's CN and subject
    /// alternative name are the host's name, as FreeIPA's `caIPAserviceCert` profile takes them. The request
    /// is signed with SHA-256.
    pub fn new(fqdn: &str) -> Result<CertificateRequest> {
        let fqdn = names::host(fqdn)?;
        let failed = |err: openssl::error::ErrorStack| Error::Invalid(format!("OpenSSL: {err}"));
        let key = PKey::from_rsa(Rsa::generate(2048).map_err(failed)?).map_err(failed)?;
        let mut name = X509NameBuilder::new().map_err(failed)?;
        name.append_entry_by_nid(Nid::COMMONNAME, &fqdn).map_err(failed)?;
        let name = name.build();
        let mut request = X509ReqBuilder::new().map_err(failed)?;
        request.set_version(0).map_err(failed)?;
        request.set_subject_name(&name).map_err(failed)?;
        request.set_pubkey(&key).map_err(failed)?;
        let alternative = SubjectAlternativeName::new()
            .dns(&fqdn)
            .build(&request.x509v3_context(None))
            .map_err(failed)?;
        let mut extensions = Stack::new().map_err(failed)?;
        extensions.push(alternative).map_err(failed)?;
        request.add_extensions(&extensions).map_err(failed)?;
        request.sign(&key, MessageDigest::sha256()).map_err(failed)?;
        Ok(CertificateRequest {
            key: key.private_key_to_pem_pkcs8().map_err(failed)?,
            request: request.build().to_pem().map_err(failed)?,
        })
    }

    /// The key in PKCS #8 PEM, which only the host may read.
    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// The request in PEM.
    pub fn request(&self) -> &[u8] {
        &self.request
    }
}

impl Drop for CertificateRequest {
    fn drop(&mut self) {
        scrub_vec(&mut self.key);
    }
}

impl std::fmt::Debug for CertificateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateRequest").finish_non_exhaustive()
    }
}
