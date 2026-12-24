// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::error::{Error, Result};
use crate::{Buffer, CLIENT_INFO, FILETIME_OF_1970, buffers, client};

const SERVER_SIGNATURE: u32 = 0x6;
const KDC_SIGNATURE: u32 = 0x7;

/// The type of a server signature, [MS-PAC] 2.8: a keyed checksum and the enctype of the key that it is
/// made under. The types of RFC 8009 and RFC 6803 are the ones a KDC makes under keys of those RFCs'
/// enctypes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureType {
    /// `KERB_CHECKSUM_HMAC_MD5` of RFC 4757 section 4, under an `rc4-hmac` key.
    HmacMd5,
    /// `hmac-sha1-96-aes128` of RFC 3962 section 7, under an `aes128-cts-hmac-sha1-96` key.
    HmacSha1Aes128,
    /// `hmac-sha1-96-aes256` of RFC 3962 section 7, under an `aes256-cts-hmac-sha1-96` key.
    HmacSha1Aes256,
    /// `hmac-sha256-128-aes128` of RFC 8009 section 7, under an `aes128-cts-hmac-sha256-128` key.
    HmacSha256Aes128,
    /// `hmac-sha384-192-aes256` of RFC 8009 section 7, under an `aes256-cts-hmac-sha384-192` key.
    HmacSha384Aes256,
    /// `cmac-camellia128` of RFC 6803 section 9, under a `camellia128-cts-cmac` key.
    CmacCamellia128,
    /// `cmac-camellia256` of RFC 6803 section 9, under a `camellia256-cts-cmac` key.
    CmacCamellia256,
}

impl SignatureType {
    fn of(value: u32) -> Option<SignatureType> {
        match value {
            0xFFFF_FF76 => Some(SignatureType::HmacMd5),
            15 => Some(SignatureType::HmacSha1Aes128),
            16 => Some(SignatureType::HmacSha1Aes256),
            17 => Some(SignatureType::CmacCamellia128),
            18 => Some(SignatureType::CmacCamellia256),
            19 => Some(SignatureType::HmacSha256Aes128),
            20 => Some(SignatureType::HmacSha384Aes256),
            _ => None,
        }
    }

    /// The Kerberos checksum type.
    pub fn checksum_type(self) -> i32 {
        match self {
            SignatureType::HmacMd5 => -138,
            SignatureType::HmacSha1Aes128 => 15,
            SignatureType::HmacSha1Aes256 => 16,
            SignatureType::HmacSha256Aes128 => 19,
            SignatureType::HmacSha384Aes256 => 20,
            SignatureType::CmacCamellia128 => 17,
            SignatureType::CmacCamellia256 => 18,
        }
    }

    /// The enctype of the key that a signature of this type is made under.
    pub fn enctype(self) -> i32 {
        match self {
            SignatureType::HmacMd5 => 23,
            SignatureType::HmacSha1Aes128 => 17,
            SignatureType::HmacSha1Aes256 => 18,
            SignatureType::HmacSha256Aes128 => 19,
            SignatureType::HmacSha384Aes256 => 20,
            SignatureType::CmacCamellia128 => 25,
            SignatureType::CmacCamellia256 => 26,
        }
    }

    /// The length in bytes of a signature of this type.
    pub fn size(self) -> usize {
        match self {
            SignatureType::HmacMd5
            | SignatureType::HmacSha256Aes128
            | SignatureType::CmacCamellia128
            | SignatureType::CmacCamellia256 => 16,
            SignatureType::HmacSha1Aes128 | SignatureType::HmacSha1Aes256 => 12,
            SignatureType::HmacSha384Aes256 => 24,
        }
    }
}

/// A PAC held to what a server checks before it verifies the server signature, [MS-PAC] 2.8.4, with the
/// bytes that the signature covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    kind: SignatureType,
    signature: Vec<u8>,
    kdc_kind: u32,
    kdc_signature: Vec<u8>,
    covered: Vec<u8>,
}

impl Signed {
    /// Check `bytes` as the PAC of a ticket whose client is `client` and whose time of authentication is
    /// `auth_time`, in seconds since 1970. `client` is the ticket's client name without its realm, its
    /// components joined by `/` and no character escaped, which is what [MS-KILE] 3.3.5.6.4.2 puts in the
    /// client information.
    ///
    /// The buffers are laid out as [`Pac::decode`](crate::Pac::decode) requires, and no two of them overlap.
    /// There is one server signature, one KDC signature and one client information. The server signature is
    /// of a [`SignatureType`] and of that type's length. The KDC signature is made under the KDC's own key,
    /// of whatever type that key takes. Where that type is a `SignatureType`, the signature is of the type's
    /// length, and an RODC's two-byte identifier may follow it. The client information names `client`, and
    /// its `ClientId` is `auth_time` as a `FILETIME` ([MS-DTYP] 2.3.3).
    ///
    /// The covered bytes are the PAC with every byte after the `SignatureType` of both signatures zeroed.
    pub fn check(bytes: &[u8], client: &str, auth_time: u32) -> Result<Signed> {
        let buffers = buffers(bytes)?;
        let mut spans: Vec<&Buffer> = buffers.iter().filter(|buffer| buffer.size > 0).collect();
        spans.sort_by_key(|buffer| buffer.start);
        if let Some(pair) = spans
            .windows(2)
            .find(|pair| pair[1].start < pair[0].start + pair[0].size)
        {
            return Err(Error::new("buffers that overlap", pair[1].at));
        }
        let server = one(
            &buffers,
            SERVER_SIGNATURE,
            "a PAC without a server signature",
            "a second server signature",
        )?;
        let kdc = one(
            &buffers,
            KDC_SIGNATURE,
            "a PAC without a KDC signature",
            "a second KDC signature",
        )?;
        let info = one(
            &buffers,
            CLIENT_INFO,
            "a PAC without a client information",
            "a second client information",
        )?;
        let (kind, signature) = signature_of(bytes, server)?;
        let (kdc_kind, kdc_signature) = kdc_signature_of(bytes, kdc)?;
        let named = client::decode(info.span(bytes), info.start)?;
        if named.name != client {
            return Err(Error::new(
                "a client information that names another client",
                info.start + 10,
            ));
        }
        if named.auth_time != u64::from(auth_time) * 10_000_000 + FILETIME_OF_1970 {
            return Err(Error::new(
                "a client information of another time of authentication",
                info.start,
            ));
        }
        let mut covered = bytes.to_vec();
        for buffer in [server, kdc] {
            covered[buffer.start + 4..buffer.start + buffer.size].fill(0);
        }
        Ok(Signed {
            kind,
            signature: signature.to_vec(),
            kdc_kind,
            kdc_signature: kdc_signature.to_vec(),
            covered,
        })
    }

    /// The type of the server signature, which names the enctype of the key that it is made under.
    pub fn signature_type(&self) -> SignatureType {
        self.kind
    }

    /// The server signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The type of the KDC signature, as the PAC gives it.
    pub fn kdc_signature_type(&self) -> u32 {
        self.kdc_kind
    }

    /// The KDC signature, which a DC checks for a server ([MS-APDS] 3.2.5.5). Where its type is a
    /// [`SignatureType`] it is of that type's length, without an RODC's identifier. Otherwise it is the rest
    /// of its buffer.
    pub fn kdc_signature(&self) -> &[u8] {
        &self.kdc_signature
    }

    /// The bytes that the server signature is a keyed checksum of, under key usage 17,
    /// `KERB_NON_KERB_CKSUM_SALT` of [MS-KILE] 3.1.5.9.
    pub fn covered(&self) -> &[u8] {
        &self.covered
    }
}

fn one<'a>(
    buffers: &'a [Buffer],
    kind: u32,
    missing: &'static str,
    second: &'static str,
) -> Result<&'a Buffer> {
    let mut found = buffers.iter().filter(|buffer| buffer.kind == kind);
    let first = found.next().ok_or_else(|| Error::new(missing, 0))?;
    match found.next() {
        Some(again) => Err(Error::new(second, again.at)),
        None => Ok(first),
    }
}

fn signature_of<'a>(bytes: &'a [u8], buffer: &Buffer) -> Result<(SignatureType, &'a [u8])> {
    let span = buffer.span(bytes);
    let word = span
        .get(..4)
        .ok_or_else(|| Error::new("a signature shorter than its type", buffer.start))?;
    let kind = SignatureType::of(u32::from_le_bytes(word.try_into().expect("four bytes")))
        .ok_or_else(|| Error::new("a signature of an unknown type", buffer.start))?;
    if span.len() - 4 != kind.size() {
        return Err(Error::new(
            "a signature whose length is not its type's",
            buffer.start,
        ));
    }
    Ok((kind, &span[4..4 + kind.size()]))
}

fn kdc_signature_of<'a>(bytes: &'a [u8], buffer: &Buffer) -> Result<(u32, &'a [u8])> {
    let span = buffer.span(bytes);
    let word = span
        .get(..4)
        .ok_or_else(|| Error::new("a signature shorter than its type", buffer.start))?;
    let kind = u32::from_le_bytes(word.try_into().expect("four bytes"));
    let rest = &span[4..];
    match SignatureType::of(kind) {
        Some(named) if rest.len() == named.size() || rest.len() == named.size() + 2 => {
            Ok((kind, &rest[..named.size()]))
        }
        Some(_) => Err(Error::new(
            "a KDC signature whose length is not its type's",
            buffer.start,
        )),
        None => Ok((kind, rest)),
    }
}
