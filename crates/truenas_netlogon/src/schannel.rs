// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The secure channel's keys under AES, and the signature token of Netlogon as its own security provider
//! (MS-NRPC 3.1.4 and 3.3.4.2).
//!
//! [`session_key`] is the key of MS-NRPC 3.1.4.3.1 and [`credential`] the computation of 3.1.4.4.1. A
//! [`Sealer`] is one end of a channel. It seals and signs each message that the end sends and unseals and
//! checks each that it receives, with an `NL_AUTH_SHA2_SIGNATURE` (2.2.1.3.3) for each. The end keeps one
//! sequence number, which each message in either direction advances (3.3.4.2.1 to 3.3.4.2.4). The checksum is
//! HMAC-SHA256 cut to 8 bytes, and the confounder, the message and the sequence number are AES-128 in 8-bit
//! CFB mode. Where header signing was negotiated, the PDU's header and its sec_trailer are in the checksum as
//! well.

use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};

/// The length of an `NL_AUTH_SHA2_SIGNATURE`, whose last 24 bytes are reserved.
pub const TOKEN_LEN: usize = 56;

/// HMAC-SHA256 as the signature algorithm (MS-NRPC 2.2.1.3.3).
pub const SIGNATURE_HMAC_SHA256: [u8; 2] = [0x13, 0x00];

/// AES-128 as the seal algorithm (MS-NRPC 2.2.1.3.3).
pub const SEAL_AES128: [u8; 2] = [0x1a, 0x00];

/// Why a token was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The token is not an `NL_AUTH_SHA2_SIGNATURE` that seals with AES.
    Malformed(&'static str),
    /// The sequence number is not the one that comes next.
    Sequence,
    /// The checksum does not match the message.
    Checksum,
    /// OpenSSL failed.
    Crypto(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Malformed(what) => write!(f, "a Netlogon signature token that is malformed: {what}"),
            Error::Sequence => write!(f, "a Netlogon signature token out of sequence"),
            Error::Checksum => write!(f, "a Netlogon signature token whose checksum does not match"),
            Error::Crypto(why) => write!(f, "OpenSSL: {why}"),
        }
    }
}

impl std::error::Error for Error {}

/// What a seal, an unseal or a derivation of the channel's keys gives.
pub type Result<T> = std::result::Result<T, Error>;

fn crypto(err: openssl::error::ErrorStack) -> Error {
    Error::Crypto(err.to_string())
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32]> {
    let key = PKey::hmac(key).map_err(crypto)?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key).map_err(crypto)?;
    for part in parts {
        signer.update(part).map_err(crypto)?;
    }
    let mut out = [0; 32];
    signer.sign(&mut out).map_err(crypto)?;
    Ok(out)
}

fn cfb8(mode: Mode, key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) -> Result<()> {
    let mut crypter = Crypter::new(Cipher::aes_128_cfb8(), mode, key, Some(iv)).map_err(crypto)?;
    let mut out = vec![0; data.len() + 16];
    let mut written = crypter.update(data, &mut out).map_err(crypto)?;
    written += crypter.finalize(&mut out[written..]).map_err(crypto)?;
    debug_assert_eq!(written, data.len());
    data.copy_from_slice(&out[..data.len()]);
    Ok(())
}

/// The NT hash of `password`, MD4 of its UTF-16LE (MS-NRPC 3.1.4.3, MS-NLMP 3.3.1), which OpenSSL gives
/// through its legacy provider.
pub fn nt_hash(password: &str) -> Result<[u8; 16]> {
    let _legacy = openssl::provider::Provider::try_load(None, "legacy", true).map_err(crypto)?;
    let units: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let md4 =
        MessageDigest::from_nid(openssl::nid::Nid::MD4).ok_or_else(|| Error::Crypto("no MD4".into()))?;
    let digest = openssl::hash::hash(md4, &units).map_err(crypto)?;
    Ok(digest[..].try_into().expect("16 bytes"))
}

/// The session key of MS-NRPC 3.1.4.3.1, the first 16 bytes of HMAC-SHA256 under the account's NT hash of
/// the client's challenge and then the server's.
pub fn session_key(nt_hash: &[u8; 16], client: &[u8; 8], server: &[u8; 8]) -> Result<[u8; 16]> {
    let digest = hmac_sha256(nt_hash, &[client, server])?;
    Ok(digest[..16].try_into().expect("16 bytes of 32"))
}

/// The Netlogon credential of MS-NRPC 3.1.4.4.1, `input` under the session key in AES-128 CFB8 with an IV
/// of zeros.
pub fn credential(session_key: &[u8; 16], input: &[u8; 8]) -> Result<[u8; 8]> {
    let mut output = *input;
    cfb8(Mode::Encrypt, session_key, &[0; 16], &mut output)?;
    Ok(output)
}

/// Which end of the channel a [`Sealer`] is. A client's tokens carry its sequence numbers with their high
/// bit set, as MS-NRPC 3.3.4.2.1 has it, and a server's without.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The client, which seals with the bit set and checks the server's tokens without it.
    Client,
    /// The server, the other way round.
    Server,
}

/// The PDU's header and its sec_trailer, which the checksum covers where header signing was negotiated.
#[derive(Clone, Copy, Debug)]
pub struct Header<'a> {
    /// The PDU's header, the common header and the request's or response's own.
    pub pdu: &'a [u8],
    /// The sec_trailer, before the token.
    pub trailer: &'a [u8],
}

/// One end of a secure channel, with the end's sequence number.
pub struct Sealer {
    session_key: [u8; 16],
    role: Role,
    sequence: u64,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sealer")
            .field("role", &self.role)
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

impl Drop for Sealer {
    fn drop(&mut self) {
        self.session_key.fill(0);
    }
}

fn sequence(number: u64, client: bool) -> [u8; 8] {
    let low = (number as u32).to_be_bytes();
    let high = ((number >> 32) as u32).to_be_bytes();
    let mut copy = [low[0], low[1], low[2], low[3], high[0], high[1], high[2], high[3]];
    if client {
        copy[4] |= 0x80;
    }
    copy
}

fn doubled(eight: &[u8; 8]) -> [u8; 16] {
    let mut iv = [0; 16];
    iv[..8].copy_from_slice(eight);
    iv[8..].copy_from_slice(eight);
    iv
}

impl Sealer {
    /// The end of a channel of `session_key` that `role` is, with its sequence number at 0.
    pub fn new(session_key: [u8; 16], role: Role) -> Sealer {
        Sealer {
            session_key,
            role,
            sequence: 0,
        }
    }

    /// Encrypt `data` in place under the session key, AES-128 in CFB8 mode with an IV of zeros, which is how
    /// MS-NRPC 3.4.5.3.2 has a client protect the data of a generic logon once AES was negotiated.
    pub fn encrypt(&self, data: &mut [u8]) -> Result<()> {
        cfb8(Mode::Encrypt, &self.session_key, &[0; 16], data)
    }

    fn seal_key(&self) -> [u8; 16] {
        let mut key = self.session_key;
        for byte in &mut key {
            *byte ^= 0xf0;
        }
        key
    }

    fn checksum(
        &self,
        first: &[u8],
        confounder: &[u8; 8],
        message: &[u8],
        header: Option<Header<'_>>,
    ) -> Result<[u8; 8]> {
        let digest = match header {
            Some(header) => hmac_sha256(
                &self.session_key,
                &[first, confounder, header.pdu, message, header.trailer],
            )?,
            None => hmac_sha256(&self.session_key, &[first, confounder, message])?,
        };
        Ok(digest[..8].try_into().expect("8 bytes of 32"))
    }

    /// Seal `message` in place, with `confounder`, which must be random, and give the token that goes with
    /// it. A seal that fails leaves `message` and the sequence number as they were.
    pub fn seal(
        &mut self,
        confounder: [u8; 8],
        message: &mut [u8],
        header: Option<Header<'_>>,
    ) -> Result<[u8; TOKEN_LEN]> {
        let mut token = [0; TOKEN_LEN];
        token[0..2].copy_from_slice(&SIGNATURE_HMAC_SHA256);
        token[2..4].copy_from_slice(&SEAL_AES128);
        token[4..6].copy_from_slice(&[0xff, 0xff]);
        let mut number = sequence(self.sequence, self.role == Role::Client);
        let checksum = self.checksum(&token[..8], &confounder, message, header)?;
        let mut stream = Vec::with_capacity(8 + message.len());
        stream.extend_from_slice(&confounder);
        stream.extend_from_slice(message);
        let sealed = cfb8(Mode::Encrypt, &self.seal_key(), &doubled(&number), &mut stream)
            .and_then(|()| cfb8(Mode::Encrypt, &self.session_key, &doubled(&checksum), &mut number));
        if let Err(error) = sealed {
            stream.fill(0);
            return Err(error);
        }
        message.copy_from_slice(&stream[8..]);
        token[8..16].copy_from_slice(&number);
        token[16..24].copy_from_slice(&checksum);
        token[24..32].copy_from_slice(&stream[..8]);
        stream.fill(0);
        self.sequence += 1;
        Ok(token)
    }

    /// Check the peer's `token` for the sealed `message` and unseal the message in place (MS-NRPC 3.3.4.2.2
    /// and 3.3.4.2.4). The message is unsealed only once its checksum and its sequence number hold, and a
    /// refused token leaves the sequence number where it was.
    pub fn unseal(&mut self, token: &[u8], message: &mut [u8], header: Option<Header<'_>>) -> Result<()> {
        if token.len() < 32 {
            return Err(Error::Malformed("shorter than its fields"));
        }
        if token[0..2] != SIGNATURE_HMAC_SHA256 || token[2..4] != SEAL_AES128 || token[4..6] != [0xff, 0xff] {
            return Err(Error::Malformed("not HMAC-SHA256 with AES-128 sealing"));
        }
        let checksum: [u8; 8] = token[16..24].try_into().expect("8 bytes");
        let mut number: [u8; 8] = token[8..16].try_into().expect("8 bytes");
        cfb8(Mode::Decrypt, &self.session_key, &doubled(&checksum), &mut number)?;
        if number != sequence(self.sequence, self.role == Role::Server) {
            return Err(Error::Sequence);
        }
        let mut stream = Vec::with_capacity(8 + message.len());
        stream.extend_from_slice(&token[24..32]);
        stream.extend_from_slice(message);
        cfb8(Mode::Decrypt, &self.seal_key(), &doubled(&number), &mut stream)?;
        let confounder: [u8; 8] = stream[..8].try_into().expect("8 bytes");
        let expected = self.checksum(&token[..8], &confounder, &stream[8..], header)?;
        if !openssl::memcmp::eq(&expected, &checksum) {
            stream.fill(0);
            return Err(Error::Checksum);
        }
        message.copy_from_slice(&stream[8..]);
        stream.fill(0);
        self.sequence += 1;
        Ok(())
    }
}
