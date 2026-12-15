// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! IPA's keytab extended operation, encoded and decoded without I/O.
//!
//! The request is the value of the extended operation [`OID`]. The reply
//! comes back as a control with the same OID on an otherwise empty
//! response. Both are encoded in DER with explicit tags from FreeIPA's
//! `KeytabModule`, through `truenas_ldap`'s codec, whose shortest lengths
//! and integers are DER's for these types.
//!
//! ```text
//! GetKeytabControl ::= CHOICE {
//!     newkeys     [0] GKNewKeys,
//!     curkeys     [1] GKCurrentKeys,
//!     reply       [2] GKReply
//! }
//! GKNewKeys ::= SEQUENCE {
//!     serviceIdentity [0] OCTET STRING,
//!     enctypes        [1] SEQUENCE OF Int32,
//!     password        [2] OCTET STRING OPTIONAL
//! }
//! GKCurrentKeys ::= SEQUENCE {
//!     serviceIdentity [0] OCTET STRING
//! }
//! GKReply ::= SEQUENCE {
//!     newkvno     Int32,
//!     keys        SEQUENCE OF KrbKey
//! }
//! KrbKey ::= SEQUENCE {
//!     key         [0] TypeValuePair,
//!     salt        [1] TypeValuePair OPTIONAL,
//!     s2kparams   [2] OCTET STRING OPTIONAL
//! }
//! TypeValuePair ::= SEQUENCE {
//!     type    [0] Int32,
//!     value   [1] OCTET STRING
//! }
//! ```
//!
//! `newkeys` makes the server create new keys for the principal at the next
//! key version. The keys are random, or derived from the password with the
//! salt that the principal's name gives. An empty list of enctypes lets the
//! server choose them. `curkeys` asks for the keys the principal already
//! has. In both cases the reply holds every key the principal has after
//! the request, and its key version is that of the last key.

use std::fmt;

use truenas_krb5::KeyInfo;
use truenas_ldap::ber::{self, Node, Reader, tag};

use crate::error::{Error, Result};

/// The OID of the operation and of the control that carries its reply.
pub const OID: &str = "2.16.840.1.113730.3.8.10.5";

const INT32_LEN: usize = size_of::<i32>();

const fn explicit(n: u8) -> u8 {
    tag::context(n, true)
}

/// A request to the keytab operation.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    /// New keys of `enctypes` for `principal`, which are random or derived
    /// from `password`.
    NewKeys {
        /// The principal, with its realm.
        principal: &'a str,
        /// The enctype numbers, or empty to let the server choose.
        enctypes: &'a [i32],
        /// The password to derive the keys from, or `None` for random keys.
        password: Option<&'a str>,
    },
    /// The keys `principal` has.
    CurrentKeys {
        /// The principal, with its realm.
        principal: &'a str,
    },
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Request::NewKeys {
                principal,
                enctypes,
                password,
            } => f
                .debug_struct("NewKeys")
                .field("principal", principal)
                .field("enctypes", enctypes)
                .field("password", &password.map(|_| "<redacted>"))
                .finish(),
            Request::CurrentKeys { principal } => f
                .debug_struct("CurrentKeys")
                .field("principal", principal)
                .finish(),
        }
    }
}

impl Request<'_> {
    /// The request encoded in DER. A password is copied into it unchanged,
    /// so the caller burns the bytes once they are sent, as
    /// `truenas_ros::secrets::scrub_vec` does.
    pub fn encode(&self) -> Vec<u8> {
        let (choice, principal, enctypes, password) = match *self {
            Request::NewKeys {
                principal,
                enctypes,
                password,
            } => (0, principal, Some(enctypes), password),
            Request::CurrentKeys { principal } => (1, principal, None, None),
        };
        let mut fields = vec![Node::Constructed(
            explicit(0),
            vec![Node::octets(tag::OCTET_STRING, principal.as_bytes())],
        )];
        if let Some(enctypes) = enctypes {
            let list = enctypes
                .iter()
                .map(|enctype| Node::integer(tag::INTEGER, (*enctype).into()))
                .collect();
            fields.push(Node::Constructed(
                explicit(1),
                vec![Node::Constructed(tag::SEQUENCE, list)],
            ));
        }
        if let Some(password) = password {
            fields.push(Node::Constructed(
                explicit(2),
                vec![Node::octets(tag::OCTET_STRING, password.as_bytes())],
            ));
        }
        Node::Constructed(explicit(choice), vec![Node::Constructed(tag::SEQUENCE, fields)]).encode()
    }
}

/// The reply, which holds the principal's keys after the request.
#[derive(Debug)]
pub struct Reply {
    /// The key version, which is that of the last key.
    pub vno: i32,
    /// The keys, in the server's order.
    pub keys: Vec<Key>,
}

/// One key of a [`Reply`].
#[derive(Clone, Debug)]
pub struct Key {
    /// The key and its enctype. The bytes are overwritten on drop and
    /// hidden from `Debug`.
    pub key: KeyInfo,
    /// The salt the key was derived with, if the server sent it.
    pub salt: Option<Salt>,
    /// The string-to-key parameters, if the server sent them.
    pub s2kparams: Option<Vec<u8>>,
}

/// A salt and its type, which is one of `KRB5_KDB_SALTTYPE_*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Salt {
    /// The number of the salt's type.
    pub kind: i32,
    /// The salt itself.
    pub value: Vec<u8>,
}

impl Reply {
    /// Decode the DER of a reply, which is the value of the control [`OID`]
    /// on the response. No bytes may follow it.
    pub fn decode(bytes: &[u8]) -> Result<Reply> {
        if let Some(found) = bytes.first()
            && *found != explicit(2)
        {
            return Err(Error::Malformed("keytab reply: not a reply".into()));
        }
        reply(bytes).map_err(|err| match err {
            truenas_ldap::Error::Malformed(why) => Error::Malformed(format!("keytab reply: {why}")),
            err => Error::Malformed(format!("keytab reply: {err}")),
        })
    }
}

fn reply(bytes: &[u8]) -> truenas_ldap::Result<Reply> {
    let mut outer = Reader::new(bytes);
    let mut choice = outer.constructed(explicit(2), "not a reply")?;
    outer.finish("bytes past the end of a value")?;
    let mut fields = choice.constructed(tag::SEQUENCE, "a reply that is not a SEQUENCE")?;
    choice.finish("bytes past the end of a value")?;

    let vno = int32(&mut fields)?;
    let mut list = fields.constructed(tag::SEQUENCE, "keys that are not a SEQUENCE")?;
    fields.finish("bytes past the end of a value")?;
    let mut keys = Vec::new();
    while !list.is_empty() {
        keys.push(key(
            list.constructed(tag::SEQUENCE, "a key that is not a SEQUENCE")?
        )?);
    }
    Ok(Reply { vno, keys })
}

fn key(mut fields: Reader<'_>) -> truenas_ldap::Result<Key> {
    let (enctype, value) = pair(fields.constructed(explicit(0), "a key without its value")?)?;
    let mut key = Key {
        key: KeyInfo {
            enctype,
            contents: value.to_vec(),
        },
        salt: None,
        s2kparams: None,
    };
    if let Some(salt) = fields.optional(explicit(1))? {
        let (kind, value) = pair(Reader::new(salt))?;
        key.salt = Some(Salt {
            kind,
            value: value.to_vec(),
        });
    }
    if let Some(parameters) = fields.optional(explicit(2))? {
        let mut parameters = Reader::new(parameters);
        key.s2kparams = Some(
            parameters
                .expect(tag::OCTET_STRING, "parameters that are not bytes")?
                .to_vec(),
        );
        parameters.finish("bytes past the end of a value")?;
    }
    fields.finish("bytes past the end of a value")?;
    Ok(key)
}

fn pair<'a>(mut explicit_tag: Reader<'a>) -> truenas_ldap::Result<(i32, &'a [u8])> {
    let mut fields = explicit_tag.constructed(tag::SEQUENCE, "a pair that is not a SEQUENCE")?;
    explicit_tag.finish("bytes past the end of a value")?;
    let mut kind = fields.constructed(explicit(0), "a pair without its type")?;
    let number = int32(&mut kind)?;
    kind.finish("bytes past the end of a value")?;
    let mut value = fields.constructed(explicit(1), "a pair without its value")?;
    let bytes = value.expect(tag::OCTET_STRING, "a value that is not bytes")?;
    value.finish("bytes past the end of a value")?;
    fields.finish("bytes past the end of a value")?;
    Ok((number, bytes))
}

fn int32(fields: &mut Reader<'_>) -> truenas_ldap::Result<i32> {
    let contents = fields.expect(tag::INTEGER, "an integer where one belongs")?;
    if contents.len() > INT32_LEN {
        return Err(truenas_ldap::Error::Malformed("an integer that is not 32 bits"));
    }
    let value = ber::decode_integer(contents, "an integer that is not 32 bits")?;
    Ok(value as i32)
}
