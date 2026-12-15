// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The controls and extended operations this crate knows.
//!
//! - Paged results (RFC 2696), a control on a search and on its result.
//! - StartTLS (RFC 4511 §4.14), whose request has no value and whose response has none either.
//! - "Who am I?" (RFC 4532), whose response value is an authorization identity, or absent for none.
//! - Password Modify (RFC 3062), whose request carries passwords and whose response may carry a generated
//!   one, returned as a [`Secret`].
//! - The Notice of Disconnection (RFC 4511 §4.4.1), an unsolicited response with message ID 0.

use crate::ber::{Node, Reader, tag};
use crate::error::{Error, Result};
use crate::message::{Bytes, Control, ExtendedRequest, ExtendedResponse, MAX_INT, skip_rest};
use std::borrow::Cow;
use std::fmt;

/// The OID of the paged results control.
pub const PAGED_RESULTS: &str = "1.2.840.113556.1.4.319";

/// The OID of StartTLS.
pub const START_TLS: &str = "1.3.6.1.4.1.1466.20037";

/// The OID of the Notice of Disconnection.
pub const NOTICE_OF_DISCONNECTION: &str = "1.3.6.1.4.1.1466.20036";

/// The OID of "Who am I?".
pub const WHO_AM_I: &str = "1.3.6.1.4.1.4203.1.11.3";

/// The OID of Password Modify.
pub const PASSWORD_MODIFY: &str = "1.3.6.1.4.1.4203.1.11.1";

/// The value of a paged results control, `realSearchControlValue` (RFC 2696 §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagedResults<'a> {
    /// The page size on a request, and the server's estimate of the whole result on a response, 0 for none.
    pub size: i32,
    /// The cookie, empty on the first request and on the last response.
    pub cookie: Bytes<'a>,
}

impl<'a> PagedResults<'a> {
    /// The control that carries this value.
    pub fn control(&self, critical: bool) -> Control<'static> {
        let value = Node::Constructed(
            tag::SEQUENCE,
            vec![
                Node::integer(tag::INTEGER, self.size.into()),
                Node::octets(tag::OCTET_STRING, &self.cookie),
            ],
        )
        .encode();
        Control {
            oid: Cow::Borrowed(PAGED_RESULTS),
            critical,
            value: Some(Cow::Owned(value)),
        }
    }

    /// The value of a paged results control.
    pub fn decode(value: &'a [u8]) -> Result<PagedResults<'a>> {
        let mut outer = Reader::new(value);
        let mut r = outer.constructed(tag::SEQUENCE, "a paged results value")?;
        outer.finish("bytes after a paged results value")?;
        let size = r.integer(tag::INTEGER, "a page size")?;
        let size = i32::try_from(size)
            .ok()
            .filter(|s| *s >= 0 && i64::from(*s) <= MAX_INT);
        let size = size.ok_or(Error::Malformed("a page size outside 0 to maxInt"))?;
        let cookie = Cow::Borrowed(r.expect(tag::OCTET_STRING, "a paged results cookie")?);
        skip_rest(r)?;
        Ok(PagedResults { size, cookie })
    }

    /// The paged results control among `controls`, decoded, or `None` if there is none.
    pub fn find(controls: &'a [Control<'_>]) -> Option<Result<PagedResults<'a>>> {
        let control = controls.iter().find(|c| c.oid == PAGED_RESULTS)?;
        Some(match &control.value {
            Some(value) => PagedResults::decode(value),
            None => Err(Error::Malformed("a paged results control with no value")),
        })
    }
}

/// The StartTLS request, its name with no value (RFC 4511 §4.14.1).
pub fn start_tls() -> ExtendedRequest<'static> {
    ExtendedRequest {
        name: Cow::Borrowed(START_TLS),
        value: None,
    }
}

/// The "Who am I?" request, its name with no value (RFC 4532 §2.1).
pub fn who_am_i() -> ExtendedRequest<'static> {
    ExtendedRequest {
        name: Cow::Borrowed(WHO_AM_I),
        value: None,
    }
}

/// The authorization identity of a "Who am I?" response (RFC 4532 §2.2), `None` for none.
pub fn who_am_i_result(resp: &ExtendedResponse<'_>) -> Result<Option<String>> {
    resp.result.success()?;
    match resp.value.as_deref() {
        None | Some([]) => Ok(None),
        Some(authz) => std::str::from_utf8(authz)
            .map(|s| Some(s.to_owned()))
            .map_err(|_| Error::Malformed("an authorization identity that is not UTF-8")),
    }
}

/// A Password Modify request (RFC 3062 §2.1). A field left `None` is absent.
#[derive(Clone, Copy, Default)]
pub struct PasswordModify<'a> {
    /// The `userIdentity`, a DN or another form the server knows. Absent for the bound user.
    pub user: Option<&'a [u8]>,
    /// The `oldPasswd`.
    pub old: Option<&'a [u8]>,
    /// The `newPasswd`. Absent asks the server to generate a password.
    pub new: Option<&'a [u8]>,
}

impl fmt::Debug for PasswordModify<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordModify")
            .field("user", &self.user.map(String::from_utf8_lossy))
            .field("old", &self.old.map(|_| ".."))
            .field("new", &self.new.map(|_| ".."))
            .finish()
    }
}

const USER_IDENTITY: u8 = tag::context(0, false);
const OLD_PASSWD: u8 = tag::context(1, false);
const NEW_PASSWD: u8 = tag::context(2, false);
const GEN_PASSWD: u8 = tag::context(0, false);

impl<'a> PasswordModify<'a> {
    /// The `PasswdModifyRequestValue`, absent when no field is present (RFC 3062 §2.1). The bytes carry the
    /// passwords, so whoever puts them into a message burns them after.
    pub fn value(&self) -> Option<Secret> {
        let fields = [
            (USER_IDENTITY, self.user),
            (OLD_PASSWD, self.old),
            (NEW_PASSWD, self.new),
        ];
        let parts: Vec<Node<'_>> = fields
            .iter()
            .filter_map(|&(tag, field)| field.map(|bytes| Node::octets(tag, bytes)))
            .collect();
        if parts.is_empty() {
            return None;
        }
        Some(Secret(Node::Constructed(tag::SEQUENCE, parts).encode()))
    }
}

/// The generated password of a Password Modify response (RFC 3062 §2.2), `None` when the server generated
/// none.
pub fn password_modify_result(resp: &ExtendedResponse<'_>) -> Result<Option<Secret>> {
    resp.result.success()?;
    let Some(value) = resp.value.as_deref() else {
        return Ok(None);
    };
    let mut outer = Reader::new(value);
    let mut r = outer.constructed(tag::SEQUENCE, "a password modify response")?;
    outer.finish("bytes after a password modify response")?;
    let generated = r.optional(GEN_PASSWD)?.map(|p| Secret(p.to_vec()));
    skip_rest(r)?;
    Ok(generated)
}

/// Bytes that hold a secret. They are burned, to the whole of their allocation, when dropped, and they print
/// as their length alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Takes `bytes`, which are burned when the secret is dropped.
    pub fn new(bytes: Vec<u8>) -> Secret {
        Secret(bytes)
    }

    /// The secret's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        truenas_ros::secrets::scrub_vec(&mut self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}
