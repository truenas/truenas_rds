// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::buf::{OwnedBuffer, borrowed};
use crate::error::{Error, Result, RoutineError, check};
use crate::ffi;
use crate::oid::Oid;

const PAC: &str = "urn:mspac:";

/// One value of an attribute of a name, RFC 6680 §7.5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeValue {
    /// The value, as the mechanism encodes it.
    pub value: Vec<u8>,
    /// Whether the mechanism authenticated the value.
    pub authenticated: bool,
    /// Whether the values given are all that the name holds.
    pub complete: bool,
}

/// An internal-form name: imported from text, or produced by the acceptor
/// for the authenticated initiator.
pub struct Name {
    raw: ffi::gss_name_t,
}

// SAFETY: a name is immutable once made, so it may move between threads. The
// raw pointer field already denies `Sync`, so no call can race another on the
// same name.
unsafe impl Send for Name {}

impl Name {
    pub(crate) fn from_raw(raw: ffi::gss_name_t) -> Name {
        Name { raw }
    }

    pub(crate) fn raw(&self) -> ffi::gss_name_t {
        self.raw
    }

    /// Import a name of the given type, e.g. `HTTP@nas.example.test` as
    /// [`Oid::nt_hostbased_service`], `user@EXAMPLE.TEST` as
    /// [`Oid::nt_krb5_principal`], or what [`Name::export`] gave as
    /// [`Oid::nt_export_name`], which is not text.
    pub fn import(name: impl AsRef<[u8]>, name_type: &Oid) -> Result<Name> {
        let mut buffer = borrowed(name.as_ref());
        let mut kind = name_type.as_desc();
        let mut raw: ffi::gss_name_t = std::ptr::null_mut();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: the descriptors borrow `name` and the OID's octets for this
        // call, and on success the returned value owns the out name.
        let major = unsafe { ffi::gss_import_name(&mut minor, &mut buffer, &mut kind, &mut raw) };
        check(major, minor, None)?;
        Ok(Name { raw })
    }

    /// The values of the attribute `attr`, RFC 6680 §7.5, such as
    /// `urn:mspac:logon-info` of a Kerberos initiator's name. An attribute
    /// that the name does not hold has no values.
    pub fn attribute(&self, attr: &str) -> Result<Vec<AttributeValue>> {
        let mut values = Vec::new();
        let mut more: std::os::raw::c_int = -1;
        loop {
            let mut input = borrowed(attr.as_bytes());
            let mut value = OwnedBuffer::empty();
            let mut display = OwnedBuffer::empty();
            let (mut authenticated, mut complete) = (0, 0);
            let mut minor: ffi::OM_uint32 = 0;
            // SAFETY: live name, an input that borrows `attr` for this call,
            // and out-parameters, whose buffers `OwnedBuffer` releases.
            let major = unsafe {
                ffi::gss_get_name_attribute(
                    &mut minor,
                    self.raw,
                    &mut input,
                    &mut authenticated,
                    &mut complete,
                    value.as_mut_ptr(),
                    display.as_mut_ptr(),
                    &mut more,
                )
            };
            match check(major, minor, None) {
                Ok(_) => {}
                Err(error) if error.routine() == Some(RoutineError::UNAVAILABLE) => break,
                Err(error) => return Err(error),
            }
            values.push(AttributeValue {
                value: value.to_vec(),
                authenticated: authenticated != 0,
                complete: complete != 0,
            });
            if more == 0 {
                break;
            }
        }
        Ok(values)
    }

    /// The PAC of a Kerberos initiator's ticket, [MS-PAC], where the library
    /// authenticated it. MIT Kerberos checks the PAC's server checksum with
    /// the service's key and its client information against the ticket, and
    /// hides a PAC that fails, so a ticket without a PAC and one whose PAC
    /// failed both give `None`.
    pub fn pac(&self) -> Result<Option<Vec<u8>>> {
        let values = self.attribute(PAC)?;
        Ok(values
            .into_iter()
            .find(|value| value.authenticated)
            .map(|value| value.value))
    }

    /// The display form.
    pub fn display(&self) -> Result<String> {
        let mut out = OwnedBuffer::empty();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: the name is live, and `OwnedBuffer` releases the out buffer.
        // The output name type is not requested.
        let major =
            unsafe { ffi::gss_display_name(&mut minor, self.raw, out.as_mut_ptr(), std::ptr::null_mut()) };
        check(major, minor, None)?;
        Ok(out.to_text())
    }

    /// Canonicalize to a mechanism name under `mech`, the step
    /// [`Name::export`] requires.
    pub fn canonicalize(&self, mech: &Oid) -> Result<Name> {
        let mut mech_desc = mech.as_desc();
        let mut raw: ffi::gss_name_t = std::ptr::null_mut();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: the name is live and the descriptor is borrowed for the call,
        // and the returned value owns the out name.
        let major = unsafe { ffi::gss_canonicalize_name(&mut minor, self.raw, &mut mech_desc, &mut raw) };
        check(major, minor, Some(mech))?;
        Ok(Name { raw })
    }

    /// The exported form of RFC 2743 §3.2, a byte string that describes itself
    /// and is fit for storage and comparison. It imports again as
    /// [`Oid::nt_export_name`]. The name must be a mechanism name, which
    /// [`Name::canonicalize`] gives.
    pub fn export(&self) -> Result<Vec<u8>> {
        let mut out = OwnedBuffer::empty();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: the name is live, and `OwnedBuffer` releases the out buffer.
        let major = unsafe { ffi::gss_export_name(&mut minor, self.raw, out.as_mut_ptr()) };
        check(major, minor, None)?;
        Ok(out.to_vec())
    }

    /// The local user name that this name maps to under a mechanism's own
    /// rules, which for Kerberos are `auth_to_local` in `krb5.conf`. `None`
    /// asks across mechanisms. A name that does not map is an error and never a
    /// guess, and so is a mapped name that is not UTF-8.
    pub fn localname(&self, mech: Option<&Oid>) -> Result<String> {
        let mut mech_desc = mech.map(Oid::as_desc);
        let mut out = OwnedBuffer::empty();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: the name is live, the descriptor is borrowed where there is
        // one, and `OwnedBuffer` releases the out buffer.
        let major = unsafe {
            ffi::gss_localname(
                &mut minor,
                self.raw,
                mech_desc
                    .as_mut()
                    .map_or(std::ptr::null_mut(), std::ptr::from_mut),
                out.as_mut_ptr(),
            )
        };
        check(major, minor, mech)?;
        String::from_utf8(out.to_vec()).map_err(|_| {
            Error::synthetic(
                (RoutineError::FAILURE as u32) << ffi::GSS_C_ROUTINE_ERROR_OFFSET,
                "a local name that is not UTF-8".to_owned(),
            )
        })
    }

    /// Whether two names refer to the same entity, as far as the library
    /// can tell.
    pub fn matches(&self, other: &Name) -> Result<bool> {
        let mut equal: std::os::raw::c_int = 0;
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: two live names and an out-parameter.
        let major = unsafe { ffi::gss_compare_name(&mut minor, self.raw, other.raw, &mut equal) };
        check(major, minor, None)?;
        Ok(equal != 0)
    }
}

impl Drop for Name {
    fn drop(&mut self) {
        // SAFETY: the name is owned and released exactly once, and the call
        // nulls the pointer.
        unsafe {
            let mut minor: ffi::OM_uint32 = 0;
            ffi::gss_release_name(&mut minor, &mut self.raw);
        }
    }
}

impl std::fmt::Debug for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.display() {
            Ok(text) => write!(f, "Name({text})"),
            Err(_) => f.write_str("Name(<undisplayable>)"),
        }
    }
}
