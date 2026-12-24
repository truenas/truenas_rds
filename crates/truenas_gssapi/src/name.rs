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
    /// [`Oid::nt_export_name`], which is not text. An exported name in the
    /// composite form of RFC 6680 §7.8, whose first bytes are 04 02, is
    /// refused with the routine error `BAD_NAME`, since it carries attributes,
    /// a PAC among them, as its bytes claim them.
    pub fn import(name: impl AsRef<[u8]>, name_type: &Oid) -> Result<Name> {
        if *name_type == Oid::nt_export_name() && name.as_ref().starts_with(&[0x04, 0x02]) {
            return Err(Error::refused(
                RoutineError::BAD_NAME,
                "an exported name in the composite form",
            ));
        }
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

    /// The Kerberos principal `service/host@realm` of `service` on `host`, imported as
    /// [`Oid::nt_krb5_principal`]. The host is used as given, in lower case, and is never canonicalized
    /// through DNS as a host-based name may be, because [MS-KILE] 3.1.5.11 has an application name the SPN
    /// of its service. A host of one label, which holds no `.` and no `:`, is qualified as the library
    /// qualifies a host-based name that it does not canonicalize. Its domain is krb5.conf's
    /// `qualify_shortname`, or the first search domain of the system's resolver where that is not set, and an
    /// empty `qualify_shortname` leaves the host as it is. The realm is the one that krb5.conf's
    /// `domain_realm` maps the host to, or the referral realm where none does, as for a host-based name. A
    /// service or host that is empty or holds `/`, `@`, `\` or NUL is refused with the routine error
    /// `BAD_NAME`.
    pub fn service(service: &str, host: &str) -> Result<Name> {
        let plain = |part: &str| !part.is_empty() && !part.contains(['/', '@', '\\', '\0']);
        let refused = || {
            Err(Error::refused(
                RoutineError::BAD_NAME,
                "a service or host that a principal cannot hold",
            ))
        };
        if !plain(service) || !plain(host) {
            return refused();
        }
        let krb5 = crate::pac::Krb5::new()?;
        let host = krb5.qualified(&host.to_ascii_lowercase())?;
        if !plain(&host) {
            return refused();
        }
        let realm = krb5.host_realm(&host)?;
        Name::import(format!("{service}/{host}@{realm}"), &Oid::nt_krb5_principal())
    }

    /// The values of the attribute `attr`, RFC 6680 §7.5, such as
    /// `urn:mspac:logon-info` of a Kerberos initiator's name. An attribute
    /// that the name does not hold has no values. A value's `authenticated` is
    /// the mechanism's own mark, so a PAC is read through
    /// [`Acceptor::source_pac`](crate::Acceptor::source_pac), which checks
    /// it.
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

    pub(crate) fn pac_attribute(&self) -> Result<Option<AttributeValue>> {
        Ok(self.attribute(PAC)?.into_iter().next())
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
    /// guess, and so is a mapped name that is not UTF-8. A user of a directory
    /// is identified by its ticket's PAC instead, as the crate's documentation
    /// says.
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
        String::from_utf8(out.to_vec())
            .map_err(|_| Error::refused(RoutineError::FAILURE, "a local name that is not UTF-8"))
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
