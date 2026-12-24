// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use std::ffi::CStr;

use crate::error::{Result, check};
use crate::ffi;
use crate::name::Name;
use crate::oid::Oid;
use crate::pac::Keytab;
use crate::util::cstring;

/// The identity from a key table that tokens are accepted against.
///
/// Acquired for every mechanism the glue offers (Kerberos, SPNEGO, and
/// whatever else the host carries), so it accepts any mechanism the peer
/// offers.
pub struct AcceptorCred {
    raw: ffi::gss_cred_id_t,
    keytab: Keytab,
}

// SAFETY: an acquired credential is read-only, so it may move between threads.
// The raw pointer field already denies `Sync`.
unsafe impl Send for AcceptorCred {}

impl AcceptorCred {
    /// Acquire from the host default key table, optionally for one
    /// acceptor principal (`None` accepts for any principal the table
    /// holds keys for).
    pub fn acquire(principal: Option<&Name>) -> Result<AcceptorCred> {
        acquire_with(principal, ffi::GSS_C_ACCEPT, None).map(|raw| AcceptorCred {
            raw,
            keytab: Keytab::Default,
        })
    }

    /// Acquire from an explicit key table, by the same name syntax
    /// `krb5.conf` uses (`FILE:/path`, or a bare path), optionally for
    /// one acceptor principal.
    pub fn from_keytab(keytab: &str, principal: Option<&Name>) -> Result<AcceptorCred> {
        let named = Keytab::Named(cstring(keytab, "keytab name")?);
        acquire_with(
            principal,
            ffi::GSS_C_ACCEPT,
            Some((c"keytab", keytab, "keytab name")),
        )
        .map(|raw| AcceptorCred { raw, keytab: named })
    }

    pub(crate) fn raw(&self) -> ffi::gss_cred_id_t {
        self.raw
    }

    pub(crate) fn keytab(&self) -> &Keytab {
        &self.keytab
    }
}

/// An initiator credential: the tickets of a credential cache that an
/// initiator authenticates with.
///
/// Acquired for every mechanism the glue offers, so one credential serves a
/// Kerberos exchange and a SPNEGO one alike.
pub struct InitiatorCred {
    raw: ffi::gss_cred_id_t,
}

// SAFETY: an acquired credential is read through the library alone and changed
// only through `&mut self`, so it may move between threads. The raw pointer
// field already denies `Sync`.
unsafe impl Send for InitiatorCred {}

impl InitiatorCred {
    /// Acquire from the default credential cache, which `KRB5CCNAME` or
    /// `krb5.conf` names, for whoever its tickets are for.
    pub fn acquire() -> Result<InitiatorCred> {
        acquire_with(None, ffi::GSS_C_INITIATE, None).map(|raw| InitiatorCred { raw })
    }

    /// Acquire from the credential cache `ccache`, by the name libkrb5
    /// gives it (`FILE:/path`, `MEMORY:name`, or a bare path).
    pub fn from_ccache(ccache: &str) -> Result<InitiatorCred> {
        acquire_with(
            None,
            ffi::GSS_C_INITIATE,
            Some((c"ccache", ccache, "credential cache name")),
        )
        .map(|raw| InitiatorCred { raw })
    }

    /// A credential that acts as `user` through this one, by Kerberos
    /// S4U2self and S4U2proxy ([MS-SFU] 1.3), which the library makes as the
    /// credential is used. A target's ticket names `user`, and the KDC
    /// decides whether this credential's principal may delegate to it.
    pub fn impersonate(&self, user: &Name) -> Result<InitiatorCred> {
        let mut raw: ffi::gss_cred_id_t = std::ptr::null_mut();
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: a live credential and a live name that the library only
        // reads, a null mechanism set that asks for every mechanism, and
        // optional outputs left null. The returned value owns the out
        // credential.
        let major = unsafe {
            ffi::gss_acquire_cred_impersonate_name(
                &mut minor,
                self.raw,
                user.raw(),
                ffi::GSS_C_INDEFINITE,
                std::ptr::null_mut(),
                ffi::GSS_C_INITIATE,
                &mut raw,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        check(major, minor, None)?;
        Ok(InitiatorCred { raw })
    }

    /// Offer SPNEGO no mechanism but `mechs`, in their order, as
    /// GSS_Set_neg_mechs does.
    pub fn set_negotiable(&mut self, mechs: &[Oid]) -> Result<()> {
        let mut descs: Vec<ffi::gss_OID_desc> = mechs.iter().map(Oid::as_desc).collect();
        let mut set = ffi::gss_OID_set_desc {
            count: descs.len(),
            elements: descs.as_mut_ptr(),
        };
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: this value alone owns and changes the live credential, and the
        // set borrows `mechs` and `descs` only for the call, since the library
        // copies what it keeps.
        let major = unsafe { ffi::gss_set_neg_mechs(&mut minor, self.raw, &mut set) };
        check(major, minor, None)?;
        Ok(())
    }

    /// Claim confidentiality and integrity in the initial token of a Kerberos context under this credential
    /// only where the initiator asks for them, through the library's `GSS_KRB5_CRED_NO_CI_FLAGS_X`. The
    /// library otherwise claims both in every initial token, and the acceptor reports what the token claims.
    pub fn claim_only_requested_protection(&mut self) -> Result<()> {
        let mut empty = ffi::gss_buffer_desc {
            length: 0,
            value: std::ptr::null_mut(),
        };
        let mut minor: ffi::OM_uint32 = 0;
        // SAFETY: a live credential that this value owns and changes alone, the library's own descriptor of
        // the option, and an empty buffer that the option does not read.
        let major = unsafe {
            ffi::gss_set_cred_option(
                &mut minor,
                &mut self.raw,
                ffi::GSS_KRB5_CRED_NO_CI_FLAGS_X,
                &mut empty,
            )
        };
        check(major, minor, None)?;
        Ok(())
    }

    pub(crate) fn raw(&self) -> ffi::gss_cred_id_t {
        self.raw
    }
}

fn acquire_with(
    principal: Option<&Name>,
    usage: ffi::gss_cred_usage_t,
    store: Option<(&CStr, &str, &str)>,
) -> Result<ffi::gss_cred_id_t> {
    let desired = principal.map_or(std::ptr::null_mut(), Name::raw);
    let mut raw: ffi::gss_cred_id_t = std::ptr::null_mut();
    let mut minor: ffi::OM_uint32 = 0;
    let major = match store {
        None => {
            // SAFETY: the name is live or null, a null mechanism set asks for
            // every mechanism, and the C bindings declare the other outputs
            // optional. The returned value owns the out credential.
            unsafe {
                ffi::gss_acquire_cred(
                    &mut minor,
                    desired,
                    ffi::GSS_C_INDEFINITE,
                    std::ptr::null_mut(),
                    usage,
                    &mut raw,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            }
        }
        Some((key, value, what)) => {
            let value = cstring(value, what)?;
            let mut element = ffi::gss_key_value_element_desc {
                key: key.as_ptr(),
                value: value.as_ptr(),
            };
            let store = ffi::gss_key_value_set_desc {
                count: 1,
                elements: &mut element,
            };
            // SAFETY: as above, and the credential store borrows only this
            // call's strings.
            unsafe {
                ffi::gss_acquire_cred_from(
                    &mut minor,
                    desired,
                    ffi::GSS_C_INDEFINITE,
                    std::ptr::null_mut(),
                    usage,
                    &store,
                    &mut raw,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            }
        }
    };
    check(major, minor, None)?;
    Ok(raw)
}

fn release(raw: &mut ffi::gss_cred_id_t) {
    // SAFETY: the credential is owned and released exactly once, and the call
    // nulls the pointer.
    unsafe {
        let mut minor: ffi::OM_uint32 = 0;
        ffi::gss_release_cred(&mut minor, raw);
    }
}

impl Drop for AcceptorCred {
    fn drop(&mut self) {
        release(&mut self.raw);
    }
}

impl Drop for InitiatorCred {
    fn drop(&mut self) {
        release(&mut self.raw);
    }
}

impl std::fmt::Debug for AcceptorCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptorCred").finish_non_exhaustive()
    }
}

impl std::fmt::Debug for InitiatorCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorCred").finish_non_exhaustive()
    }
}
