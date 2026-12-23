// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use std::os::raw::c_int;
use std::time::Duration;

use crate::ccache::Ccache;
use crate::context::{Context, SecretCString, cstring};
use crate::error::{Error, Result};
use crate::ffi;
use crate::principal::{Principal, RawPrincipal};

/// Settings to ask the KDC for when acquiring initial credentials. A field
/// left at `None` takes its value from `krb5.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InitOptions {
    /// How long the ticket should last, in whole seconds of at least one.
    /// The KDC grants no more than the principal's and the realm's limits.
    pub lifetime: Option<Duration>,
    /// The KDC to ask, as `host` or `host:port`, in place of the KDCs that
    /// `krb5.conf` and DNS give for the principal's realm. Its host is the
    /// realm's password and admin server too, at their own ports, for the
    /// cache that the call returns.
    pub kdc: Option<String>,
    /// Whether the ticket-granting ticket is forwardable, RFC 4120 §2.6.
    /// A service needs a forwardable one for the constrained delegation of
    /// [MS-SFU], and the KDC grants one only where the principal and the
    /// realm allow it.
    pub forwardable: Option<bool>,
}

/// Acquire initial credentials for `principal` with a key from a key table, and
/// store them in a credential cache. `keytab` and `ccache` are resolved by
/// name, where `None` is the host's default. The cache written is returned.
pub fn kinit_keytab(principal: &str, keytab: Option<&str>, ccache: Option<&str>) -> Result<Ccache> {
    kinit_keytab_with(principal, keytab, ccache, &InitOptions::default())
}

/// [`kinit_keytab`] with the settings in `options`.
pub fn kinit_keytab_with(
    principal: &str,
    keytab: Option<&str>,
    ccache: Option<&str>,
    options: &InitOptions,
) -> Result<Ccache> {
    kinit(principal, ccache, options, |ctx, client, creds, opt| {
        let mut kt: ffi::krb5_keytab = std::ptr::null_mut();
        let code = match keytab {
            Some(name) => {
                let cname = cstring(name, "keytab name")?;
                // SAFETY: valid context, NUL-terminated name,
                // out-parameter.
                unsafe { ffi::krb5_kt_resolve(ctx.raw(), cname.as_ptr(), &mut kt) }
            }
            // SAFETY: valid context and out-parameter.
            None => unsafe { ffi::krb5_kt_default(ctx.raw(), &mut kt) },
        };
        ctx.check(code)?;

        // SAFETY: every handle here was made on `ctx`, and `creds` is a zeroed
        // out-parameter that the call fills.
        let code = unsafe {
            ffi::krb5_get_init_creds_keytab(ctx.raw(), creds, client.raw(), kt, 0, std::ptr::null(), opt)
        };
        // SAFETY: resolved above, closed exactly once whatever the
        // acquisition returned.
        unsafe { ffi::krb5_kt_close(ctx.raw(), kt) };
        ctx.check(code)
    })
}

/// Acquire initial credentials for `principal` with a password, and store them
/// in a credential cache. `ccache` is resolved by name, where `None` is the
/// host's default. The cache written is returned.
pub fn kinit_password(principal: &str, password: &str, ccache: Option<&str>) -> Result<Ccache> {
    kinit_password_with(principal, password, ccache, &InitOptions::default())
}

/// [`kinit_password`] with the settings in `options`.
pub fn kinit_password_with(
    principal: &str,
    password: &str,
    ccache: Option<&str>,
    options: &InitOptions,
) -> Result<Ccache> {
    kinit(principal, ccache, options, |ctx, client, creds, opt| {
        let cpassword = SecretCString::new(password, "password")?;
        // SAFETY: every handle here was made on `ctx`, and the password is
        // NUL-terminated and read only during the call. No prompter is
        // installed, so an expired or absent password fails rather than
        // prompting.
        let code = unsafe {
            ffi::krb5_get_init_creds_password(
                ctx.raw(),
                creds,
                client.raw(),
                cpassword.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                opt,
            )
        };
        ctx.check(code)
    })
}

fn kinit(
    principal: &str,
    ccache: Option<&str>,
    options: &InitOptions,
    acquire: impl FnOnce(
        &Context,
        &RawPrincipal,
        *mut ffi::krb5_creds,
        *mut ffi::krb5_get_init_creds_opt,
    ) -> Result<()>,
) -> Result<Ccache> {
    let lifetime = match options.lifetime {
        None => None,
        Some(lifetime) => match ffi::krb5_deltat::try_from(lifetime.as_secs()) {
            Ok(0) => {
                return Err(invalid("a ticket lifetime under a second"));
            }
            Ok(seconds) => Some(seconds),
            Err(_) => {
                return Err(invalid("a ticket lifetime past 2^31 seconds"));
            }
        },
    };
    let ctx = match &options.kdc {
        None => Context::new()?,
        Some(kdc) => Context::with_kdc(&Principal::parse(principal)?.realm, kdc)?,
    };
    let client = RawPrincipal::parse(&ctx, principal)?;

    let mut cc: ffi::krb5_ccache = std::ptr::null_mut();
    let code = match ccache {
        Some(name) => {
            let cname = cstring(name, "ccache name")?;
            // SAFETY: valid context, NUL-terminated name, out-parameter.
            unsafe { ffi::krb5_cc_resolve(ctx.raw(), cname.as_ptr(), &mut cc) }
        }
        // SAFETY: valid context and out-parameter.
        None => unsafe { ffi::krb5_cc_default(ctx.raw(), &mut cc) },
    };
    ctx.check(code)?;
    let cache = Ccache::from_parts(ctx, cc);
    let result = acquire_into(
        cache.context(),
        &client,
        cc,
        lifetime,
        options.forwardable,
        acquire,
    );
    drop(client);
    result.map(|()| cache)
}

fn acquire_into(
    ctx: &Context,
    client: &RawPrincipal,
    cc: ffi::krb5_ccache,
    lifetime: Option<ffi::krb5_deltat>,
    forwardable: Option<bool>,
    acquire: impl FnOnce(
        &Context,
        &RawPrincipal,
        *mut ffi::krb5_creds,
        *mut ffi::krb5_get_init_creds_opt,
    ) -> Result<()>,
) -> Result<()> {
    let mut opt: *mut ffi::krb5_get_init_creds_opt = std::ptr::null_mut();
    // SAFETY: the context and the out-parameter are valid, and the free below
    // pairs a successful allocation.
    let code = unsafe { ffi::krb5_get_init_creds_opt_alloc(ctx.raw(), &mut opt) };
    ctx.check(code)?;
    if let Some(seconds) = lifetime {
        // SAFETY: `opt` was just allocated and this call only writes it.
        unsafe { ffi::krb5_get_init_creds_opt_set_tkt_life(opt, seconds) };
    }
    if let Some(forwardable) = forwardable {
        // SAFETY: `opt` was just allocated and this call only writes it.
        unsafe { ffi::krb5_get_init_creds_opt_set_forwardable(opt, c_int::from(forwardable)) };
    }

    // SAFETY: options and cache are live on this context. With an out ccache
    // set, a successful acquisition initializes the cache and stores the
    // credentials itself. `opt` is freed once below whatever this returns.
    let code = unsafe { ffi::krb5_get_init_creds_opt_set_out_ccache(ctx.raw(), opt, cc) };
    let result = ctx.check(code).and_then(|()| {
        let mut creds = std::mem::MaybeUninit::<ffi::krb5_creds>::zeroed();
        let result = acquire(ctx, client, creds.as_mut_ptr(), opt);
        if result.is_ok() {
            // SAFETY: the successful acquisition filled the credentials, and
            // the cache holds its own copy, so this one is released.
            unsafe {
                ffi::krb5_free_cred_contents(ctx.raw(), creds.as_mut_ptr());
            }
        }
        result
    });

    // SAFETY: allocated above, freed exactly once.
    unsafe { ffi::krb5_get_init_creds_opt_free(ctx.raw(), opt) };
    result
}

fn invalid(why: &str) -> Error {
    Error::new(libc::EINVAL, why.into())
}
