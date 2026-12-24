// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::os::raw::c_int;
use std::path::PathBuf;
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
    /// The KDC to ask, as `host` or `host:port`, in place of the KDCs that `krb5.conf` and DNS give for the
    /// principal's realm. It is the realm's primary KDC as well, and its host is the realm's password and
    /// admin server, at their own ports, for the cache that the call returns. The realm's other settings in
    /// `krb5.conf` still apply.
    ///
    /// It may instead be the URL of a KDC proxy of [MS-KKDCP], as
    /// `https://host[:port]/path`, which is then the realm's primary KDC and password server too. The library
    /// speaks [MS-KKDCP] through its TLS plugin, which must be installed.
    ///
    /// A pin that the library does not read back from its configuration, as in a process without `/proc`, is
    /// refused with `ENOENT`. A locate plugin of the library answers before any configuration, so the KDC is
    /// asked only where no such plugin answers for the realm.
    pub kdc: Option<String>,
    /// The PEM file of the certificate authorities that a KDC proxy's
    /// certificate must chain to, in place of the system's. It applies to a
    /// `kdc` that is a proxy, and is refused for any other.
    pub proxy_ca: Option<PathBuf>,
    /// Whether the ticket-granting ticket is forwardable, RFC 4120 §2.6.
    /// A service needs a forwardable one for the constrained delegation of
    /// [MS-SFU], and the KDC grants one only where the principal and the
    /// realm allow it.
    pub forwardable: Option<bool>,
    /// How long after it starts the ticket-granting ticket may be renewed,
    /// RFC 4120 §2.3, in whole seconds of at least one. The KDC grants no
    /// more than the principal's, the ticket-granting service's and the
    /// realm's limits. [`Ccache::renew`] renews it.
    pub renewable: Option<Duration>,
    /// Whether the principal is an enterprise name of RFC 6806 §5, such as a user principal name whose suffix
    /// is not the realm, which a KDC looks up as [MS-KILE] 3.3.5.6.1 has it. The name is parsed as
    /// [`Principal::parse_enterprise`] parses it, and the KDC is asked to canonicalize it, so the cache that
    /// the call writes holds the name that the KDC answers with.
    pub enterprise: bool,
    /// The armour of RFC 6113 §5.4.1.1 for the request, which a KDC that refuses requests without armour
    /// needs, [MS-KILE] 3.2.5.4.
    pub armor: Option<Armor>,
}

/// The armour of a request for initial credentials, RFC 6113 §5.4.1.1: the ticket-granting ticket in the
/// credential cache that the variant names, such as a host's ticket from its own key table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Armor {
    /// Armour the request where the cache records that its ticket's KDC offers FAST, and send it without
    /// armour otherwise.
    Try(String),
    /// Armour the request whatever the cache records, and fail where the KDC does not take FAST.
    Demand(String),
}

/// Acquire initial credentials for `principal` with a key from a key table, and
/// store them in a credential cache. `keytab` and `ccache` are resolved by
/// name, where `None` is the host's default. The cache written is returned.
/// A `MEMORY` cache that held no principal before a call that fails is
/// destroyed, since the library keeps every memory cache that a name made.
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
/// host's default. The cache written is returned. A failure destroys a
/// `MEMORY` cache that held no principal, as [`kinit_keytab`] does. Nothing
/// is prompted for, so a password that has expired fails.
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
        // NUL-terminated and read only during the call.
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

/// What a KDC gives for making a principal's key from its password, from the
/// etype-info of RFC 4120 §5.2.7.5 in its answer to a request for an initial
/// ticket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EtypeInfo {
    /// The enctype that the KDC chose, or 0 where it gave no etype-info.
    pub enctype: i32,
    /// The salt, which is the principal's default salt where the KDC gave
    /// none. An account's salt can differ from the default, as an Active
    /// Directory account renamed since its password was set does.
    pub salt: Vec<u8>,
    /// The string-to-key parameters of RFC 3961 §3, or empty where the KDC
    /// gave none.
    pub params: Vec<u8>,
}

/// Ask the KDC for the [`EtypeInfo`] of `principal`, with the first request for an initial ticket and no
/// more. `options` names the KDC to ask, whether the principal is an enterprise name and the armour, as for
/// [`kinit_password_with`], and its other settings do not apply.
pub fn etype_info(principal: &str, options: &InitOptions) -> Result<EtypeInfo> {
    let ctx = context(principal, options)?;
    let client = RawPrincipal::parse_as(&ctx, principal, options.enterprise)?;
    let mut opt: *mut ffi::krb5_get_init_creds_opt = std::ptr::null_mut();
    // SAFETY: the context and the out-parameter are valid, and the free below
    // pairs a successful allocation.
    ctx.check(unsafe { ffi::krb5_get_init_creds_opt_alloc(ctx.raw(), &mut opt) })?;
    let mut enctype: ffi::krb5_enctype = 0;
    // SAFETY: all-zero is a valid, empty `krb5_data`, which the call fills.
    let (mut salt, mut params): (ffi::krb5_data, ffi::krb5_data) = unsafe { std::mem::zeroed() };
    let settings = request_settings(&ctx, opt, options);
    let code = match settings {
        // SAFETY: the principal and the options are live on this context, and the
        // three out-parameters are valid. A success fills both data, which are
        // copied and freed below.
        Ok(()) => unsafe {
            ffi::krb5_get_etype_info(ctx.raw(), client.raw(), opt, &mut enctype, &mut salt, &mut params)
        },
        Err(_) => 0,
    };
    // SAFETY: allocated above, freed exactly once.
    unsafe { ffi::krb5_get_init_creds_opt_free(ctx.raw(), opt) };
    settings?;
    ctx.check(code)?;
    let copy = |data: &ffi::krb5_data| {
        if data.data.is_null() || data.length == 0 {
            Vec::new()
        } else {
            // SAFETY: the library filled `length` bytes at `data`.
            unsafe { std::slice::from_raw_parts(data.data.cast::<u8>(), data.length as usize) }.to_vec()
        }
    };
    let info = EtypeInfo {
        enctype,
        salt: copy(&salt),
        params: copy(&params),
    };
    // SAFETY: the call filled both, and each is freed exactly once after the
    // copies.
    unsafe {
        ffi::krb5_free_data_contents(ctx.raw(), &mut salt);
        ffi::krb5_free_data_contents(ctx.raw(), &mut params);
    }
    Ok(info)
}

/// A client certificate for PKINIT, RFC 4556, in the forms that the PKINIT
/// plugin of MIT Kerberos reads for `pkinit_identities` and
/// `pkinit_anchors` in `krb5.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Certificate {
    /// The certificate and its key, such as `FILE:client.pem,client.key` or
    /// `PKCS12:client.p12`. Nothing is prompted for, so the key must not be
    /// encrypted.
    pub identity: String,
    /// The certificate authorities that the KDC's certificate must chain to,
    /// such as `FILE:ca.pem`, or none to take `pkinit_anchors` from
    /// `krb5.conf`.
    pub anchors: Vec<String>,
}

/// Acquire initial credentials for `principal` with a certificate, RFC 4556
/// and [MS-PKCA] 3.1.5.1, and store them in a credential cache. `ccache` is
/// resolved by name, where `None` is the host's default. The cache written
/// is returned. A failure destroys a `MEMORY` cache that held no
/// principal, as [`kinit_keytab`] does. The KDC must accept PKINIT for the
/// principal, and the library's PKINIT plugin must be installed.
pub fn kinit_certificate(
    principal: &str,
    certificate: &Certificate,
    ccache: Option<&str>,
    options: &InitOptions,
) -> Result<Ccache> {
    kinit(principal, ccache, options, |ctx, client, creds, opt| {
        let set = |attribute: &CStr, value: &str| {
            let value = cstring(value, "a PKINIT attribute")?;
            // SAFETY: `opt` is live on `ctx`, and both strings are
            // NUL-terminated and copied by the call.
            ctx.check(unsafe {
                ffi::krb5_get_init_creds_opt_set_pa(ctx.raw(), opt, attribute.as_ptr(), value.as_ptr())
            })
        };
        set(c"X509_user_identity", &certificate.identity)?;
        for anchor in &certificate.anchors {
            set(c"X509_anchors", anchor)?;
        }
        // SAFETY: every handle here was made on `ctx`, `creds` is a zeroed
        // out-parameter that the call fills, and the call takes each null
        // pointer as an argument that is absent.
        let code = unsafe {
            ffi::krb5_get_init_creds_password(
                ctx.raw(),
                creds,
                client.raw(),
                std::ptr::null(),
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
    let lifetime = seconds(options.lifetime, "a ticket lifetime")?;
    let renewable = seconds(options.renewable, "a renewable lifetime")?;
    let ctx = context(principal, options)?;
    let client = RawPrincipal::parse_as(&ctx, principal, options.enterprise)?;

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
    let unfilled = unfilled_memory(&ctx, cc);
    let cache = Ccache::from_parts(ctx, cc);
    let result = acquire_into(
        cache.context(),
        &client,
        cc,
        Lifetimes { lifetime, renewable },
        options,
        acquire,
    );
    drop(client);
    match result {
        Err(err) if unfilled => {
            let _ = cache.destroy();
            Err(err)
        }
        result => result.map(|()| cache),
    }
}

fn unfilled_memory(ctx: &Context, cc: ffi::krb5_ccache) -> bool {
    // SAFETY: the cache is live on `ctx`, and its type is a string that the library keeps.
    let kind = unsafe { CStr::from_ptr(ffi::krb5_cc_get_type(ctx.raw(), cc)) };
    kind == c"MEMORY" && RawPrincipal::of_cache(ctx, cc).is_err()
}

pub(crate) fn context(principal: &str, options: &InitOptions) -> Result<Context> {
    match &options.kdc {
        None if options.proxy_ca.is_some() => {
            Err(Error::new(libc::EINVAL, "a proxy's CA without a KDC".into()))
        }
        None => Context::new(),
        Some(kdc) => {
            let client = if options.enterprise {
                Principal::parse_enterprise(principal)?
            } else {
                Principal::parse(principal)?
            };
            Context::with_kdc(&client.realm, kdc, options.proxy_ca.as_deref())
        }
    }
}

pub(crate) fn request_settings(
    ctx: &Context,
    opt: *mut ffi::krb5_get_init_creds_opt,
    options: &InitOptions,
) -> Result<()> {
    if options.enterprise {
        // SAFETY: `opt` is live on `ctx`, and this call only writes it.
        unsafe { ffi::krb5_get_init_creds_opt_set_canonicalize(opt, 1) };
    }
    let Some(armor) = &options.armor else {
        return Ok(());
    };
    let (name, flags) = match armor {
        Armor::Try(name) => (name, 0),
        Armor::Demand(name) => (name, ffi::KRB5_FAST_REQUIRED),
    };
    let name = cstring(name, "an armour cache name")?;
    // SAFETY: `opt` is live on `ctx`, and the library copies the NUL-terminated name.
    ctx.check(unsafe { ffi::krb5_get_init_creds_opt_set_fast_ccache_name(ctx.raw(), opt, name.as_ptr()) })?;
    // SAFETY: `opt` is live on `ctx`, and this call only writes it.
    ctx.check(unsafe { ffi::krb5_get_init_creds_opt_set_fast_flags(ctx.raw(), opt, flags) })
}

struct Lifetimes {
    lifetime: Option<ffi::krb5_deltat>,
    renewable: Option<ffi::krb5_deltat>,
}

fn seconds(duration: Option<Duration>, what: &str) -> Result<Option<ffi::krb5_deltat>> {
    match duration.map(|duration| ffi::krb5_deltat::try_from(duration.as_secs())) {
        None => Ok(None),
        Some(Ok(0)) => Err(Error::new(libc::EINVAL, format!("{what} under a second").into())),
        Some(Ok(seconds)) => Ok(Some(seconds)),
        Some(Err(_)) => Err(Error::new(
            libc::EINVAL,
            format!("{what} past 2^31 seconds").into(),
        )),
    }
}

fn acquire_into(
    ctx: &Context,
    client: &RawPrincipal,
    cc: ffi::krb5_ccache,
    lifetimes: Lifetimes,
    options: &InitOptions,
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
    if let Some(seconds) = lifetimes.lifetime {
        // SAFETY: `opt` was just allocated and this call only writes it.
        unsafe { ffi::krb5_get_init_creds_opt_set_tkt_life(opt, seconds) };
    }
    if let Some(seconds) = lifetimes.renewable {
        // SAFETY: `opt` was just allocated and this call only writes it.
        unsafe { ffi::krb5_get_init_creds_opt_set_renew_life(opt, seconds) };
    }
    if let Some(forwardable) = options.forwardable {
        // SAFETY: `opt` was just allocated and this call only writes it.
        unsafe { ffi::krb5_get_init_creds_opt_set_forwardable(opt, c_int::from(forwardable)) };
    }

    let result = request_settings(ctx, opt, options).and_then(|()| {
        // SAFETY: the options and the cache are live on this context, and `opt`
        // is freed once below whatever this returns.
        ctx.check(unsafe { ffi::krb5_get_init_creds_opt_set_out_ccache(ctx.raw(), opt, cc) })
    });
    let result = result.and_then(|()| {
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
