// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::os::raw::{c_char, c_int};
use std::{error, fmt};

use crate::ccache::Ccache;
use crate::context::{Context, SecretCString, cstring};
use crate::error::Error;
use crate::ffi;
use crate::init::{InitOptions, context, request_settings};
use crate::principal::RawPrincipal;

const CHANGEPW: &CStr = c"kadmin/changepw";

const TICKET_LIFE: ffi::krb5_deltat = 5 * 60;

const NOW: ffi::krb5_deltat = 0;

/// The result codes of RFC 3244 §2, under its names.
pub const KRB5_KPASSWD_SUCCESS: i32 = 0;
/// The request was malformed.
pub const KRB5_KPASSWD_MALFORMED: i32 = 1;
/// The service failed to process the request.
pub const KRB5_KPASSWD_HARDERROR: i32 = 2;
/// The request failed authentication.
pub const KRB5_KPASSWD_AUTHERROR: i32 = 3;
/// The request was refused, as a password that the policy refuses is.
pub const KRB5_KPASSWD_SOFTERROR: i32 = 4;
/// The principal may not make the request.
pub const KRB5_KPASSWD_ACCESSDENIED: i32 = 5;
/// The service does not take the protocol's version.
pub const KRB5_KPASSWD_BAD_VERSION: i32 = 6;
/// A change of one's own password came without an initial ticket.
pub const KRB5_KPASSWD_INITIAL_FLAG_NEEDED: i32 = 7;

/// Why a password was not changed or set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordError {
    /// The library failed before the password service answered, as on a
    /// ticket the KDC would not give.
    Krb5(Error),
    /// The password service refused.
    Refused {
        /// The result code of RFC 3244 §2, one of the `KRB5_KPASSWD_`
        /// constants other than [`KRB5_KPASSWD_SUCCESS`].
        code: i32,
        /// The service's text for the code, and what it gave as the reason.
        /// For Active Directory that includes its password policy.
        message: String,
    },
}

impl fmt::Display for PasswordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PasswordError::Krb5(err) => write!(f, "{err}"),
            PasswordError::Refused { code, message } => {
                write!(f, "the password service refused ({code}): {message}")
            }
        }
    }
}

impl error::Error for PasswordError {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            PasswordError::Krb5(err) => Some(err),
            PasswordError::Refused { .. } => None,
        }
    }
}

impl From<Error> for PasswordError {
    fn from(err: Error) -> PasswordError {
        PasswordError::Krb5(err)
    }
}

/// Change `principal`'s password from `password` to `new_password`.
///
/// RFC 3244 asks a change to come with an initial ticket for
/// `kadmin/changepw`, which `password` gets here. The ticket is not stored.
/// The KDC holds the new password to the principal's policy.
pub fn change_password(principal: &str, password: &str, new_password: &str) -> Result<(), PasswordError> {
    change_password_with(principal, password, new_password, &InitOptions::default())
}

/// [`change_password`] at the KDC `kdc`, as `host` or `host:port`, in place of the KDCs that `krb5.conf` and
/// DNS give for the principal's realm. Its host is the realm's password server too, at the port of its own,
/// so the initial ticket and the change both reach the DC named, whose key version the caller reads next.
pub fn change_password_at(
    principal: &str,
    password: &str,
    new_password: &str,
    kdc: &str,
) -> Result<(), PasswordError> {
    change_password_with(principal, password, new_password, &at(kdc))
}

/// [`change_password`] with the settings of `options` that apply to the initial ticket for `kadmin/changepw`:
/// the KDC to ask, as [`change_password_at`] names it, whether the principal is an enterprise name, and the
/// armour. Its other settings do not apply.
pub fn change_password_with(
    principal: &str,
    password: &str,
    new_password: &str,
    options: &InitOptions,
) -> Result<(), PasswordError> {
    change(principal, new_password, options, |ctx, client, creds, opt| {
        let cpassword = SecretCString::new(password, "password")?;
        // SAFETY: every handle here was created on `ctx`, and the password is
        // NUL-terminated and only read.
        let code = unsafe {
            ffi::krb5_get_init_creds_password(
                ctx.raw(),
                creds,
                client.raw(),
                cpassword.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                NOW,
                CHANGEPW.as_ptr(),
                opt,
            )
        };
        ctx.check(code)
    })
}

/// [`change_password`] with the initial ticket got by a key in the key
/// table `keytab`, or the default one for `None`. A host changes its own
/// password this way.
pub fn change_password_keytab(
    principal: &str,
    keytab: Option<&str>,
    new_password: &str,
) -> Result<(), PasswordError> {
    change_password_keytab_of(principal, keytab, new_password, &InitOptions::default())
}

/// [`change_password_keytab`] at the KDC `kdc`, as [`change_password_at`] names it.
pub fn change_password_keytab_at(
    principal: &str,
    keytab: Option<&str>,
    new_password: &str,
    kdc: &str,
) -> Result<(), PasswordError> {
    change_password_keytab_of(principal, keytab, new_password, &at(kdc))
}

fn at(kdc: &str) -> InitOptions {
    InitOptions {
        kdc: Some(kdc.to_owned()),
        ..InitOptions::default()
    }
}

fn change_password_keytab_of(
    principal: &str,
    keytab: Option<&str>,
    new_password: &str,
    options: &InitOptions,
) -> Result<(), PasswordError> {
    change(principal, new_password, options, |ctx, client, creds, opt| {
        let mut kt: ffi::krb5_keytab = std::ptr::null_mut();
        let code = match keytab {
            Some(name) => {
                let cname = cstring(name, "keytab name")?;
                // SAFETY: valid context, NUL-terminated name, and an
                // out-parameter.
                unsafe { ffi::krb5_kt_resolve(ctx.raw(), cname.as_ptr(), &mut kt) }
            }
            // SAFETY: valid context and an out-parameter.
            None => unsafe { ffi::krb5_kt_default(ctx.raw(), &mut kt) },
        };
        ctx.check(code)?;
        // SAFETY: every handle here was created on `ctx`, and `creds` is a
        // zeroed out-parameter that the call fills.
        let code = unsafe {
            ffi::krb5_get_init_creds_keytab(ctx.raw(), creds, client.raw(), kt, NOW, CHANGEPW.as_ptr(), opt)
        };
        // SAFETY: resolved above and closed once, whatever the call
        // returned.
        unsafe { ffi::krb5_kt_close(ctx.raw(), kt) };
        ctx.check(code)
    })
}

impl Ccache {
    /// Set `target`'s password to `new_password` with this cache's
    /// ticket-granting ticket, as RFC 3244's set does.
    ///
    /// The KDC decides whether the cache's principal may, as it lets an
    /// administrator set another's password. A principal's own password
    /// needs an initial ticket, which [`change_password`] gets.
    pub fn set_password(&self, target: &str, new_password: &str) -> Result<(), PasswordError> {
        let ctx = self.context();
        let target = RawPrincipal::parse(ctx, target)?;
        let new = SecretCString::new(new_password, "password")?;
        ask(ctx, |code, code_string, string| {
            // SAFETY: the cache and the target are live on this context, the
            // password is NUL-terminated and only read, and the rest are
            // out-parameters that the caller frees.
            unsafe {
                ffi::krb5_set_password_using_ccache(
                    ctx.raw(),
                    self.raw(),
                    new.as_ptr(),
                    target.raw(),
                    code,
                    code_string,
                    string,
                )
            }
        })
    }
}

fn change(
    principal: &str,
    new_password: &str,
    options: &InitOptions,
    acquire: impl FnOnce(
        &Context,
        &RawPrincipal,
        *mut ffi::krb5_creds,
        *mut ffi::krb5_get_init_creds_opt,
    ) -> Result<(), Error>,
) -> Result<(), PasswordError> {
    let ctx = context(principal, options)?;
    let client = RawPrincipal::parse_as(&ctx, principal, options.enterprise)?;
    let new = SecretCString::new(new_password, "password")?;

    let mut opt: *mut ffi::krb5_get_init_creds_opt = std::ptr::null_mut();
    // SAFETY: valid context and an out-parameter. A successful allocation
    // is freed below.
    let code = unsafe { ffi::krb5_get_init_creds_opt_alloc(ctx.raw(), &mut opt) };
    ctx.check(code)?;
    // SAFETY: `opt` was just allocated and these calls only write it.
    unsafe {
        ffi::krb5_get_init_creds_opt_set_tkt_life(opt, TICKET_LIFE);
        ffi::krb5_get_init_creds_opt_set_forwardable(opt, 0);
        ffi::krb5_get_init_creds_opt_set_proxiable(opt, 0);
    }
    // SAFETY: all-zero is a valid `krb5_creds` of null pointers and zero
    // lengths.
    let mut creds: ffi::krb5_creds = unsafe { std::mem::zeroed() };
    let acquired =
        request_settings(&ctx, opt, options).and_then(|()| acquire(&ctx, &client, &mut creds, opt));
    // SAFETY: allocated above and freed once.
    unsafe { ffi::krb5_get_init_creds_opt_free(ctx.raw(), opt) };
    acquired.map_err(PasswordError::from).and_then(|()| {
        let result = ask(&ctx, |code, code_string, string| {
            // SAFETY: `creds` is the initial ticket just got, the password
            // is NUL-terminated and only read, and the rest are
            // out-parameters that the caller frees.
            unsafe {
                ffi::krb5_change_password(ctx.raw(), &mut creds, new.as_ptr(), code, code_string, string)
            }
        });
        // SAFETY: the acquisition filled `creds`, which is freed once.
        unsafe { ffi::krb5_free_cred_contents(ctx.raw(), &mut creds) };
        result
    })
}

fn ask(
    ctx: &Context,
    call: impl FnOnce(*mut c_int, *mut ffi::krb5_data, *mut ffi::krb5_data) -> ffi::krb5_error_code,
) -> Result<(), PasswordError> {
    let mut code: c_int = 0;
    // SAFETY: all-zero is an empty `krb5_data`.
    let mut code_string: ffi::krb5_data = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut string: ffi::krb5_data = unsafe { std::mem::zeroed() };
    let status = call(&mut code, &mut code_string, &mut string);
    let result = match ctx.check(status) {
        Err(err) => Err(PasswordError::Krb5(err)),
        Ok(()) if code == KRB5_KPASSWD_SUCCESS => Ok(()),
        Ok(()) => Err(PasswordError::Refused {
            code,
            message: message(ctx, &code_string, &string),
        }),
    };
    // SAFETY: both are empty or were filled by the library, and each is
    // freed once.
    unsafe {
        ffi::krb5_free_data_contents(ctx.raw(), &mut code_string);
        ffi::krb5_free_data_contents(ctx.raw(), &mut string);
    }
    result
}

fn message(ctx: &Context, code_string: &ffi::krb5_data, string: &ffi::krb5_data) -> String {
    let mut text = String::from_utf8_lossy(bytes(code_string)).into_owned();
    let mut reason: *mut c_char = std::ptr::null_mut();
    // SAFETY: valid context and data. A message returned is freed below.
    let code = unsafe { ffi::krb5_chpw_message(ctx.raw(), string, &mut reason) };
    if code == 0 && !reason.is_null() {
        // SAFETY: a NUL-terminated string from the library, copied before
        // it is freed.
        let reason_text = unsafe { CStr::from_ptr(reason) }.to_string_lossy();
        if !reason_text.is_empty() {
            text.push_str(": ");
            text.push_str(&reason_text);
        }
        // SAFETY: from `krb5_chpw_message` and freed once.
        unsafe { ffi::krb5_free_string(ctx.raw(), reason) };
    }
    text
}

fn bytes(data: &ffi::krb5_data) -> &[u8] {
    if data.data.is_null() || data.length == 0 {
        return &[];
    }
    // SAFETY: the library filled `data` with `length` readable bytes, which
    // live as long as `data`.
    unsafe { std::slice::from_raw_parts(data.data.cast::<u8>(), data.length as usize) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 3244 §2.
    #[test]
    fn result_codes() {
        assert_eq!(
            [
                KRB5_KPASSWD_SUCCESS,
                KRB5_KPASSWD_MALFORMED,
                KRB5_KPASSWD_HARDERROR,
                KRB5_KPASSWD_AUTHERROR,
                KRB5_KPASSWD_SOFTERROR,
                KRB5_KPASSWD_ACCESSDENIED,
                KRB5_KPASSWD_BAD_VERSION,
                KRB5_KPASSWD_INITIAL_FLAG_NEEDED,
            ],
            [0, 1, 2, 3, 4, 5, 6, 7]
        );
    }
}
