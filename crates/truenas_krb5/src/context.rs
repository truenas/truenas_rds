// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use crate::ffi;
use std::ffi::{CStr, CString};

pub(crate) struct Context {
    raw: ffi::krb5_context,
}

// SAFETY: a context may move between threads, since libkrb5 forbids only
// concurrent use. `Context` prevents that by being `!Sync` and never sharing
// the pointer.
unsafe impl Send for Context {}

impl Context {
    pub(crate) fn new() -> Result<Context> {
        let mut raw: ffi::krb5_context = std::ptr::null_mut();
        // SAFETY: `raw` is the out-parameter for a fresh context, and a failure
        // allocates nothing and leaves it null.
        let code = unsafe { ffi::krb5_init_context(&mut raw) };
        if code != 0 {
            return Err(error_with(std::ptr::null_mut(), code));
        }
        Ok(Context { raw })
    }

    pub(crate) fn raw(&self) -> ffi::krb5_context {
        self.raw
    }

    pub(crate) fn error(&self, code: ffi::krb5_error_code) -> Error {
        error_with(self.raw, code)
    }

    pub(crate) fn check(&self, code: ffi::krb5_error_code) -> Result<()> {
        if code == 0 { Ok(()) } else { Err(self.error(code)) }
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: `raw` came from `krb5_init_context` and is dropped exactly
        // once. No handle made from it outlives its owner, because every owning
        // type frees its handle before this field.
        unsafe { ffi::krb5_free_context(self.raw) };
    }
}

fn error_with(ctx: ffi::krb5_context, code: ffi::krb5_error_code) -> Error {
    // SAFETY: the context is valid or deliberately null, and the returned
    // string is the library's. It is copied before it is released with the
    // paired free on the same context.
    let message = unsafe {
        let ptr = ffi::krb5_get_error_message(ctx, code);
        if ptr.is_null() {
            format!("krb5 error {code}").into_boxed_str()
        } else {
            let text = CStr::from_ptr(ptr).to_string_lossy().into_owned();
            ffi::krb5_free_error_message(ctx, ptr);
            text.into_boxed_str()
        }
    };
    Error::new(code, message)
}

pub(crate) fn cstring(s: &str, what: &str) -> Result<CString> {
    CString::new(s).map_err(|_| Error::new(libc::EINVAL, format!("interior NUL in {what}").into()))
}

pub(crate) struct SecretCString(Option<CString>);

impl SecretCString {
    pub(crate) fn new(s: &str, what: &str) -> Result<SecretCString> {
        match CString::new(s) {
            Ok(c) => Ok(SecretCString(Some(c))),
            Err(err) => {
                scrub(&mut err.into_vec());
                Err(Error::new(libc::EINVAL, format!("interior NUL in {what}").into()))
            }
        }
    }

    pub(crate) fn as_ptr(&self) -> *const std::os::raw::c_char {
        self.0.as_ref().map_or(std::ptr::null(), |c| c.as_ptr())
    }
}

impl Drop for SecretCString {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            scrub(&mut c.into_bytes());
        }
    }
}

pub(crate) fn scrub(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}
