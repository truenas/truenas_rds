// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use crate::ffi;
use std::ffi::{CStr, CString, c_char};
use std::fs::File;
use std::io::Write;
use std::os::fd::FromRawFd;

pub(crate) struct Context {
    raw: ffi::krb5_context,
    config: Option<File>,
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
        Ok(Context { raw, config: None })
    }

    pub(crate) fn with_kdc(realm: &str, kdc: &str) -> Result<Context> {
        let plain = |text: &str, also: &[u8]| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || also.contains(&byte))
        };
        if !plain(realm, b".-_") || !plain(kdc, b".-_:[]") {
            return Err(Error::new(
                libc::EINVAL,
                "a realm or a KDC that a configuration file cannot hold".into(),
            ));
        }
        let mut ctx = Context::new()?;
        let text = profile(realm, kdc);
        // SAFETY: the name is NUL-terminated and the flags are valid, and a failure is checked below.
        let fd = unsafe { libc::memfd_create(c"krb5.conf".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(Error::new(
                err.raw_os_error().unwrap_or(libc::EIO),
                format!("memfd_create: {err}").into(),
            ));
        }
        // SAFETY: the descriptor was just made, and nothing else owns it.
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.write_all(text.as_bytes()).map_err(|err| {
            Error::new(
                err.raw_os_error().unwrap_or(libc::EIO),
                format!("the configuration: {err}").into(),
            )
        })?;
        let mut defaults: *mut *mut c_char = std::ptr::null_mut();
        // SAFETY: the out-parameter is valid, and the list is freed below with the paired call.
        ctx.check(unsafe { ffi::krb5_get_default_config_files(&mut defaults) })?;
        let mut names = vec![CString::new(format!("/proc/self/fd/{fd}")).expect("a path without NUL")];
        // SAFETY: the list is NULL-terminated, and each name is a NUL-terminated string that lives until the
        // free that follows the copies.
        unsafe {
            let mut at = defaults;
            while !(*at).is_null() {
                names.push(CStr::from_ptr(*at).to_owned());
                at = at.add(1);
            }
            ffi::krb5_free_config_files(defaults);
        }
        let mut pointers: Vec<*const c_char> = names.iter().map(|name| name.as_ptr()).collect();
        pointers.push(std::ptr::null());
        // SAFETY: the context is valid, and the list is NULL-terminated with names that live through the
        // call.
        ctx.check(unsafe { ffi::krb5_set_config_files(ctx.raw, pointers.as_mut_ptr()) })?;
        ctx.config = Some(file);
        Ok(ctx)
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

fn profile(realm: &str, kdc: &str) -> String {
    let host = host_of(kdc);
    format!(
        "[realms]\n\t{realm} = {{\n\t\tkdc = {kdc}\n\t\tkpasswd_server = {host}\n\
         \t\tadmin_server = {host}\n\t}}*\n"
    )
}

fn host_of(kdc: &str) -> &str {
    match kdc.strip_prefix('[') {
        Some(rest) => rest.find(']').map_or(kdc, |end| &kdc[..end + 2]),
        None => match kdc.split_once(':') {
            Some((host, port)) if !port.contains(':') => host,
            _ => kdc,
        },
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

#[cfg(test)]
mod tests {
    use super::profile;

    #[test]
    fn the_password_and_admin_servers_are_the_kdc_host_at_their_own_ports() {
        assert_eq!(
            profile("EXAMPLE.TEST", "kdc.example.test:88"),
            "[realms]\n\tEXAMPLE.TEST = {\n\t\tkdc = kdc.example.test:88\n\
             \t\tkpasswd_server = kdc.example.test\n\t\tadmin_server = kdc.example.test\n\t}*\n"
        );
        for (kdc, host) in [
            ("kdc.example.test", "kdc.example.test"),
            ("[2001:db8::1]:88", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            let text = profile("EXAMPLE.TEST", kdc);
            assert!(text.contains(&format!("\t\tkdc = {kdc}\n")), "{text}");
            assert!(text.contains(&format!("\t\tkpasswd_server = {host}\n")), "{text}");
            assert!(text.contains(&format!("\t\tadmin_server = {host}\n")), "{text}");
        }
    }
}
