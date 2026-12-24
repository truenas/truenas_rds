// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use crate::ffi;
use std::ffi::{CStr, CString, c_char, c_long, c_void};
use std::fs::File;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::path::Path;

const LINE_MAX: usize = 2047;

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

    pub(crate) fn with_kdc(realm: &str, kdc: &str, proxy_ca: Option<&Path>) -> Result<Context> {
        let plain = |text: &str, also: &[u8]| {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || also.contains(&byte))
        };
        let proxy = kdc
            .strip_prefix("https://")
            .is_some_and(|rest| plain(rest, b".-_:[]/~%") && !rest.starts_with('/'));
        let anchors = match proxy_ca {
            Some(path) if proxy => match path.to_str() {
                Some(path) if path.starts_with('/') && plain(path, b".-_/+,=@~%") => Some(path),
                _ => None,
            },
            _ => None,
        };
        if !plain(realm, b".-_")
            || !(proxy || plain(kdc, b".-_:[]"))
            || proxy_ca.is_some_and(|_| anchors.is_none())
        {
            return Err(Error::new(
                libc::EINVAL,
                "a realm, a KDC or a proxy's CA that a configuration file cannot hold".into(),
            ));
        }
        let mut ctx = Context::new()?;
        let text = ctx.pinned(realm, kdc, proxy, anchors)?;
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
        file.write_all(&text).map_err(|err| {
            Error::new(
                err.raw_os_error().unwrap_or(libc::EIO),
                format!("the configuration: {err}").into(),
            )
        })?;
        ctx.install(&format!("/proc/self/fd/{fd}"), realm, kdc)?;
        ctx.config = Some(file);
        Ok(ctx)
    }

    fn pinned(&self, realm: &str, kdc: &str, proxy: bool, anchors: Option<&str>) -> Result<Vec<u8>> {
        let mut pinned = vec![
            "kdc",
            "primary_kdc",
            "master_kdc",
            "kpasswd_server",
            "admin_server",
        ];
        if anchors.is_some() {
            pinned.push("http_anchors");
        }
        let kept = Profile::of(self)?.realm(realm, &pinned)?;
        Ok(if proxy {
            proxy_profile(realm, kdc, anchors, &kept)
        } else {
            profile(realm, kdc, &kept)
        })
    }

    fn install(&mut self, pinned: &str, realm: &str, kdc: &str) -> Result<()> {
        let mut defaults: *mut *mut c_char = std::ptr::null_mut();
        // SAFETY: the out-parameter is valid, and the list is freed below with the paired call.
        self.check(unsafe { ffi::krb5_get_default_config_files(&mut defaults) })?;
        let mut names = vec![cstring(pinned, "a configuration file")?];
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
        self.set_config_files(&names)?;
        self.read_back(realm, kdc)
    }

    fn set_config_files(&mut self, names: &[CString]) -> Result<()> {
        let mut pointers: Vec<*const c_char> = names.iter().map(|name| name.as_ptr()).collect();
        pointers.push(std::ptr::null());
        // SAFETY: the context is valid, and the list is NULL-terminated with names that live through the
        // call.
        self.check(unsafe { ffi::krb5_set_config_files(self.raw, pointers.as_mut_ptr()) })
    }

    fn read_back(&self, realm: &str, kdc: &str) -> Result<()> {
        let profile = Profile::of(self)?;
        let realm = cstring(realm, "a realm")?;
        for relation in [c"kdc", c"primary_kdc"] {
            if profile.values(&[c"realms", &realm, relation])? != [kdc.as_bytes()] {
                return Err(Error::new(
                    libc::ENOENT,
                    "a pinned configuration that the library did not read".into(),
                ));
            }
        }
        Ok(())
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

struct Profile(ffi::profile_t);

impl Profile {
    fn of(ctx: &Context) -> Result<Profile> {
        let mut raw: ffi::profile_t = std::ptr::null_mut();
        // SAFETY: the context is live, and the copy of its profile is an out-parameter that `Drop` releases.
        ctx.check(unsafe { ffi::krb5_get_profile(ctx.raw, &mut raw) })?;
        Ok(Profile(raw))
    }

    fn values(&self, names: &[&CStr]) -> Result<Vec<Vec<u8>>> {
        let mut pointers: Vec<*const c_char> = names.iter().map(|name| name.as_ptr()).collect();
        pointers.push(std::ptr::null());
        let mut list: *mut *mut c_char = std::ptr::null_mut();
        // SAFETY: the profile is live, the names are a NULL-terminated list of NUL-terminated strings, and
        // the list is an out-parameter that is freed below.
        let code = unsafe { ffi::profile_get_values(self.0, pointers.as_ptr(), &mut list) };
        if code == ffi::PROF_NO_SECTION || code == ffi::PROF_NO_RELATION {
            return Ok(Vec::new());
        }
        profile_check(code)?;
        let mut values = Vec::new();
        // SAFETY: the successful call above gave a NULL-terminated list of NUL-terminated strings, which are
        // copied before the list is freed once.
        unsafe {
            let mut at = list;
            while !(*at).is_null() {
                values.push(CStr::from_ptr(*at).to_bytes().to_vec());
                at = at.add(1);
            }
            ffi::profile_free_list(list);
        }
        Ok(values)
    }

    fn entries(&self, names: &[CString]) -> Result<Vec<(CString, Option<CString>)>> {
        let mut pointers: Vec<*const c_char> = names.iter().map(|name| name.as_ptr()).collect();
        pointers.push(std::ptr::null());
        let mut iterator: *mut c_void = std::ptr::null_mut();
        // SAFETY: the profile is live, the names are a NULL-terminated list of NUL-terminated strings, and
        // the iterator is an out-parameter that is freed below.
        let code = unsafe {
            ffi::profile_iterator_create(
                self.0,
                pointers.as_ptr(),
                ffi::PROFILE_ITER_LIST_SECTION,
                &mut iterator,
            )
        };
        profile_check(code)?;
        let mut entries = Vec::new();
        let walked = loop {
            let mut name: *mut c_char = std::ptr::null_mut();
            let mut value: *mut c_char = std::ptr::null_mut();
            // SAFETY: the iterator is live, and the name and the value are out-parameters that are released
            // below.
            let code = unsafe { ffi::profile_iterator(&mut iterator, &mut name, &mut value) };
            if code != 0 || name.is_null() {
                break profile_check(code);
            }
            // SAFETY: the name is a NUL-terminated string and the value is null or one, which the library
            // allocated and which are copied before each is released once.
            unsafe {
                let value_copy = (!value.is_null()).then(|| CStr::from_ptr(value).to_owned());
                entries.push((CStr::from_ptr(name).to_owned(), value_copy));
                ffi::profile_release_string(name);
                ffi::profile_release_string(value);
            }
        };
        // SAFETY: the iterator came from the create call above, or the library nulled it at the end of the
        // walk, and the free takes either once.
        unsafe { ffi::profile_iterator_free(&mut iterator) };
        walked.map(|()| entries)
    }

    fn realm(&self, realm: &str, pinned: &[&str]) -> Result<Vec<u8>> {
        let mut names = vec![CString::from(c"realms"), cstring(realm, "a realm")?];
        let mut text = Vec::new();
        self.section(&mut names, pinned, &mut text)?;
        Ok(text)
    }

    fn section(&self, names: &mut Vec<CString>, pinned: &[&str], text: &mut Vec<u8>) -> Result<()> {
        let depth = names.len();
        let mut opened: Vec<CString> = Vec::new();
        for (name, value) in self.entries(names)? {
            if depth == 2
                && pinned
                    .iter()
                    .any(|relation| relation.as_bytes() == name.as_bytes())
            {
                continue;
            }
            match value {
                Some(value) => relation(text, depth, name.as_bytes(), Some(value.as_bytes()))?,
                None if opened.contains(&name) => {}
                None => {
                    relation(text, depth, name.as_bytes(), None)?;
                    opened.push(name.clone());
                    names.push(name);
                    self.section(names, pinned, text)?;
                    names.pop();
                    text.extend(std::iter::repeat_n(b'\t', depth));
                    text.extend_from_slice(b"}\n");
                }
            }
        }
        Ok(())
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        // SAFETY: the profile came from `krb5_get_profile`, holds no change to write back, and is released
        // once.
        unsafe { ffi::profile_release(self.0) };
    }
}

fn profile_check(code: c_long) -> Result<()> {
    match code {
        0 => Ok(()),
        code => Err(error_with(
            std::ptr::null_mut(),
            ffi::krb5_error_code::try_from(code).unwrap_or(libc::EIO),
        )),
    }
}

fn relation(text: &mut Vec<u8>, depth: usize, name: &[u8], value: Option<&[u8]>) -> Result<()> {
    let holds = name.first().is_some_and(|first| !b"#;[}".contains(first))
        && name
            .iter()
            .all(|&byte| byte > b' ' && byte != 0x7f && byte != b'=' && byte != b'*');
    if !holds {
        return Err(Error::new(
            libc::EINVAL,
            "a relation of the realm that a configuration file cannot hold".into(),
        ));
    }
    let start = text.len();
    text.extend(std::iter::repeat_n(b'\t', depth));
    text.extend_from_slice(name);
    match value {
        None => text.extend_from_slice(b" = {\n"),
        Some(value) => {
            text.extend_from_slice(b" = \"");
            for &byte in value {
                match byte {
                    b'\\' | b'"' => text.extend_from_slice(&[b'\\', byte]),
                    b'\n' => text.extend_from_slice(b"\\n"),
                    b'\t' => text.extend_from_slice(b"\\t"),
                    0x08 => text.extend_from_slice(b"\\b"),
                    _ => text.push(byte),
                }
            }
            text.extend_from_slice(b"\"\n");
        }
    }
    if text.len() - start > LINE_MAX {
        return Err(Error::new(
            libc::EINVAL,
            "a relation of the realm longer than a line of a configuration file".into(),
        ));
    }
    Ok(())
}

fn profile(realm: &str, kdc: &str, kept: &[u8]) -> Vec<u8> {
    let host = host_of(kdc);
    let servers = format!("\t\tkpasswd_server = {host}\n\t\tadmin_server = {host}\n");
    pinned_realm(realm, kdc, &servers, kept)
}

fn proxy_profile(realm: &str, url: &str, anchors: Option<&str>, kept: &[u8]) -> Vec<u8> {
    let anchors = anchors
        .map(|path| format!("\t\thttp_anchors = FILE:{path}\n"))
        .unwrap_or_default();
    let servers = format!("\t\tkpasswd_server = {url}\n{anchors}");
    pinned_realm(realm, url, &servers, kept)
}

fn pinned_realm(realm: &str, kdc: &str, servers: &str, kept: &[u8]) -> Vec<u8> {
    let head = format!("[realms]\n\t{realm} = {{\n\t\tkdc = {kdc}\n\t\tprimary_kdc = {kdc}\n{servers}");
    [head.as_bytes(), kept, b"\t}*\n"].concat()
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
    use super::*;

    const REALM: &str = "PINNED.EXAMPLE.TEST";

    const HOST: &str = "[realms]\n\
        \x20   PINNED.EXAMPLE.TEST = {\n\
        \x20       kdc = elsewhere.example.test\n\
        \x20       primary_kdc = elsewhere.example.test\n\
        \x20       admin_server = elsewhere.example.test\n\
        \x20       http_anchors = FILE:/etc/host-ca.pem\n\
        \x20       auth_to_local = RULE:[1:$1@$0](.*@EXAMPLE\\.TEST)s/@.*//\n\
        \x20       auth_to_local = DEFAULT\n\
        \x20       pkinit_anchors = \"FILE:/etc/a \\\"b\\\" c\\\\d.pem\"\n\
        \x20       spaced = \"  two\\tparts  \"\n\
        \x20       empty = \"\"\n\
        \x20       auth_to_local_names = {\n\
        \x20           alice = alice_local\n\
        \x20       }\n\
        \x20   }\n";

    fn host_files(dir: &Path, first: Option<&Path>) -> Context {
        let host = dir.join("host.conf");
        std::fs::write(&host, HOST).unwrap();
        let mut ctx = Context::new().unwrap();
        let names: Vec<CString> = first
            .into_iter()
            .chain([host.as_path()])
            .map(|path| CString::new(path.to_str().unwrap()).unwrap())
            .collect();
        ctx.set_config_files(&names).unwrap();
        ctx
    }

    fn values(ctx: &Context, names: &[&CStr]) -> Vec<Vec<u8>> {
        let realm = CString::new(REALM).unwrap();
        let mut path = vec![c"realms", realm.as_c_str()];
        path.extend_from_slice(names);
        Profile::of(ctx).unwrap().values(&path).unwrap()
    }

    #[test]
    fn the_password_and_admin_servers_are_the_kdc_host_at_their_own_ports() {
        assert_eq!(
            profile("EXAMPLE.TEST", "kdc.example.test:88", b""),
            b"[realms]\n\tEXAMPLE.TEST = {\n\t\tkdc = kdc.example.test:88\n\
              \t\tprimary_kdc = kdc.example.test:88\n\t\tkpasswd_server = kdc.example.test\n\
              \t\tadmin_server = kdc.example.test\n\t}*\n"
        );
        for (kdc, host) in [
            ("kdc.example.test", "kdc.example.test"),
            ("[2001:db8::1]:88", "[2001:db8::1]"),
            ("[2001:db8::1]", "[2001:db8::1]"),
            ("2001:db8::1", "2001:db8::1"),
        ] {
            let text = String::from_utf8(profile("EXAMPLE.TEST", kdc, b"")).unwrap();
            assert!(text.contains(&format!("\t\tkdc = {kdc}\n")), "{text}");
            assert!(text.contains(&format!("\t\tkpasswd_server = {host}\n")), "{text}");
            assert!(text.contains(&format!("\t\tadmin_server = {host}\n")), "{text}");
        }
    }

    /// `InitOptions::kdc`, under which the realm keeps every relation that the host's configuration gives it
    /// apart from the servers that the pin names, each read back as the host's file gives it.
    #[test]
    fn a_pinned_realm_keeps_the_hosts_other_relations() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = host_files(dir.path(), None);
        let kdc = "kdc.example.test:88";
        let conf = dir.path().join("pinned.conf");
        std::fs::write(&conf, ctx.pinned(REALM, kdc, false, None).unwrap()).unwrap();
        ctx = host_files(dir.path(), Some(&conf));
        ctx.read_back(REALM, kdc).unwrap();
        let rule = &b"RULE:[1:$1@$0](.*@EXAMPLE\\.TEST)s/@.*//"[..];
        assert_eq!(values(&ctx, &[c"kdc"]), [kdc.as_bytes()]);
        assert_eq!(values(&ctx, &[c"primary_kdc"]), [kdc.as_bytes()]);
        assert_eq!(values(&ctx, &[c"admin_server"]), [&b"kdc.example.test"[..]]);
        assert_eq!(values(&ctx, &[c"http_anchors"]), [&b"FILE:/etc/host-ca.pem"[..]]);
        assert_eq!(values(&ctx, &[c"auth_to_local"]), [rule, &b"DEFAULT"[..]]);
        assert_eq!(
            values(&ctx, &[c"pkinit_anchors"]),
            [&b"FILE:/etc/a \"b\" c\\d.pem"[..]]
        );
        assert_eq!(values(&ctx, &[c"spaced"]), [&b"  two\tparts  "[..]]);
        assert_eq!(values(&ctx, &[c"empty"]), [&b""[..]]);
        assert_eq!(
            values(&ctx, &[c"auth_to_local_names", c"alice"]),
            [&b"alice_local"[..]]
        );
    }

    /// [MS-KKDCP] 2.1 and `InitOptions::proxy_ca`, whose anchors take the place of the realm's own.
    #[test]
    fn a_pinned_proxy_keeps_only_its_own_anchors() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = host_files(dir.path(), None);
        let url = "https://proxy.example.test/KdcProxy";
        let conf = dir.path().join("pinned.conf");
        std::fs::write(
            &conf,
            ctx.pinned(REALM, url, true, Some("/etc/proxy-ca.pem")).unwrap(),
        )
        .unwrap();
        ctx = host_files(dir.path(), Some(&conf));
        ctx.read_back(REALM, url).unwrap();
        assert_eq!(values(&ctx, &[c"http_anchors"]), [&b"FILE:/etc/proxy-ca.pem"[..]]);
        assert_eq!(values(&ctx, &[c"kpasswd_server"]), [url.as_bytes()]);
        assert_eq!(values(&ctx, &[c"admin_server"]), Vec::<Vec<u8>>::new());
        assert_eq!(values(&ctx, &[c"empty"]), [&b""[..]]);
    }

    /// `InitOptions::kdc`, which is refused where the library did not read the configuration that names the
    /// KDC, as in a process without `/proc`.
    #[test]
    fn a_pin_that_the_library_did_not_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = host_files(dir.path(), Some(&dir.path().join("absent.conf")));
        let err = ctx.read_back(REALM, "kdc.example.test:88").unwrap_err();
        assert_eq!(err.code(), libc::ENOENT, "{err}");
    }

    /// `InitOptions::kdc`, which is refused where a relation of the realm cannot be written as a line that
    /// the library reads back as it was.
    #[test]
    fn a_relation_that_a_line_cannot_hold_is_refused() {
        let mut text = Vec::new();
        for (name, value) in [
            (&b"#note"[..], None),
            (b"tag*", Some(&b"x"[..])),
            (b"long", Some(&[b'a'; 2040][..])),
        ] {
            let err = relation(&mut text, 2, name, value).unwrap_err();
            assert_eq!(err.code(), libc::EINVAL, "{err}");
        }
    }
}
