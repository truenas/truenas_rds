// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(unsafe_code, dead_code)]

use std::ffi::{CString, c_char, c_int, c_uint, c_void};

#[repr(C)]
struct Data {
    magic: c_int,
    length: c_uint,
    data: *mut c_char,
}

unsafe extern "C" {
    fn krb5_init_context(ctx: *mut *mut c_void) -> c_int;
    fn krb5_free_context(ctx: *mut c_void);
    fn krb5_parse_name(ctx: *mut c_void, name: *const c_char, princ: *mut *mut c_void) -> c_int;
    fn krb5_free_principal(ctx: *mut c_void, princ: *mut c_void);
    fn krb5_cc_resolve(ctx: *mut c_void, name: *const c_char, cache: *mut *mut c_void) -> c_int;
    fn krb5_cc_initialize(ctx: *mut c_void, cache: *mut c_void, princ: *mut c_void) -> c_int;
    fn krb5_cc_set_config(
        ctx: *mut c_void,
        cache: *mut c_void,
        princ: *mut c_void,
        key: *const c_char,
        data: *mut Data,
    ) -> c_int;
    fn krb5_cc_get_config(
        ctx: *mut c_void,
        cache: *mut c_void,
        princ: *mut c_void,
        key: *const c_char,
        data: *mut Data,
    ) -> c_int;
    fn krb5_free_data_contents(ctx: *mut c_void, data: *mut Data);
    fn krb5_cc_close(ctx: *mut c_void, cache: *mut c_void) -> c_int;
}

pub fn heap_in_use() -> usize {
    // SAFETY: the call only reads the allocator's figures.
    unsafe { libc::mallinfo2() }.uordblks
}

pub fn write_config_only(ccname: &str, client: &str) {
    let cname = CString::new(client).unwrap();
    let ccn = CString::new(ccname).unwrap();
    let key = CString::new("pa_type").unwrap();
    let mut value = *b"2";
    // SAFETY: every handle is made and freed on the one context, and the
    // configuration value outlives the call.
    unsafe {
        let mut ctx: *mut c_void = std::ptr::null_mut();
        assert_eq!(krb5_init_context(&mut ctx), 0);
        let mut princ: *mut c_void = std::ptr::null_mut();
        assert_eq!(krb5_parse_name(ctx, cname.as_ptr(), &mut princ), 0);
        let mut cc: *mut c_void = std::ptr::null_mut();
        assert_eq!(krb5_cc_resolve(ctx, ccn.as_ptr(), &mut cc), 0);
        assert_eq!(krb5_cc_initialize(ctx, cc, princ), 0);
        let mut data = Data {
            magic: 0,
            length: value.len() as c_uint,
            data: value.as_mut_ptr().cast(),
        };
        assert_eq!(krb5_cc_set_config(ctx, cc, princ, key.as_ptr(), &mut data), 0);
        krb5_cc_close(ctx, cc);
        krb5_free_principal(ctx, princ);
        krb5_free_context(ctx);
    }
}

pub fn config(ccname: &str, principal: &str, key: &str) -> Option<Vec<u8>> {
    let ccname = CString::new(ccname).unwrap();
    let principal = CString::new(principal).unwrap();
    let key = CString::new(key).unwrap();
    // SAFETY: every handle is made and freed on the one context, the
    // strings outlive the calls, and the value is copied before it is
    // freed.
    unsafe {
        let mut ctx: *mut c_void = std::ptr::null_mut();
        assert_eq!(krb5_init_context(&mut ctx), 0);
        let mut princ: *mut c_void = std::ptr::null_mut();
        assert_eq!(krb5_parse_name(ctx, principal.as_ptr(), &mut princ), 0);
        let mut cache: *mut c_void = std::ptr::null_mut();
        assert_eq!(krb5_cc_resolve(ctx, ccname.as_ptr(), &mut cache), 0);
        let mut data = Data {
            magic: 0,
            length: 0,
            data: std::ptr::null_mut(),
        };
        let value = (krb5_cc_get_config(ctx, cache, princ, key.as_ptr(), &mut data) == 0).then(|| {
            let value = std::slice::from_raw_parts(data.data.cast::<u8>(), data.length as usize).to_vec();
            krb5_free_data_contents(ctx, &mut data);
            value
        });
        krb5_cc_close(ctx, cache);
        krb5_free_principal(ctx, princ);
        krb5_free_context(ctx);
        value
    }
}
