// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(non_camel_case_types)]
#![allow(unsafe_code)]

use std::os::raw::{c_char, c_int, c_long, c_uint, c_void};

pub type krb5_octet = u8;
pub type krb5_int32 = i32;
pub type krb5_error_code = krb5_int32;
pub type krb5_magic = krb5_error_code;
pub type krb5_boolean = c_uint;
pub type krb5_kvno = c_uint;
pub type krb5_addrtype = krb5_int32;
pub type krb5_enctype = krb5_int32;
pub type krb5_authdatatype = krb5_int32;
pub type krb5_flags = krb5_int32;
pub type krb5_timestamp = krb5_int32;
pub type krb5_deltat = krb5_int32;

pub enum krb5_context_st {}
pub type krb5_context = *mut krb5_context_st;
pub enum krb5_kt_st {}
pub type krb5_keytab = *mut krb5_kt_st;
pub enum krb5_ccache_st {}
pub type krb5_ccache = *mut krb5_ccache_st;
pub enum krb5_get_init_creds_opt {}
pub type krb5_prompter_fct = *mut c_void;

pub type krb5_kt_cursor = *mut c_void;
pub type krb5_cc_cursor = *mut c_void;

#[repr(C)]
pub struct krb5_data {
    pub magic: krb5_magic,
    pub length: c_uint,
    pub data: *mut c_char,
}

#[repr(C)]
pub struct krb5_principal_data {
    pub magic: krb5_magic,
    pub realm: krb5_data,
    pub data: *mut krb5_data,
    pub length: krb5_int32,
    pub r#type: krb5_int32,
}

pub type krb5_principal = *mut krb5_principal_data;

#[repr(C)]
pub struct krb5_keyblock {
    pub magic: krb5_magic,
    pub enctype: krb5_enctype,
    pub length: c_uint,
    pub contents: *mut krb5_octet,
}

#[repr(C)]
pub struct krb5_keytab_entry {
    pub magic: krb5_magic,
    pub principal: krb5_principal,
    pub timestamp: krb5_timestamp,
    pub vno: krb5_kvno,
    pub key: krb5_keyblock,
}

#[repr(C)]
pub struct krb5_ticket_times {
    pub authtime: krb5_timestamp,
    pub starttime: krb5_timestamp,
    pub endtime: krb5_timestamp,
    pub renew_till: krb5_timestamp,
}

#[repr(C)]
pub struct krb5_address {
    pub magic: krb5_magic,
    pub addrtype: krb5_addrtype,
    pub length: c_uint,
    pub contents: *mut krb5_octet,
}

#[repr(C)]
pub struct krb5_authdata {
    pub magic: krb5_magic,
    pub ad_type: krb5_authdatatype,
    pub length: c_uint,
    pub contents: *mut krb5_octet,
}

#[repr(C)]
pub struct krb5_creds {
    pub magic: krb5_magic,
    pub client: krb5_principal,
    pub server: krb5_principal,
    pub keyblock: krb5_keyblock,
    pub times: krb5_ticket_times,
    pub is_skey: krb5_boolean,
    pub ticket_flags: krb5_flags,
    pub addresses: *mut *mut krb5_address,
    pub ticket: krb5_data,
    pub second_ticket: krb5_data,
    pub authdata: *mut *mut krb5_authdata,
}

pub const KRB5_KT_END: krb5_error_code = -1765328202;
pub const KRB5_CC_END: krb5_error_code = -1765328242;

pub const KRB5_GC_NO_STORE: krb5_flags = 8;

pub const KRB5_PRINCIPAL_PARSE_ENTERPRISE: c_int = 0x4;

pub const KRB5_FAST_REQUIRED: krb5_flags = 0x0001;

pub enum profile_struct {}
pub type profile_t = *mut profile_struct;

pub const PROF_NO_SECTION: c_long = -1_429_577_726;
pub const PROF_NO_RELATION: c_long = -1_429_577_725;
pub const PROFILE_ITER_LIST_SECTION: c_int = 0x0001;

unsafe extern "C" {
    pub fn krb5_get_profile(context: krb5_context, profile: *mut profile_t) -> krb5_error_code;
    pub fn profile_release(profile: profile_t);
    pub fn profile_get_values(
        profile: profile_t,
        names: *const *const c_char,
        values: *mut *mut *mut c_char,
    ) -> c_long;
    pub fn profile_free_list(list: *mut *mut c_char);
    pub fn profile_iterator_create(
        profile: profile_t,
        names: *const *const c_char,
        flags: c_int,
        iterator: *mut *mut c_void,
    ) -> c_long;
    pub fn profile_iterator(
        iterator: *mut *mut c_void,
        name: *mut *mut c_char,
        value: *mut *mut c_char,
    ) -> c_long;
    pub fn profile_iterator_free(iterator: *mut *mut c_void);
    pub fn profile_release_string(string: *mut c_char);
}

unsafe extern "C" {
    pub fn krb5_init_context(context: *mut krb5_context) -> krb5_error_code;
    pub fn krb5_get_default_config_files(filenames: *mut *mut *mut c_char) -> krb5_error_code;
    pub fn krb5_free_config_files(filenames: *mut *mut c_char);
    pub fn krb5_set_config_files(context: krb5_context, filenames: *mut *const c_char) -> krb5_error_code;
    pub fn krb5_free_context(context: krb5_context);

    pub fn krb5_get_error_message(ctx: krb5_context, code: krb5_error_code) -> *const c_char;
    pub fn krb5_free_error_message(ctx: krb5_context, msg: *const c_char);

    pub fn krb5_parse_name_flags(
        context: krb5_context,
        name: *const c_char,
        flags: c_int,
        principal_out: *mut krb5_principal,
    ) -> krb5_error_code;
    pub fn krb5_unparse_name(
        context: krb5_context,
        principal: krb5_principal,
        name: *mut *mut c_char,
    ) -> krb5_error_code;
    pub fn krb5_free_principal(context: krb5_context, val: krb5_principal);
    pub fn krb5_free_unparsed_name(context: krb5_context, val: *mut c_char);
    pub fn krb5_principal_compare(
        context: krb5_context,
        princ1: krb5_principal,
        princ2: krb5_principal,
    ) -> krb5_boolean;
    pub fn krb5_is_config_principal(context: krb5_context, principal: krb5_principal) -> krb5_boolean;

    pub fn krb5_kt_resolve(
        context: krb5_context,
        name: *const c_char,
        ktid: *mut krb5_keytab,
    ) -> krb5_error_code;
    pub fn krb5_kt_default(context: krb5_context, id: *mut krb5_keytab) -> krb5_error_code;
    pub fn krb5_kt_get_name(
        context: krb5_context,
        keytab: krb5_keytab,
        name: *mut c_char,
        namelen: c_uint,
    ) -> krb5_error_code;
    pub fn krb5_kt_get_type(context: krb5_context, keytab: krb5_keytab) -> *const c_char;
    pub fn krb5_kt_close(context: krb5_context, keytab: krb5_keytab) -> krb5_error_code;
    pub fn krb5_kt_start_seq_get(
        context: krb5_context,
        keytab: krb5_keytab,
        cursor: *mut krb5_kt_cursor,
    ) -> krb5_error_code;
    pub fn krb5_kt_next_entry(
        context: krb5_context,
        keytab: krb5_keytab,
        entry: *mut krb5_keytab_entry,
        cursor: *mut krb5_kt_cursor,
    ) -> krb5_error_code;
    pub fn krb5_kt_end_seq_get(
        context: krb5_context,
        keytab: krb5_keytab,
        cursor: *mut krb5_kt_cursor,
    ) -> krb5_error_code;
    pub fn krb5_free_keytab_entry_contents(
        context: krb5_context,
        entry: *mut krb5_keytab_entry,
    ) -> krb5_error_code;
    pub fn krb5_kt_add_entry(
        context: krb5_context,
        id: krb5_keytab,
        entry: *mut krb5_keytab_entry,
    ) -> krb5_error_code;
    pub fn krb5_kt_remove_entry(
        context: krb5_context,
        id: krb5_keytab,
        entry: *mut krb5_keytab_entry,
    ) -> krb5_error_code;

    pub fn krb5_c_string_to_key_with_params(
        context: krb5_context,
        enctype: krb5_enctype,
        string: *const krb5_data,
        salt: *const krb5_data,
        params: *const krb5_data,
        key: *mut krb5_keyblock,
    ) -> krb5_error_code;
    pub fn krb5_principal2salt(
        context: krb5_context,
        pr: krb5_principal,
        ret: *mut krb5_data,
    ) -> krb5_error_code;
    pub fn krb5_free_keyblock_contents(context: krb5_context, key: *mut krb5_keyblock);
    pub fn krb5_free_data_contents(context: krb5_context, val: *mut krb5_data);

    pub fn krb5_cc_resolve(
        context: krb5_context,
        name: *const c_char,
        cache: *mut krb5_ccache,
    ) -> krb5_error_code;
    pub fn krb5_cc_default(context: krb5_context, ccache: *mut krb5_ccache) -> krb5_error_code;
    pub fn krb5_cc_get_name(context: krb5_context, cache: krb5_ccache) -> *const c_char;
    pub fn krb5_cc_get_type(context: krb5_context, cache: krb5_ccache) -> *const c_char;
    pub fn krb5_cc_new_unique(
        context: krb5_context,
        type_: *const c_char,
        hint: *const c_char,
        id: *mut krb5_ccache,
    ) -> krb5_error_code;
    pub fn krb5_cc_move(context: krb5_context, src: krb5_ccache, dst: krb5_ccache) -> krb5_error_code;
    pub fn krb5_cc_close(context: krb5_context, cache: krb5_ccache) -> krb5_error_code;
    pub fn krb5_cc_destroy(context: krb5_context, cache: krb5_ccache) -> krb5_error_code;
    pub fn krb5_cc_start_seq_get(
        context: krb5_context,
        cache: krb5_ccache,
        cursor: *mut krb5_cc_cursor,
    ) -> krb5_error_code;
    pub fn krb5_cc_next_cred(
        context: krb5_context,
        cache: krb5_ccache,
        cursor: *mut krb5_cc_cursor,
        creds: *mut krb5_creds,
    ) -> krb5_error_code;
    pub fn krb5_cc_end_seq_get(
        context: krb5_context,
        cache: krb5_ccache,
        cursor: *mut krb5_cc_cursor,
    ) -> krb5_error_code;
    pub fn krb5_free_cred_contents(context: krb5_context, val: *mut krb5_creds);
    pub fn krb5_free_creds(context: krb5_context, val: *mut krb5_creds);

    pub fn krb5_cc_get_principal(
        context: krb5_context,
        cache: krb5_ccache,
        principal: *mut krb5_principal,
    ) -> krb5_error_code;
    pub fn krb5_cc_initialize(
        context: krb5_context,
        cache: krb5_ccache,
        principal: krb5_principal,
    ) -> krb5_error_code;
    pub fn krb5_cc_store_cred(
        context: krb5_context,
        cache: krb5_ccache,
        creds: *mut krb5_creds,
    ) -> krb5_error_code;
    pub fn krb5_get_etype_info(
        context: krb5_context,
        principal: krb5_principal,
        opt: *mut krb5_get_init_creds_opt,
        enctype_out: *mut krb5_enctype,
        salt_out: *mut krb5_data,
        s2kparams_out: *mut krb5_data,
    ) -> krb5_error_code;
    pub fn krb5_get_renewed_creds(
        context: krb5_context,
        creds: *mut krb5_creds,
        client: krb5_principal,
        ccache: krb5_ccache,
        in_tkt_service: *const c_char,
    ) -> krb5_error_code;
    pub fn krb5_get_credentials(
        context: krb5_context,
        options: krb5_flags,
        ccache: krb5_ccache,
        in_creds: *mut krb5_creds,
        out_creds: *mut *mut krb5_creds,
    ) -> krb5_error_code;

    pub fn krb5_get_credentials_for_user(
        context: krb5_context,
        options: krb5_flags,
        ccache: krb5_ccache,
        in_creds: *mut krb5_creds,
        subject_cert: *mut krb5_data,
        out_creds: *mut *mut krb5_creds,
    ) -> krb5_error_code;

    pub fn krb5_get_init_creds_opt_alloc(
        context: krb5_context,
        opt: *mut *mut krb5_get_init_creds_opt,
    ) -> krb5_error_code;
    pub fn krb5_get_init_creds_opt_free(context: krb5_context, opt: *mut krb5_get_init_creds_opt);
    pub fn krb5_get_init_creds_opt_set_out_ccache(
        context: krb5_context,
        opt: *mut krb5_get_init_creds_opt,
        ccache: krb5_ccache,
    ) -> krb5_error_code;
    pub fn krb5_get_init_creds_opt_set_tkt_life(opt: *mut krb5_get_init_creds_opt, tkt_life: krb5_deltat);
    pub fn krb5_get_init_creds_opt_set_forwardable(opt: *mut krb5_get_init_creds_opt, forwardable: c_int);
    pub fn krb5_get_init_creds_opt_set_renew_life(opt: *mut krb5_get_init_creds_opt, renew_life: krb5_deltat);
    pub fn krb5_get_init_creds_opt_set_pa(
        context: krb5_context,
        opt: *mut krb5_get_init_creds_opt,
        attr: *const c_char,
        value: *const c_char,
    ) -> krb5_error_code;
    pub fn krb5_get_init_creds_opt_set_proxiable(opt: *mut krb5_get_init_creds_opt, proxiable: c_int);
    pub fn krb5_get_init_creds_opt_set_canonicalize(opt: *mut krb5_get_init_creds_opt, canonicalize: c_int);
    pub fn krb5_get_init_creds_opt_set_fast_ccache_name(
        context: krb5_context,
        opt: *mut krb5_get_init_creds_opt,
        fast_ccache_name: *const c_char,
    ) -> krb5_error_code;
    pub fn krb5_get_init_creds_opt_set_fast_flags(
        context: krb5_context,
        opt: *mut krb5_get_init_creds_opt,
        flags: krb5_flags,
    ) -> krb5_error_code;
    pub fn krb5_change_password(
        context: krb5_context,
        creds: *mut krb5_creds,
        newpw: *const c_char,
        result_code: *mut c_int,
        result_code_string: *mut krb5_data,
        result_string: *mut krb5_data,
    ) -> krb5_error_code;
    pub fn krb5_set_password_using_ccache(
        context: krb5_context,
        ccache: krb5_ccache,
        newpw: *const c_char,
        change_password_for: krb5_principal,
        result_code: *mut c_int,
        result_code_string: *mut krb5_data,
        result_string: *mut krb5_data,
    ) -> krb5_error_code;
    pub fn krb5_chpw_message(
        context: krb5_context,
        server_string: *const krb5_data,
        message_out: *mut *mut c_char,
    ) -> krb5_error_code;
    pub fn krb5_free_string(context: krb5_context, val: *mut c_char);
    pub fn krb5_get_init_creds_keytab(
        context: krb5_context,
        creds: *mut krb5_creds,
        client: krb5_principal,
        arg_keytab: krb5_keytab,
        start_time: krb5_deltat,
        in_tkt_service: *const c_char,
        k5_gic_options: *mut krb5_get_init_creds_opt,
    ) -> krb5_error_code;
    pub fn krb5_get_init_creds_password(
        context: krb5_context,
        creds: *mut krb5_creds,
        client: krb5_principal,
        password: *const c_char,
        prompter: krb5_prompter_fct,
        data: *mut c_void,
        start_time: krb5_deltat,
        in_tkt_service: *const c_char,
        k5_gic_options: *mut krb5_get_init_creds_opt,
    ) -> krb5_error_code;
}
