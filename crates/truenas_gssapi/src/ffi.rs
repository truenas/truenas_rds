// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(non_camel_case_types)]
#![allow(unsafe_code)]

use std::os::raw::{c_char, c_int, c_uint, c_void};

pub type OM_uint32 = u32;
pub type gss_cred_usage_t = c_int;
pub type gss_qop_t = OM_uint32;

pub enum gss_name_struct {}
pub type gss_name_t = *mut gss_name_struct;
pub enum gss_cred_id_struct {}
pub type gss_cred_id_t = *mut gss_cred_id_struct;
pub enum gss_ctx_id_struct {}
pub type gss_ctx_id_t = *mut gss_ctx_id_struct;

#[repr(C)]
pub struct gss_buffer_desc {
    pub length: usize,
    pub value: *mut c_void,
}
pub type gss_buffer_t = *mut gss_buffer_desc;

#[repr(C)]
pub struct gss_channel_bindings_struct {
    pub initiator_addrtype: OM_uint32,
    pub initiator_address: gss_buffer_desc,
    pub acceptor_addrtype: OM_uint32,
    pub acceptor_address: gss_buffer_desc,
    pub application_data: gss_buffer_desc,
}
pub type gss_channel_bindings_t = *mut gss_channel_bindings_struct;

pub const GSS_C_AF_UNSPEC: OM_uint32 = 0;

#[repr(C)]
pub struct gss_OID_desc {
    pub length: OM_uint32,
    pub elements: *mut c_void,
}
pub type gss_OID = *mut gss_OID_desc;

#[repr(C)]
pub struct gss_OID_set_desc {
    pub count: usize,
    pub elements: gss_OID,
}
pub type gss_OID_set = *mut gss_OID_set_desc;

#[repr(C)]
pub struct gss_key_value_element_desc {
    pub key: *const c_char,
    pub value: *const c_char,
}

#[repr(C)]
pub struct gss_key_value_set_desc {
    pub count: OM_uint32,
    pub elements: *mut gss_key_value_element_desc,
}

#[repr(C)]
pub struct gss_iov_buffer_desc {
    pub type_: OM_uint32,
    pub buffer: gss_buffer_desc,
}

pub const GSS_IOV_BUFFER_TYPE_DATA: OM_uint32 = 1;
pub const GSS_IOV_BUFFER_TYPE_HEADER: OM_uint32 = 2;
pub const GSS_IOV_BUFFER_TYPE_TRAILER: OM_uint32 = 7;
pub const GSS_IOV_BUFFER_TYPE_PADDING: OM_uint32 = 9;
pub const GSS_IOV_BUFFER_TYPE_STREAM: OM_uint32 = 10;
pub const GSS_IOV_BUFFER_TYPE_MIC_TOKEN: OM_uint32 = 12;
pub const GSS_IOV_BUFFER_FLAG_ALLOCATED: OM_uint32 = 0x0002_0000;

pub const GSS_S_COMPLETE: OM_uint32 = 0;
pub const GSS_C_CALLING_ERROR_OFFSET: u32 = 24;
pub const GSS_C_ROUTINE_ERROR_OFFSET: u32 = 16;
pub const GSS_C_CALLING_ERROR_MASK: OM_uint32 = 0o377;
pub const GSS_C_ROUTINE_ERROR_MASK: OM_uint32 = 0o377;
pub const GSS_C_SUPPLEMENTARY_MASK: OM_uint32 = 0o177777;
pub const GSS_S_CONTINUE_NEEDED: OM_uint32 = 1;
pub const GSS_S_DUPLICATE_TOKEN: OM_uint32 = 1 << 1;
pub const GSS_S_OLD_TOKEN: OM_uint32 = 1 << 2;
pub const GSS_S_UNSEQ_TOKEN: OM_uint32 = 1 << 3;
pub const GSS_S_GAP_TOKEN: OM_uint32 = 1 << 4;

pub const GSS_C_DELEG_FLAG: OM_uint32 = 1;
pub const GSS_C_MUTUAL_FLAG: OM_uint32 = 2;
pub const GSS_C_REPLAY_FLAG: OM_uint32 = 4;
pub const GSS_C_SEQUENCE_FLAG: OM_uint32 = 8;
pub const GSS_C_CONF_FLAG: OM_uint32 = 16;
pub const GSS_C_INTEG_FLAG: OM_uint32 = 32;
pub const GSS_C_ANON_FLAG: OM_uint32 = 64;
pub const GSS_C_PROT_READY_FLAG: OM_uint32 = 128;
pub const GSS_C_TRANS_FLAG: OM_uint32 = 256;
pub const GSS_C_CHANNEL_BOUND_FLAG: OM_uint32 = 2048;

pub const GSS_C_INITIATE: gss_cred_usage_t = 1;
pub const GSS_C_ACCEPT: gss_cred_usage_t = 2;
pub const GSS_C_INDEFINITE: OM_uint32 = 0xffff_ffff;
pub const GSS_C_GSS_CODE: c_int = 1;
pub const GSS_C_MECH_CODE: c_int = 2;
pub const GSS_C_QOP_DEFAULT: gss_qop_t = 0;

unsafe extern "C" {
    pub fn gss_release_buffer(minor_status: *mut OM_uint32, buffer: gss_buffer_t) -> OM_uint32;

    pub fn gss_display_status(
        minor_status: *mut OM_uint32,
        status_value: OM_uint32,
        status_type: c_int,
        mech_type: gss_OID,
        message_context: *mut OM_uint32,
        status_string: gss_buffer_t,
    ) -> OM_uint32;

    pub fn gss_import_name(
        minor_status: *mut OM_uint32,
        input_name_buffer: gss_buffer_t,
        input_name_type: gss_OID,
        output_name: *mut gss_name_t,
    ) -> OM_uint32;
    pub fn gss_display_name(
        minor_status: *mut OM_uint32,
        input_name: gss_name_t,
        output_name_buffer: gss_buffer_t,
        output_name_type: *mut gss_OID,
    ) -> OM_uint32;
    pub fn gss_export_name(
        minor_status: *mut OM_uint32,
        input_name: gss_name_t,
        exported_name: gss_buffer_t,
    ) -> OM_uint32;
    pub fn gss_canonicalize_name(
        minor_status: *mut OM_uint32,
        input_name: gss_name_t,
        mech_type: gss_OID,
        output_name: *mut gss_name_t,
    ) -> OM_uint32;
    pub fn gss_compare_name(
        minor_status: *mut OM_uint32,
        name1: gss_name_t,
        name2: gss_name_t,
        name_equal: *mut c_int,
    ) -> OM_uint32;
    pub fn gss_release_name(minor_status: *mut OM_uint32, input_name: *mut gss_name_t) -> OM_uint32;

    pub fn gss_get_name_attribute(
        minor: *mut OM_uint32,
        name: gss_name_t,
        attr: gss_buffer_t,
        authenticated: *mut c_int,
        complete: *mut c_int,
        value: gss_buffer_t,
        display_value: gss_buffer_t,
        more: *mut c_int,
    ) -> OM_uint32;

    pub fn gss_localname(
        minor: *mut OM_uint32,
        name: gss_name_t,
        mech_type: gss_OID,
        localname: gss_buffer_t,
    ) -> OM_uint32;

    pub fn gss_acquire_cred(
        minor_status: *mut OM_uint32,
        desired_name: gss_name_t,
        time_req: OM_uint32,
        desired_mechs: gss_OID_set,
        cred_usage: gss_cred_usage_t,
        output_cred_handle: *mut gss_cred_id_t,
        actual_mechs: *mut gss_OID_set,
        time_rec: *mut OM_uint32,
    ) -> OM_uint32;
    pub fn gss_acquire_cred_from(
        minor_status: *mut OM_uint32,
        desired_name: gss_name_t,
        time_req: OM_uint32,
        desired_mechs: gss_OID_set,
        cred_usage: gss_cred_usage_t,
        cred_store: *const gss_key_value_set_desc,
        output_cred_handle: *mut gss_cred_id_t,
        actual_mechs: *mut gss_OID_set,
        time_rec: *mut OM_uint32,
    ) -> OM_uint32;
    pub fn gss_acquire_cred_impersonate_name(
        minor_status: *mut OM_uint32,
        impersonator_cred_handle: gss_cred_id_t,
        desired_name: gss_name_t,
        time_req: OM_uint32,
        desired_mechs: gss_OID_set,
        cred_usage: gss_cred_usage_t,
        output_cred_handle: *mut gss_cred_id_t,
        actual_mechs: *mut gss_OID_set,
        time_rec: *mut OM_uint32,
    ) -> OM_uint32;
    pub fn gss_release_cred(minor_status: *mut OM_uint32, cred_handle: *mut gss_cred_id_t) -> OM_uint32;
    pub fn gss_set_neg_mechs(
        minor_status: *mut OM_uint32,
        cred_handle: gss_cred_id_t,
        mech_set: gss_OID_set,
    ) -> OM_uint32;
    pub fn gss_set_cred_option(
        minor_status: *mut OM_uint32,
        cred_handle: *mut gss_cred_id_t,
        desired_object: gss_OID,
        value: gss_buffer_t,
    ) -> OM_uint32;

    pub fn gss_init_sec_context(
        minor_status: *mut OM_uint32,
        claimant_cred_handle: gss_cred_id_t,
        context_handle: *mut gss_ctx_id_t,
        target_name: gss_name_t,
        mech_type: gss_OID,
        req_flags: OM_uint32,
        time_req: OM_uint32,
        input_chan_bindings: gss_channel_bindings_t,
        input_token: gss_buffer_t,
        actual_mech_type: *mut gss_OID,
        output_token: gss_buffer_t,
        ret_flags: *mut OM_uint32,
        time_rec: *mut OM_uint32,
    ) -> OM_uint32;
    pub fn gss_accept_sec_context(
        minor_status: *mut OM_uint32,
        context_handle: *mut gss_ctx_id_t,
        acceptor_cred_handle: gss_cred_id_t,
        input_token_buffer: gss_buffer_t,
        input_chan_bindings: gss_channel_bindings_t,
        src_name: *mut gss_name_t,
        mech_type: *mut gss_OID,
        output_token: gss_buffer_t,
        ret_flags: *mut OM_uint32,
        time_rec: *mut OM_uint32,
        delegated_cred_handle: *mut gss_cred_id_t,
    ) -> OM_uint32;
    pub fn gss_delete_sec_context(
        minor_status: *mut OM_uint32,
        context_handle: *mut gss_ctx_id_t,
        output_token: gss_buffer_t,
    ) -> OM_uint32;
    pub fn gss_context_time(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        time_rec: *mut OM_uint32,
    ) -> OM_uint32;
    pub fn gss_get_mic(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        qop_req: gss_qop_t,
        message_buffer: gss_buffer_t,
        message_token: gss_buffer_t,
    ) -> OM_uint32;
    pub fn gss_verify_mic(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        message_buffer: gss_buffer_t,
        message_token: gss_buffer_t,
        qop_state: *mut gss_qop_t,
    ) -> OM_uint32;
    pub fn gss_wrap(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        conf_req_flag: c_int,
        qop_req: gss_qop_t,
        input_message_buffer: gss_buffer_t,
        conf_state: *mut c_int,
        output_message_buffer: gss_buffer_t,
    ) -> OM_uint32;
    pub fn gss_unwrap(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        input_message_buffer: gss_buffer_t,
        output_message_buffer: gss_buffer_t,
        conf_state: *mut c_int,
        qop_state: *mut gss_qop_t,
    ) -> OM_uint32;
    pub fn gss_wrap_size_limit(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        conf_req_flag: c_int,
        qop_req: gss_qop_t,
        req_output_size: OM_uint32,
        max_input_size: *mut OM_uint32,
    ) -> OM_uint32;
    pub fn gss_wrap_iov_length(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        conf_req_flag: c_int,
        qop_req: gss_qop_t,
        conf_state: *mut c_int,
        iov: *mut gss_iov_buffer_desc,
        iov_count: c_int,
    ) -> OM_uint32;
    pub fn gss_wrap_iov(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        conf_req_flag: c_int,
        qop_req: gss_qop_t,
        conf_state: *mut c_int,
        iov: *mut gss_iov_buffer_desc,
        iov_count: c_int,
    ) -> OM_uint32;
    pub fn gss_unwrap_iov(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        conf_state: *mut c_int,
        qop_state: *mut gss_qop_t,
        iov: *mut gss_iov_buffer_desc,
        iov_count: c_int,
    ) -> OM_uint32;
    pub fn gss_get_mic_iov_length(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        qop_req: gss_qop_t,
        iov: *mut gss_iov_buffer_desc,
        iov_count: c_int,
    ) -> OM_uint32;
    pub fn gss_get_mic_iov(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        qop_req: gss_qop_t,
        iov: *mut gss_iov_buffer_desc,
        iov_count: c_int,
    ) -> OM_uint32;
    pub fn gss_release_iov_buffer(
        minor_status: *mut OM_uint32,
        iov: *mut gss_iov_buffer_desc,
        iov_count: c_int,
    ) -> OM_uint32;
}

pub type krb5_error_code = i32;
pub type krb5_timestamp = i32;
pub enum krb5_context_struct {}
pub type krb5_context = *mut krb5_context_struct;
pub enum krb5_principal_struct {}
pub type krb5_principal = *mut krb5_principal_struct;
pub enum krb5_keytab_struct {}
pub type krb5_keytab = *mut krb5_keytab_struct;
pub type krb5_kt_cursor = *mut c_void;
pub type krb5_boolean = c_uint;

#[repr(C)]
pub struct krb5_keyblock {
    pub magic: krb5_error_code,
    pub enctype: i32,
    pub length: c_uint,
    pub contents: *mut u8,
}

#[repr(C)]
pub struct krb5_keytab_entry {
    pub magic: krb5_error_code,
    pub principal: krb5_principal,
    pub timestamp: krb5_timestamp,
    pub vno: c_uint,
    pub key: krb5_keyblock,
}

#[repr(C)]
pub struct krb5_data {
    pub magic: krb5_error_code,
    pub length: c_uint,
    pub data: *mut c_char,
}

#[repr(C)]
pub struct krb5_checksum {
    pub magic: krb5_error_code,
    pub checksum_type: i32,
    pub length: c_uint,
    pub contents: *mut u8,
}

pub const KRB5_KT_END: krb5_error_code = -1_765_328_202;
pub const KRB5_KEYUSAGE_APP_DATA_CKSUM: i32 = 17;
pub const KRB5_PRINCIPAL_UNPARSE_NO_REALM: c_int = 0x2;
pub const KRB5_PRINCIPAL_UNPARSE_DISPLAY: c_int = 0x4;

pub enum profile_struct {}
pub type profile_t = *mut profile_struct;

#[repr(C)]
pub struct res_state {
    pub retrans: c_int,
    pub retry: c_int,
    pub options: std::os::raw::c_ulong,
    pub nscount: c_int,
    pub nsaddr_list: [[u32; 4]; 3],
    pub id: std::os::raw::c_ushort,
    pub dnsrch: [*mut c_char; 7],
    pub rest: [u64; 64],
}

const _: () = assert!(std::mem::size_of::<res_state>() >= 568);

unsafe extern "C" {
    pub fn krb5_get_profile(context: krb5_context, profile: *mut profile_t) -> krb5_error_code;
    pub fn profile_get_string(
        profile: profile_t,
        name: *const c_char,
        subname: *const c_char,
        subsubname: *const c_char,
        def_val: *const c_char,
        ret_string: *mut *mut c_char,
    ) -> std::os::raw::c_long;
    pub fn profile_release_string(string: *mut c_char);
    pub fn profile_release(profile: profile_t);
    #[link_name = "__res_ninit"]
    pub fn res_ninit(state: *mut res_state) -> c_int;
    #[link_name = "__res_nclose"]
    pub fn res_nclose(state: *mut res_state);
}

unsafe extern "C" {
    pub fn gsskrb5_extract_authtime_from_sec_context(
        minor_status: *mut OM_uint32,
        context_handle: gss_ctx_id_t,
        authtime: *mut krb5_timestamp,
    ) -> OM_uint32;

    pub fn krb5_init_context(context: *mut krb5_context) -> krb5_error_code;
    pub fn krb5_free_context(context: krb5_context);
    pub fn krb5_parse_name(
        context: krb5_context,
        name: *const c_char,
        principal: *mut krb5_principal,
    ) -> krb5_error_code;
    pub fn krb5_free_principal(context: krb5_context, principal: krb5_principal);
    pub fn krb5_unparse_name_flags(
        context: krb5_context,
        principal: krb5_principal,
        flags: c_int,
        name: *mut *mut c_char,
    ) -> krb5_error_code;
    pub fn krb5_free_unparsed_name(context: krb5_context, name: *mut c_char);
    pub fn krb5_get_host_realm(
        context: krb5_context,
        host: *const c_char,
        realms: *mut *mut *mut c_char,
    ) -> krb5_error_code;
    pub fn krb5_free_host_realm(context: krb5_context, realms: *const *mut c_char) -> krb5_error_code;
    pub fn krb5_kt_default(context: krb5_context, keytab: *mut krb5_keytab) -> krb5_error_code;
    pub fn krb5_kt_resolve(
        context: krb5_context,
        name: *const c_char,
        keytab: *mut krb5_keytab,
    ) -> krb5_error_code;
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
    pub fn krb5_c_verify_checksum(
        context: krb5_context,
        key: *const krb5_keyblock,
        usage: i32,
        data: *const krb5_data,
        cksum: *const krb5_checksum,
        valid: *mut krb5_boolean,
    ) -> krb5_error_code;
}

#[allow(dead_code)]
unsafe extern "C" {
    pub static gss_mech_krb5: gss_OID;
    pub static GSS_C_NT_HOSTBASED_SERVICE: gss_OID;
    pub static GSS_C_NT_USER_NAME: gss_OID;
    pub static GSS_C_NT_EXPORT_NAME: gss_OID;
    pub static GSS_KRB5_NT_PRINCIPAL_NAME: gss_OID;
}

unsafe extern "C" {
    pub static GSS_KRB5_CRED_NO_CI_FLAGS_X: gss_OID;
}
