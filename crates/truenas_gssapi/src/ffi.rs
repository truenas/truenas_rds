// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(non_camel_case_types)]
#![allow(unsafe_code)]

use std::os::raw::{c_char, c_int, c_void};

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
    pub fn gss_release_cred(minor_status: *mut OM_uint32, cred_handle: *mut gss_cred_id_t) -> OM_uint32;
    pub fn gss_set_neg_mechs(
        minor_status: *mut OM_uint32,
        cred_handle: gss_cred_id_t,
        mech_set: gss_OID_set,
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

#[allow(dead_code)]
unsafe extern "C" {
    pub static gss_mech_krb5: gss_OID;
    pub static GSS_C_NT_HOSTBASED_SERVICE: gss_OID;
    pub static GSS_C_NT_USER_NAME: gss_OID;
    pub static GSS_C_NT_EXPORT_NAME: gss_OID;
    pub static GSS_KRB5_NT_PRINCIPAL_NAME: gss_OID;
}
