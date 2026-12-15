// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::ffi;
use crate::util::scrub;

pub(crate) fn borrowed(bytes: &[u8]) -> ffi::gss_buffer_desc {
    ffi::gss_buffer_desc {
        length: bytes.len(),
        value: bytes.as_ptr().cast_mut().cast(),
    }
}

pub(crate) fn channel_bindings(data: &[u8]) -> ffi::gss_channel_bindings_struct {
    let none = || ffi::gss_buffer_desc {
        length: 0,
        value: std::ptr::null_mut(),
    };
    ffi::gss_channel_bindings_struct {
        initiator_addrtype: ffi::GSS_C_AF_UNSPEC,
        initiator_address: none(),
        acceptor_addrtype: ffi::GSS_C_AF_UNSPEC,
        acceptor_address: none(),
        application_data: borrowed(data),
    }
}

pub(crate) struct OwnedBuffer {
    desc: ffi::gss_buffer_desc,
}

impl OwnedBuffer {
    pub(crate) fn empty() -> OwnedBuffer {
        OwnedBuffer {
            desc: ffi::gss_buffer_desc {
                length: 0,
                value: std::ptr::null_mut(),
            },
        }
    }

    pub(crate) fn as_mut_ptr(&mut self) -> ffi::gss_buffer_t {
        &mut self.desc
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        if self.desc.value.is_null() || self.desc.length == 0 {
            return &[];
        }
        // SAFETY: the library filled this descriptor, whose `value` holds
        // `length` readable bytes until the release in drop.
        unsafe { std::slice::from_raw_parts(self.desc.value.cast::<u8>(), self.desc.length) }
    }

    pub(crate) fn to_vec(&self) -> Vec<u8> {
        self.as_slice().to_vec()
    }

    pub(crate) fn to_text(&self) -> String {
        String::from_utf8_lossy(self.as_slice()).into_owned()
    }
}

impl Drop for OwnedBuffer {
    fn drop(&mut self) {
        if self.desc.value.is_null() {
            return;
        }
        // SAFETY: the descriptor was filled by a successful library call
        // with `length` writable bytes, which are burned and then released
        // exactly once with the paired call.
        unsafe {
            scrub(self.desc.value.cast::<u8>(), self.desc.length);
            let mut minor: ffi::OM_uint32 = 0;
            ffi::gss_release_buffer(&mut minor, &mut self.desc);
        }
    }
}
