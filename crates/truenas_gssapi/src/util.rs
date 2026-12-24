// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use crate::error::{Error, Result};
use crate::ffi;
use std::ffi::CString;
use std::sync::atomic::{Ordering, compiler_fence};

pub(crate) unsafe fn scrub(p: *mut u8, len: usize) {
    for i in 0..len {
        // SAFETY: `i < len`, within the range the caller vouches for.
        unsafe { p.add(i).write_volatile(0) };
    }
    compiler_fence(Ordering::SeqCst);
}

pub(crate) fn burn(bytes: &mut [u8]) {
    // SAFETY: the whole of a live slice that the caller holds exclusively.
    unsafe { scrub(bytes.as_mut_ptr(), bytes.len()) };
}

pub(crate) fn cstring(s: &str, what: &str) -> Result<CString> {
    CString::new(s).map_err(|_| {
        Error::synthetic(
            1 << ffi::GSS_C_CALLING_ERROR_OFFSET,
            format!("interior NUL in {what}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::scrub;

    #[test]
    fn scrub_zeroes_its_range_alone() {
        let mut bytes = *b"secret!!";
        // SAFETY: the first six bytes of a live array.
        unsafe { scrub(bytes.as_mut_ptr(), 6) };
        assert_eq!(&bytes, b"\0\0\0\0\0\0!!");
    }
}
