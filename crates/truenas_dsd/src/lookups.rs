// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(unsafe_code)]

use std::ffi::{CStr, c_char, c_int};

const DATABASES: [&CStr; 3] = [c"passwd", c"group", c"initgroups"];
const SERVICES: &CStr = c"files";

unsafe extern "C" {
    fn __nss_configure_lookup(dbname: *const c_char, string: *const c_char) -> c_int;
}

pub(crate) fn keep_to_files() -> bool {
    DATABASES.iter().all(|database| {
        // SAFETY: both texts end in a NUL, and glibc keeps neither. The daemon calls this before it starts a
        // thread, so no lookup of the process reads what the call replaces.
        unsafe { __nss_configure_lookup(database.as_ptr(), SERVICES.as_ptr()) == 0 }
    })
}
