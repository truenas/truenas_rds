// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Names the shared library as it is installed, `libnss_truenas_dsd.so.2`, which is what glibc loads for the
//! service `truenas_dsd`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libnss_truenas_dsd.so.2");
}
