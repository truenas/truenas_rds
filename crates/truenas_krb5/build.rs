// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Links the system MIT Kerberos libraries.
//!
//! `libk5crypto` is linked as well, because `krb5_c_string_to_key_with_params` lives there and `libkrb5`
//! only imports it.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-lib=krb5");
    println!("cargo:rustc-link-lib=k5crypto");
}
