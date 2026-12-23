// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! Links the system GSSAPI mechanism glue (`libgssapi_krb5`), the Kerberos library (`libkrb5`) whose key
//! tables and names the acceptor reads, and its crypto library (`libk5crypto`), whose checksum verifies a
//! PAC.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-link-lib=gssapi_krb5");
    println!("cargo:rustc-link-lib=krb5");
    println!("cargo:rustc-link-lib=k5crypto");
}
