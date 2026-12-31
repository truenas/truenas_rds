// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Every function of the library, called from C through its header. Each test compiles `calls.c`, links it
//! with the library and runs the case of the test's name against a scripted daemon.

use std::path::Path;

use truenas_testkit::dsd::Daemon;
use truenas_testkit::library::{compiled, installed, succeeds};

fn run(case: &str) {
    let names = ["libtruenas_dsd_client.so.0", "libtruenas_dsd_client.so"];
    let installed = installed("libtruenas_dsd_capi.so", &names);
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let link = [
        format!("-I{}", root.join("include").display()),
        format!("-L{}", installed.path().display()),
        "-ltruenas_dsd_client".to_owned(),
    ];
    let daemon = Daemon::new([]);
    let mut program = compiled(&root.join("tests/calls.c"), &installed, &link);
    succeeds(program.arg(daemon.path()).arg(case));
}

macro_rules! cases {
    ($($case:ident)*) => {
        $(
            #[test]
            fn $case() {
                run(stringify!($case));
            }
        )*
    };
}

cases! {
    users
    groups
    domains
    pages
    failures
    arguments
    lifetimes
    a_child
    gids
    a_cancelled_thread
    a_closed_standard_input
}
