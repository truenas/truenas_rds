// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The Python package, whose own suite runs over the library and a scripted daemon.

use std::path::Path;
use std::process::Command;

use truenas_testkit::dsd::Daemon;
use truenas_testkit::library::{installed, succeeds};

const REQUIRE: &str = "TRUENAS_DSD_REQUIRE_PYTHON";

#[test]
fn the_package() {
    let recent = Command::new("python3")
        .args(["-c", "import sys; sys.exit(sys.version_info < (3, 13))"])
        .status();
    if !recent.is_ok_and(|status| status.success()) {
        return truenas_testkit::skip!(REQUIRE, "there is no python3 of version 3.13 or later");
    }

    let daemon = Daemon::new([]);
    let installed = installed("libtruenas_dsd_capi.so", &["libtruenas_dsd_client.so.0"]);
    succeeds(
        Command::new("python3")
            .args([
                "-B", "-W", "error", "-m", "unittest", "discover", "-v", "-s", "tests",
            ])
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
            .env("LD_LIBRARY_PATH", installed.path())
            .env("TRUENAS_DSD_SOCKET", daemon.path()),
    );
}
