// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The header, which cbindgen writes from the source of the functions and the structures.

use std::path::Path;
use std::{env, fs};

#[test]
fn the_header_is_that_of_the_source() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let config = cbindgen::Config::from_file(root.join("cbindgen.toml")).unwrap();
    let mut written = Vec::new();
    cbindgen::Builder::new()
        .with_config(config)
        .with_src(root.join("src/answer.rs"))
        .with_src(root.join("src/calls.rs"))
        .generate()
        .unwrap()
        .write(&mut written);
    let header = root.join("include/truenas_dsd_client.h");
    if env::var_os("TRUENAS_DSD_WRITE_HEADER").is_some_and(|value| value == "1") {
        fs::write(&header, &written).unwrap();
    }
    assert!(
        fs::read(&header).unwrap() == written,
        "{} is not what cbindgen makes of the source. TRUENAS_DSD_WRITE_HEADER=1 has this test write it",
        header.display()
    );
}
