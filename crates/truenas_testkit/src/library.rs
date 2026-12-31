// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The shared library that a suite's package builds, and the C programs that a suite runs over it.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};

use tempfile::TempDir;

/// The path of the shared library `file` that the calling suite's package builds. cargo keeps each build of a
/// package in a directory of its own, and this is the library of the newest one that holds it. That is the
/// run's own build unless another toolchain or a run over other packages has built the package since.
pub fn built(file: &str) -> PathBuf {
    let test = env::current_exe().expect("the path of the test");
    let builds = test.ancestors().nth(3).expect("the builds of the package");
    let (_, library) = fs::read_dir(builds)
        .expect("the builds of the package")
        .map(|build| build.expect("a build").path().join("out").join(file))
        .filter_map(|library| Some((library.metadata().ok()?.modified().ok()?, library)))
        .max()
        .expect("a shared library beside the tests");
    library
}

/// A directory that holds the shared library [`built`] as `file` under each of `names`.
pub fn installed(file: &str, names: &[&str]) -> TempDir {
    let built = built(file);
    let dir = tempfile::tempdir().expect("a directory for the library");
    for name in names {
        symlink(&built, dir.path().join(name)).expect("a name for the library");
    }
    dir
}

/// The C program `source`, compiled into the directory that [`installed`] gives and ready to run over the
/// library there. The compiler is the `cc` that rustc links with. It takes `link` behind the source, and
/// every warning is an error.
pub fn compiled(source: &Path, installed: &TempDir, link: &[String]) -> Command {
    let program = installed.path().join("program");
    let status = Command::new("cc")
        .args([
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-g",
            "-pthread",
        ])
        .arg(source)
        .args(link)
        .arg("-o")
        .arg(&program)
        .status()
        .expect("the C compiler that rustc links with");
    assert!(status.success(), "{} does not compile", source.display());
    let mut command = Command::new(program);
    command.env("LD_LIBRARY_PATH", installed.path());
    command
}

/// Run `command`, which must succeed. Where it does not, the panic holds what it wrote to standard error.
pub fn succeeds(command: &mut Command) {
    let ran = command.output().expect("a program that starts");
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{}:\n{said}", ran.status);
}
