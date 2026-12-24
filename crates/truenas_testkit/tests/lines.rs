// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The lines that named checks print, read back from a re-executed run of this suite.

use std::process::Command;

const CHILD: &str = "TRUENAS_TESTKIT_LINES_CHILD";
const OFF: &str = "TRUENAS_TESTKIT_LINES_OFF";
const ON: &str = "TRUENAS_TESTKIT_LINES_ON";

/// The crate doc: `check!`, `ignored!` and `skipped` print each step, suite and test under its name, past
/// libtest's capture, and `skip!` skips a suite unless its gate is `1`.
#[test]
fn lines() {
    if std::env::var_os(CHILD).is_some() {
        assert_eq!(truenas_testkit::check!("adds", || 2 + 2), 4);
        truenas_testkit::ignored!("skipped", "no server here");
        truenas_testkit::ignored!("the whole suite cannot run");
        truenas_testkit::skipped("no loop here");
        truenas_testkit::skip!(OFF, "no tools here");
        assert!(std::panic::catch_unwind(|| truenas_testkit::skip!(ON, "no tools here either")).is_err());
        let failed = std::panic::catch_unwind(|| truenas_testkit::check!("panics", || panic!("on purpose")));
        assert!(failed.is_err());
        return;
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lines", "--test-threads=1"])
        .env(CHILD, "1")
        .env(OFF, "0")
        .env(ON, "1")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("test truenas_testkit"))
        .collect();
    assert_eq!(
        lines,
        [
            "test truenas_testkit::lines::adds ... ok",
            "test truenas_testkit::lines::skipped ... ignored, no server here",
            "test truenas_testkit::lines ... ignored, the whole suite cannot run",
            "test truenas_testkit::lines::lines ... ignored, no loop here",
            "test truenas_testkit::lines ... ignored, no tools here",
            "test truenas_testkit::lines::panics ... FAILED",
        ]
    );
}
