// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Named checks for the live suites. A live suite runs its steps one after another in a single test, so
//! libtest names only the suite. [`check!`] runs a step and prints its outcome on a line of its own, as libtest
//! prints a test, and [`ignored!`] prints a step or a suite that did not run, with the reason.
//!
//! The lines go straight to stderr, past libtest's capture, so a log shows them whether or not the test passes.
//! A name is the package, the test target and the step, such as `truenas_ipa::freeipa::enroll`.
//!
//! ```
//! let sum = truenas_testkit::check!("adds", || 2 + 2);
//! assert_eq!(sum, 4);
//! ```

#![forbid(unsafe_code)]

use std::io::Write;
use std::panic::{self, AssertUnwindSafe};

/// Print `test <name> ... <outcome>`, as libtest prints a test's outcome.
pub fn line(name: &str, outcome: &str) {
    let _ = writeln!(std::io::stderr().lock(), "test {name} ... {outcome}");
}

/// Run `body` as the check `name` and give back what it returned, after printing `ok`. A panic in `body` is
/// printed as `FAILED` and then resumed, so the test fails as it would without the check.
pub fn run<T>(name: &str, body: impl FnOnce() -> T) -> T {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => {
            line(name, "ok");
            value
        }
        Err(payload) => {
            line(name, "FAILED");
            panic::resume_unwind(payload)
        }
    }
}

/// Run `$body` as the step `$step` of the calling suite, named for the suite's package and test target.
#[macro_export]
macro_rules! check {
    ($step:expr, $body:expr) => {
        $crate::run(
            &format!(
                "{}::{}::{}",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_CRATE_NAME"),
                $step
            ),
            $body,
        )
    };
}

/// Print the step `$step` of the calling suite as ignored, with `$reason`. Without a step, the whole suite is
/// printed as ignored.
#[macro_export]
macro_rules! ignored {
    ($step:expr, $reason:expr) => {
        $crate::line(
            &format!(
                "{}::{}::{}",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_CRATE_NAME"),
                $step
            ),
            &format!("ignored, {}", $reason),
        )
    };
    ($reason:expr) => {
        $crate::line(
            &format!("{}::{}", env!("CARGO_PKG_NAME"), env!("CARGO_CRATE_NAME")),
            &format!("ignored, {}", $reason),
        )
    };
}
