// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Named checks for the live suites. A live suite runs its steps one after another in a single test, so
//! libtest names only the suite. [`check!`] runs a step and prints its outcome on a line of its own, as
//! libtest prints a test, and [`ignored!`] prints a step or a suite that did not run, with the reason.
//!
//! The lines go straight to stderr, past libtest's capture, so a log shows them whether or not the test
//! passes. A name is the package, the test target and the step, such as `truenas_ipa::freeipa::enroll`.
//!
//! The crate also holds what the suites share. `event_loop`, under the feature of that name, makes loops for
//! the tests of the clients and turns them until an answer comes. [`xorshift`] makes a corpus from a seed,
//! and [`under_memcheck`] says whether valgrind runs the process. [`kdc`] runs a realm of MIT Kerberos of a
//! test's own, and [`samba`] a Samba AD DC. `live`, under the feature of that name, holds what the live
//! suites share, and [`skip!`] skips a suite that cannot run unless its gate is set.
//!
//! ```
//! let sum = truenas_testkit::check!("adds", || 2 + 2);
//! assert_eq!(sum, 4);
//! ```

#![forbid(unsafe_code)]

#[cfg(feature = "event_loop")]
pub mod event_loop;
pub mod kdc;
#[cfg(feature = "live")]
pub mod live;
pub mod samba;

use std::io::Write;
use std::panic::{self, AssertUnwindSafe};

/// The next value of Marsaglia's xorshift generator of 32 bits, with the shifts 13, 17 and 5, for a corpus
/// that a test makes from a seed.
pub fn xorshift(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

/// Whether the process runs under valgrind, whose preloaded library shows in the process's maps.
pub fn under_memcheck() -> bool {
    std::fs::read_to_string("/proc/self/maps").is_ok_and(|maps| maps.contains("vgpreload"))
}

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

/// Skip the suite with the reason `why`, as [`ignored!`] prints it, unless the environment variable `gate` is
/// `1`, under which the suite fails instead.
#[macro_export]
macro_rules! skip {
    ($gate:expr, $why:expr $(,)?) => {{
        let gate: &str = $gate;
        let why = $why;
        assert!(
            std::env::var_os(gate).is_none_or(|value| value != "1"),
            "{gate} is set and the suite cannot run: {why}"
        );
        $crate::ignored!(why);
    }};
}
