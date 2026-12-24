// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The helpers of the live suites.

use truenas_testkit::live::{generalized_time, is_run, run_tag};

/// RFC 4517 §3.3.13.
#[test]
fn generalized_times() {
    assert_eq!(generalized_time(0), "19700101000000");
    assert_eq!(generalized_time(951_782_400 + 3_723), "20000229010203");
    assert_eq!(generalized_time(4_102_444_799), "20991231235959");
    assert_eq!(generalized_time(-1), "19691231235959");
}

#[test]
fn runs() {
    assert!(is_run("tnrds-4242", "tnrds-"));
    assert!(!is_run("tnrds-", "tnrds-"));
    assert!(!is_run("tnrds-42a", "tnrds-"));
    assert!(!is_run("other-42", "tnrds-"));
}

/// AGENTS.md, `truenas_testkit`: the run's tag is eight digits that the process makes once, and a sweep's
/// check takes a name that the run gives with it as the run's.
#[test]
fn a_run_tag_is_eight_digits_made_once() {
    let tag = run_tag();
    assert_eq!(tag.len(), 8, "{tag}");
    assert!(tag.bytes().all(|byte| byte.is_ascii_digit()), "{tag}");
    assert_eq!(run_tag(), tag);
    assert!(is_run(&format!("tnrds-{tag}"), "tnrds-"));
}
