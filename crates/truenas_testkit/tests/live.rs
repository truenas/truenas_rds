// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The helpers of the live suites.

use truenas_testkit::live::{generalized_time, is_run};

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
