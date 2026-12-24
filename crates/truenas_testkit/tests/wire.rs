// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The bytes that suites write out by hand, in hexadecimal and as the labels of a DNS name.

use truenas_testkit::{dns_name, hex};

/// RFC 1035 §3.1 and §4.1.4, whose example writes F.ISI.ARPA as its three labels and the root.
#[test]
fn rfc1035_3_1_domain_names() {
    assert_eq!(dns_name("F.ISI.ARPA"), b"\x01F\x03ISI\x04ARPA\x00");
    assert_eq!(dns_name("F.ISI.ARPA."), b"\x01F\x03ISI\x04ARPA\x00");
    assert_eq!(dns_name(""), [0]);
}

/// The crate's `hex`: pairs of hexadecimal digits, with whitespace between pairs or none.
#[test]
fn hexadecimal() {
    assert_eq!(hex("30 0c 02 01"), [0x30, 0x0c, 0x02, 0x01]);
    assert_eq!(hex("300c\n    0201"), [0x30, 0x0c, 0x02, 0x01]);
    assert_eq!(hex("FF"), [0xff]);
    assert!(std::panic::catch_unwind(|| hex("3")).is_err());
}
