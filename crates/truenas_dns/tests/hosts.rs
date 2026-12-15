// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! hosts(5).

use std::net::IpAddr;

use truenas_dns::Hosts;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

/// hosts(5).
#[test]
fn names_and_aliases() {
    let hosts = Hosts::parse(
        "\
# The loopback addresses.
127.0.0.1\tlocalhost
::1     localhost ip6-localhost ip6-loopback

192.0.2.10  nas.example.test   nas    # the NAS itself
# 192.0.2.99  commented.example.test
192.0.2.20  dc1.example.test dc1#not-a-name
",
    );
    assert_eq!(hosts.addresses("localhost"), [ip("127.0.0.1"), ip("::1")]);
    assert_eq!(hosts.addresses("ip6-loopback"), [ip("::1")]);
    assert_eq!(hosts.addresses("nas.example.test"), [ip("192.0.2.10")]);
    assert_eq!(hosts.addresses("nas"), [ip("192.0.2.10")]);
    assert_eq!(hosts.addresses("dc1"), [ip("192.0.2.20")]);
    for absent in [
        "the",
        "itself",
        "commented.example.test",
        "not-a-name",
        "dc1#not-a-name",
    ] {
        assert!(hosts.addresses(absent).is_empty(), "{absent}");
    }
}

#[test]
fn a_name_on_several_lines() {
    let hosts = Hosts::parse(
        "\
192.0.2.1    multi.example.test
2001:db8::1  multi.example.test
192.0.2.1    other.example.test multi.example.test
192.0.2.2    MULTI.example.test
",
    );
    assert_eq!(
        hosts.addresses("multi.example.test"),
        [ip("192.0.2.1"), ip("2001:db8::1"), ip("192.0.2.2")]
    );
}

#[test]
fn names_match_without_case_or_a_trailing_dot() {
    let hosts = Hosts::parse("192.0.2.10 nas.example.test\n192.0.2.11 Dotted.Example.Test.\n");
    assert_eq!(hosts.addresses("NAS.Example.TEST."), [ip("192.0.2.10")]);
    assert_eq!(hosts.addresses("dotted.example.test"), [ip("192.0.2.11")]);
}

#[test]
fn a_line_without_an_address_is_passed_over() {
    let hosts = Hosts::parse("nas.example.test 192.0.2.10\n192.0.2.300 bad.example.test\n192.0.2.30\n");
    assert!(hosts.addresses("nas.example.test").is_empty());
    assert!(hosts.addresses("192.0.2.10").is_empty());
    assert!(hosts.addresses("bad.example.test").is_empty());
}
