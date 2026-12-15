// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! resolv.conf(5).

use std::net::IpAddr;
use std::time::Duration;

use truenas_dns::{ResolvConf, nameservers};

#[test]
fn nameserver_lines() {
    let text = "\
# a comment
search example.test
nameserver 192.0.2.53
options timeout:2
; another comment
nameserver 2001:db8::53
nameserver not-an-address
nameserver   198.51.100.53   # trailing words
";
    assert_eq!(
        nameservers(text),
        [
            "192.0.2.53".parse::<IpAddr>().unwrap(),
            "2001:db8::53".parse().unwrap(),
            "198.51.100.53".parse().unwrap(),
        ]
    );
}

/// resolv.conf(5).
#[test]
fn search_list_and_ndots() {
    let conf = ResolvConf::parse(
        "\
search one.test two.test
domain three.test
options rotate ndots:3 timeout:2
nameserver 192.0.2.53
",
    );
    assert_eq!(conf.search, ["three.test"]);
    assert_eq!(conf.ndots, 3);
    assert_eq!(conf.nameservers, ["192.0.2.53".parse::<IpAddr>().unwrap()]);
    let conf = ResolvConf::parse("domain three.test\nsearch one.test two.test\noptions ndots:40\n");
    assert_eq!(conf.search, ["one.test", "two.test"]);
    assert_eq!(conf.ndots, 15);
    let conf = ResolvConf::parse("options ndots:x\n");
    assert_eq!(conf.ndots, 1);
    assert!(conf.search.is_empty());
}

/// resolv.conf(5).
#[test]
fn the_default_search_list_and_trust_ad() {
    let conf =
        ResolvConf::parse_with_hostname("nameserver 192.0.2.53\noptions trust-ad\n", "nas.example.test");
    assert_eq!(conf.search, ["example.test"]);
    assert!(conf.trust_ad);
    let conf = ResolvConf::parse_with_hostname("search one.test\n", "nas.example.test");
    assert_eq!(conf.search, ["one.test"]);
    assert!(!conf.trust_ad);
    assert!(ResolvConf::parse_with_hostname("", "nas").search.is_empty());
    assert!(
        ResolvConf::parse_with_hostname("domain .\n", "nas.example.test")
            .search
            .is_empty()
    );
}

/// resolv.conf(5).
#[test]
fn names_asked_under_the_search_list() {
    let conf = ResolvConf::parse("search one.test two.test.\noptions ndots:2\n");
    assert_eq!(
        conf.candidates("host"),
        ["host.one.test", "host.two.test", "host"]
    );
    assert_eq!(
        conf.candidates("host.sub"),
        ["host.sub.one.test", "host.sub.two.test", "host.sub"]
    );
    assert_eq!(
        conf.candidates("a.b.c"),
        ["a.b.c", "a.b.c.one.test", "a.b.c.two.test"]
    );
    assert_eq!(conf.candidates("host.sub."), ["host.sub."]);
}

/// resolv.conf(5).
#[test]
fn rotate_timeout_and_attempts() {
    let conf = ResolvConf::parse("options rotate timeout:3 attempts:4\n");
    assert!(conf.rotate);
    assert_eq!(conf.timeout, Some(Duration::from_secs(3)));
    assert_eq!(conf.attempts, Some(4));
    let conf = ResolvConf::parse("options timeout:45 attempts:9\n");
    assert_eq!(conf.timeout, Some(Duration::from_secs(30)));
    assert_eq!(conf.attempts, Some(5));
    let conf = ResolvConf::parse("nameserver 192.0.2.53\noptions attempts:0\n");
    assert!(!conf.rotate);
    assert_eq!(conf.timeout, None);
    assert_eq!(conf.attempts, Some(1));
}
