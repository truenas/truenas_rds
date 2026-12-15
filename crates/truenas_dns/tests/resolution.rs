// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A lookup over the names that it asks in turn and the answer after a reply's aliases, without I/O.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use truenas_dns::message::{CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_SRV};
use truenas_dns::{
    Data, Dnssec, Error, MAX_CHAIN, Next, Question, Record, Reply, Resolution, Response, Security, Srv,
    dnssec,
};

const NAMESERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)), 53);

fn record(name: &str, ttl: u32, data: Data) -> Record {
    Record {
        name: name.into(),
        class: CLASS_IN,
        ttl,
        data,
    }
}

fn a(name: &str, ttl: u32, last: u8) -> Record {
    record(name, ttl, Data::A(Ipv4Addr::new(192, 0, 2, last)))
}

fn alias(name: &str, ttl: u32, target: &str) -> Record {
    record(name, ttl, Data::Cname(target.into()))
}

fn reply(name: &str, qtype: u16, rcode: u8, answers: Vec<Record>, additional: Vec<Record>) -> Reply {
    Reply {
        server: NAMESERVER,
        tcp: false,
        response: Response {
            id: 1,
            truncated: false,
            opcode: 0,
            authentic_data: false,
            checking_disabled: false,
            rcode,
            question: Some(Question {
                name: name.into(),
                qtype,
                qclass: CLASS_IN,
            }),
            answers,
            additional,
        },
    }
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn asked(next: Next) -> String {
    match next {
        Next::Ask(name) => name,
        Next::Done(outcome) => panic!("the lookup ended: {outcome:?}"),
    }
}

fn done(next: Next) -> truenas_dns::Result<truenas_dns::Answer> {
    match next {
        Next::Ask(name) => panic!("the lookup asks {name}"),
        Next::Done(outcome) => outcome,
    }
}

#[test]
fn names_are_asked_in_turn_until_one_exists() {
    let mut lookup = Resolution::new(
        names(&["host.one.test", "host.two.test", "host"]),
        TYPE_A,
        Dnssec::default(),
    );
    assert_eq!(asked(lookup.start()), "host.one.test");
    let missing = reply("host.one.test", TYPE_A, RCODE_NXDOMAIN, Vec::new(), Vec::new());
    assert_eq!(asked(lookup.next(Ok(missing))), "host.two.test");
    let found = reply(
        "host.two.test",
        TYPE_A,
        RCODE_NOERROR,
        vec![a("host.two.test", 60, 7)],
        Vec::new(),
    );
    let answer = done(lookup.next(Ok(found))).unwrap();
    assert_eq!(answer.qname, "host.two.test");
    assert_eq!(answer.canonical_name, "host.two.test");
    assert_eq!(answer.records, [a("host.two.test", 60, 7)]);
    assert_eq!(answer.nameserver, NAMESERVER);
}

#[test]
fn a_lookup_of_names_that_do_not_exist() {
    let mut lookup = Resolution::new(names(&["a.test", "b.test"]), TYPE_A, Dnssec::default());
    assert_eq!(asked(lookup.start()), "a.test");
    let missing = |name: &str| reply(name, TYPE_A, RCODE_NXDOMAIN, Vec::new(), Vec::new());
    assert_eq!(asked(lookup.next(Ok(missing("a.test")))), "b.test");
    match done(lookup.next(Ok(missing("b.test")))) {
        Err(Error::NxDomain { qnames }) => assert_eq!(qnames, ["a.test", "b.test"]),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_name_without_records_ends_the_lookup() {
    let mut lookup = Resolution::new(
        names(&["host.one.test", "host.two.test"]),
        TYPE_A,
        Dnssec::default(),
    );
    lookup.start();
    let empty = reply("host.one.test", TYPE_A, RCODE_NOERROR, Vec::new(), Vec::new());
    match done(lookup.next(Ok(empty))) {
        Err(Error::NoAnswer { qname }) => assert_eq!(qname, "host.one.test"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_failure_ends_the_lookup() {
    let mut lookup = Resolution::new(
        names(&["host.one.test", "host.two.test"]),
        TYPE_A,
        Dnssec::default(),
    );
    lookup.start();
    let next = lookup.next(Err(Error::Timeout { errors: Vec::new() }));
    assert!(matches!(done(next), Err(Error::Timeout { .. })));
}

/// RFC 1034 §3.6.2.
#[test]
fn aliases_lead_to_the_records() {
    let answers = vec![
        alias("www.example.test", 300, "web.example.test"),
        a("other.example.test", 5, 9),
        alias("web.example.test", 30, "host.example.test"),
        a("host.example.test", 600, 7),
        a("host.example.test", 900, 8),
    ];
    let mut lookup = Resolution::new(names(&["www.example.test"]), TYPE_A, Dnssec::default());
    lookup.start();
    let answer = done(lookup.next(Ok(reply(
        "www.example.test",
        TYPE_A,
        RCODE_NOERROR,
        answers,
        Vec::new(),
    ))))
    .unwrap();
    assert_eq!(answer.qname, "www.example.test");
    assert_eq!(answer.canonical_name, "host.example.test");
    assert_eq!(
        answer.records,
        [a("host.example.test", 600, 7), a("host.example.test", 900, 8)]
    );
    assert_eq!(answer.ttl, 30);
}

#[test]
fn a_chain_of_too_many_aliases_is_refused() {
    let chain = |aliases: usize| {
        let mut answers: Vec<Record> = (0..aliases)
            .map(|n| alias(&format!("n{n}.test"), 60, &format!("n{}.test", n + 1)))
            .collect();
        answers.push(a(&format!("n{aliases}.test"), 60, 1));
        let mut lookup = Resolution::new(names(&["n0.test"]), TYPE_A, Dnssec::default());
        lookup.start();
        done(lookup.next(Ok(reply("n0.test", TYPE_A, RCODE_NOERROR, answers, Vec::new()))))
    };
    assert_eq!(
        chain(MAX_CHAIN - 1).unwrap().canonical_name,
        format!("n{}.test", MAX_CHAIN - 1)
    );
    assert!(matches!(chain(MAX_CHAIN), Err(Error::Malformed(_))));
    let looped = vec![alias("a.test", 60, "b.test"), alias("b.test", 60, "a.test")];
    let mut lookup = Resolution::new(names(&["a.test"]), TYPE_A, Dnssec::default());
    lookup.start();
    let next = lookup.next(Ok(reply("a.test", TYPE_A, RCODE_NOERROR, looped, Vec::new())));
    assert!(matches!(done(next), Err(Error::Malformed(_))));
}

/// RFC 4035 §4.9.3.
#[test]
fn the_ad_bit_counts_only_where_it_is_trusted() {
    let authenticated = |trust_ad: bool, bit: bool| {
        let dnssec = Dnssec {
            trust_ad,
            ..Dnssec::default()
        };
        let mut lookup = Resolution::new(names(&["host.test"]), TYPE_A, dnssec);
        lookup.start();
        let mut found = reply(
            "host.test",
            TYPE_A,
            RCODE_NOERROR,
            vec![a("host.test", 60, 1)],
            Vec::new(),
        );
        found.response.authentic_data = bit;
        done(lookup.next(Ok(found))).unwrap().authenticated
    };
    assert!(authenticated(true, true));
    assert!(!authenticated(false, true));
    assert!(!authenticated(true, false));
}

/// RFC 2782.
#[test]
fn the_targets_of_an_srv_answer() {
    let srv = |priority, weight, target: &str| {
        record(
            "_ldap._tcp.example.test",
            60,
            Data::Srv(Srv {
                priority,
                weight,
                port: 389,
                target: target.into(),
            }),
        )
    };
    let answers = vec![
        srv(10, 0, "dc2.example.test"),
        srv(0, 0, "dc1.example.test"),
        srv(0, 0, "."),
    ];
    let additional = vec![a("dc1.example.test", 60, 1), a("dc3.example.test", 60, 3)];
    let mut lookup = Resolution::new(names(&["_ldap._tcp.example.test"]), TYPE_SRV, Dnssec::default());
    lookup.start();
    let found = reply(
        "_ldap._tcp.example.test",
        TYPE_SRV,
        RCODE_NOERROR,
        answers,
        additional,
    );
    let answer = done(lookup.next(Ok(found))).unwrap();
    let targets = answer.targets(&mut |_| Ok(0)).unwrap();
    let found: Vec<(&str, &[IpAddr])> = targets
        .iter()
        .map(|target| (target.srv.target.as_str(), target.addresses.as_slice()))
        .collect();
    let dc1: [IpAddr; 1] = [Ipv4Addr::new(192, 0, 2, 1).into()];
    assert_eq!(
        found,
        [("dc1.example.test", &dc1[..]), ("dc2.example.test", &[][..])]
    );
}

#[test]
fn validation_is_not_implemented() {
    let mut lookup = Resolution::new(names(&["host.test"]), TYPE_A, Dnssec::default());
    lookup.start();
    let found = reply(
        "host.test",
        TYPE_A,
        RCODE_NOERROR,
        vec![a("host.test", 60, 1)],
        Vec::new(),
    );
    let answer = done(lookup.next(Ok(found))).unwrap();
    let outcome: truenas_dns::Result<Security> = dnssec::validate(&answer);
    assert!(matches!(outcome, Err(Error::Unsupported(_))), "{outcome:?}");
}
