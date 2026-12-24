// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [MS-ADTS] 6.3.6.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

use truenas_ad::locate::{Action, Next, Pings, Search};
use truenas_ad::ping::{
    LOGON_SAM_LOGON_RESPONSE_EX, LOGON_SAM_PAUSE_RESPONSE_EX, LOGON_SAM_USER_UNKNOWN_EX, NT_VERSION_5EX,
};
use truenas_ad::{DcFlags, DomainController, Error, Netlogon, Ping, Wanted};
use truenas_ldap::{LdapResult, Message, Op, PartialAttribute, ResultCode, SearchResultEntry};
use truenas_testkit::dns_name;

const DOMAIN: &str = "ad.test";
const SITE_DCS: &str = "_ldap._tcp.Here._sites.dc._msdcs.ad.test";
const DOMAIN_DCS: &str = "_ldap._tcp.dc._msdcs.ad.test";
const ID: u32 = 7;
const STAGGER: Duration = Duration::from_millis(100);
const TIMEOUT: Duration = Duration::from_secs(2);

/// [MS-ADTS] 6.3.1.1.
const VERSION: [u8; 4] = [5, 0, 0, 0];
const TOKENS: [u8; 4] = [0xff; 4];

fn address(last: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(192, 0, 2, last), 389))
}

fn netlogon(opcode: u16, flags: DcFlags, dc_site: &str, client_site: &str) -> Vec<u8> {
    netlogon_for(DOMAIN, opcode, flags, dc_site, client_site)
}

/// [MS-ADTS] 6.3.1.9, from a DC whose DnsDomainName is `domain`.
fn netlogon_for(domain: &str, opcode: u16, flags: DcFlags, dc_site: &str, client_site: &str) -> Vec<u8> {
    let mut bytes = opcode.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&flags.0.to_le_bytes());
    bytes.extend_from_slice(&[0; 16]);
    for text in [
        DOMAIN,
        domain,
        "dc1.ad.test",
        "AD",
        "DC1",
        "",
        dc_site,
        client_site,
    ] {
        bytes.extend(dns_name(text));
    }
    bytes.extend_from_slice(&VERSION);
    bytes.extend_from_slice(&TOKENS);
    bytes
}

/// RFC 4511 §4.5.2.
fn reply(id: u32, value: &[u8]) -> Vec<u8> {
    let entry = Message {
        id: id as i32,
        op: Op::SearchResultEntry(SearchResultEntry {
            dn: "".into(),
            attributes: vec![PartialAttribute {
                name: "netlogon".into(),
                values: vec![value.into()],
            }],
        }),
        controls: Vec::new(),
    };
    let done = Message {
        id: id as i32,
        op: Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS)),
        controls: Vec::new(),
    };
    let mut bytes = entry.encode();
    bytes.extend(done.encode());
    bytes
}

fn writable() -> Vec<u8> {
    netlogon(
        LOGON_SAM_LOGON_RESPONSE_EX,
        DcFlags::LDAP | DcFlags::WRITABLE | DcFlags::CLOSEST,
        "Here",
        "Here",
    )
}

fn dc(at: SocketAddr, bytes: &[u8]) -> DomainController {
    DomainController {
        address: at,
        netlogon: Netlogon::decode(bytes, NT_VERSION_5EX).unwrap(),
    }
}

#[test]
fn a_sites_failure_gives_way_to_the_domain() {
    let mut search = Search::new(DOMAIN, Some("Here"), DcFlags::LDAP);
    assert_eq!(search.next(), Next::Resolve(SITE_DCS));
    search.resolved(Err(Error::Invalid("no site")));
    assert_eq!(search.next(), Next::Resolve(DOMAIN_DCS));
    search.resolved(Err(Error::Invalid("no domain")));
    assert_eq!(search.next(), Next::Done);
    assert!(matches!(search.finish(), Err(Error::Invalid("no domain"))));
}

#[test]
fn nothing_found_gives_way() {
    let mut search = Search::new(DOMAIN, Some("Here"), DcFlags::LDAP);
    search.resolved(Ok(Vec::new()));
    assert_eq!(search.next(), Next::Resolve(DOMAIN_DCS));
    search.resolved(Ok(vec![address(1)]));
    assert_eq!(search.next(), Next::Ping(&[address(1)]));
    search.pinged(None);
    assert_eq!(search.next(), Next::Done);
    assert!(matches!(search.finish(), Err(Error::NoDomainController)));
}

#[test]
fn the_clients_own_site() {
    let elsewhere = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "There", "Here");
    let far = dc(address(1), &elsewhere);
    let near = dc(address(2), &writable());
    let start = || {
        let mut search = Search::new(DOMAIN, None, DcFlags::LDAP);
        assert_eq!(search.next(), Next::Resolve(DOMAIN_DCS));
        search.resolved(Ok(vec![address(1)]));
        search.pinged(Some(far.clone()));
        assert_eq!(search.next(), Next::Resolve(SITE_DCS));
        search
    };

    let mut found = start();
    found.resolved(Ok(vec![address(2)]));
    found.pinged(Some(near.clone()));
    assert_eq!(found.finish().unwrap(), near);

    let mut none = start();
    none.resolved(Err(Error::Invalid("no site")));
    assert_eq!(none.next(), Next::Resolve(DOMAIN_DCS));
    none.resolved(Ok(vec![address(3)]));
    none.pinged(None);
    assert_eq!(none.finish().unwrap(), far);

    let mut failed = start();
    failed.resolved(Ok(vec![address(2)]));
    failed.failed(Error::Invalid("a socket"));
    assert_eq!(failed.finish().unwrap(), far);
}

/// [MS-NRPC] 3.5.4.3.1 and [MS-ADTS] 6.3.2.3: the records looked up follow the flags needed. A PDC has no
/// records of a site, so neither a site asked for nor the client's own adds any. The records of a GC and of a
/// KDC give the ports of their services, 3268 and 88, and their DCs are pinged at the LDAP ping's port,
/// [MS-ADTS] 3.1.1.3.1.11.
#[test]
fn the_records_of_what_is_needed() {
    let at = |port| SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), port));
    let mut pdc = Search::new(DOMAIN, Some("Here"), DcFlags::PDC | DcFlags::LDAP);
    assert_eq!(pdc.next(), Next::Resolve("_ldap._tcp.pdc._msdcs.ad.test"));
    pdc.resolved(Ok(vec![at(389)]));
    assert_eq!(pdc.next(), Next::Ping(&[at(389)]));
    let elsewhere = netlogon(
        LOGON_SAM_LOGON_RESPONSE_EX,
        DcFlags::PDC | DcFlags::LDAP,
        "There",
        "Here",
    );
    pdc.pinged(Some(dc(at(389), &elsewhere)));
    assert_eq!(pdc.finish().unwrap().address, at(389));

    let mut gc = Search::new(DOMAIN, Some("Here"), DcFlags::GC);
    assert_eq!(
        gc.next(),
        Next::Resolve("_ldap._tcp.Here._sites.gc._msdcs.ad.test")
    );
    gc.resolved(Ok(Vec::new()));
    assert_eq!(gc.next(), Next::Resolve("_ldap._tcp.gc._msdcs.ad.test"));
    gc.resolved(Ok(vec![at(3268)]));
    assert_eq!(gc.next(), Next::Ping(&[at(389)]));

    let mut kdc = Search::new(DOMAIN, None, DcFlags::KDC);
    kdc.set_ping_port(1389);
    assert_eq!(kdc.next(), Next::Resolve("_kerberos._tcp.dc._msdcs.ad.test"));
    kdc.resolved(Ok(vec![at(88)]));
    assert_eq!(kdc.next(), Next::Ping(&[at(1389)]));
    let elsewhere = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::KDC, "There", "Here");
    kdc.pinged(Some(dc(at(1389), &elsewhere)));
    assert_eq!(
        kdc.next(),
        Next::Resolve("_kerberos._tcp.Here._sites.dc._msdcs.ad.test")
    );

    let mut ldap = Search::new(DOMAIN, None, DcFlags::LDAP);
    ldap.set_ping_port(1389);
    ldap.resolved(Ok(vec![at(3890)]));
    assert_eq!(ldap.next(), Next::Ping(&[at(3890)]));
}

#[test]
fn a_dc_taken_at_once() {
    for (bytes, site) in [
        (writable(), None),
        (
            netlogon(
                LOGON_SAM_LOGON_RESPONSE_EX,
                DcFlags::LDAP | DcFlags::CLOSEST,
                "There",
                "Here",
            ),
            None,
        ),
        (
            netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "There", ""),
            None,
        ),
        (
            netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "There", "Here"),
            Some("Elsewhere"),
        ),
    ] {
        let mut search = Search::new(DOMAIN, site, DcFlags::LDAP);
        search.resolved(Ok(vec![address(1)]));
        search.pinged(Some(dc(address(1), &bytes)));
        assert_eq!(search.next(), Next::Done, "{site:?}");
    }
}

#[test]
fn remembered_dcs_come_first() {
    let client_elsewhere = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "Here", "There");
    for (site, bytes) in [(None, writable()), (Some("here"), client_elsewhere)] {
        let mut search = Search::new(DOMAIN, site, DcFlags::LDAP);
        search.first(vec![address(5)]);
        assert!(search.remembering());
        assert_eq!(search.next(), Next::Ping(&[address(5)]));
        search.pinged(Some(dc(address(5), &bytes)));
        assert_eq!(search.next(), Next::Done, "{site:?}");
        assert_eq!(search.finish().unwrap(), dc(address(5), &bytes));
    }
}

#[test]
fn a_remembered_dc_that_does_not_settle_gives_way() {
    let there = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "There", "There");
    let elsewhere = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "There", "Here");
    for (site, found, next) in [
        (Some("Here"), None, SITE_DCS),
        (Some("Here"), Some(dc(address(5), &there)), SITE_DCS),
        (None, Some(dc(address(5), &elsewhere)), DOMAIN_DCS),
    ] {
        let mut search = Search::new(DOMAIN, site, DcFlags::LDAP);
        search.first(vec![address(5)]);
        search.pinged(found);
        assert!(!search.remembering());
        assert_eq!(search.next(), Next::Resolve(next), "{site:?}");
    }
    let mut failed = Search::new(DOMAIN, Some("Here"), DcFlags::LDAP);
    failed.first(vec![address(5)]);
    failed.failed(Error::Invalid("a socket"));
    assert_eq!(failed.next(), Next::Resolve(SITE_DCS));
}

/// [MS-NRPC] 3.5.4.3.1 and [MS-ADTS] 6.3.3.2: a DC that does not hold the account that a ping names answers
/// LOGON_SAM_USER_UNKNOWN_EX, which a round notes and does not take, and a search that then finds no DC ends
/// with the account unknown rather than with no DC.
#[test]
fn an_account_that_a_dc_does_not_hold() {
    let (a, b) = (address(1), address(2));
    let wanted = Wanted {
        needs: DcFlags::LDAP,
        account: Some(("absent".into(), 0x10)),
        ..Wanted::default()
    };
    let mut search = Search::wanting(DOMAIN, None, &wanted);
    search.resolved(Ok(vec![a, b]));
    let mut pings = Pings::new(&search.ping(), &[a, b], ID, Some(DcFlags::LDAP), STAGGER, TIMEOUT).unwrap();
    let start = Instant::now();
    assert!(matches!(pings.poll(start), Action::Send { .. }));
    assert!(matches!(pings.poll(start + STAGGER), Action::Send { .. }));
    let unknown = netlogon(LOGON_SAM_USER_UNKNOWN_EX, DcFlags::LDAP, "Here", "Here");
    let elsewhere = netlogon_for(
        "other.test",
        LOGON_SAM_USER_UNKNOWN_EX,
        DcFlags::LDAP,
        "Here",
        "Here",
    );
    pings.received(b, &reply(ID, &elsewhere));
    assert!(!pings.answered_unknown());
    pings.received(a, &reply(ID, &unknown));
    assert!(pings.answered_unknown());
    assert_eq!(pings.finish(), None);

    search.answered_unknown();
    search.pinged(None);
    assert_eq!(search.next(), Next::Done);
    assert!(matches!(search.finish(), Err(Error::UnknownAccount)));

    let mut held = Search::wanting(DOMAIN, Some("Here"), &wanted);
    held.resolved(Ok(vec![a]));
    held.answered_unknown();
    held.pinged(None);
    held.resolved(Ok(vec![b]));
    held.pinged(Some(dc(b, &writable())));
    assert_eq!(held.finish().unwrap().address, b);
}

/// `Pings::silent`: a DC that could not be reached or answered with no reply to the round is silent at once,
/// and one that sent nothing is silent once the round has waited the timeout after its ping.
#[test]
fn the_silent_dcs_of_a_round() {
    let dcs: Vec<SocketAddr> = (1..=5).map(address).collect();
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &dcs,
        ID,
        Some(DcFlags::WRITABLE),
        STAGGER,
        TIMEOUT,
    )
    .unwrap();
    let start = Instant::now();
    for at in 0..4 {
        assert!(matches!(pings.poll(start + STAGGER * at), Action::Send { .. }));
    }
    let read_only = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "Here", "Here");
    pings.received(dcs[0], &reply(ID, &read_only));
    pings.send_failed(dcs[1]);
    pings.received(dcs[2], &reply(ID + 1, &read_only));
    assert_eq!(pings.silent(), dcs[1..3]);
    assert!(matches!(pings.poll(start + STAGGER * 4), Action::Send { .. }));
    assert_eq!(pings.poll(start + STAGGER * 4 + TIMEOUT), Action::Done);
    assert_eq!(pings.silent(), dcs[1..]);
}

/// `Pings::silent`: a DC whose wait another DC's reply cut short, as the round of the DCs that a cache gives
/// ends, was only slower and is not silent, while one that had the timeout since its ping is.
#[test]
fn a_dc_that_was_only_slower_is_not_silent() {
    let (joined, used) = (address(1), address(2));
    let answer = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "Here", "Here");
    let start = Instant::now();
    for (answered, silent) in [
        (STAGGER + Duration::from_millis(2), vec![]),
        (TIMEOUT + STAGGER / 2, vec![joined]),
    ] {
        let mut pings = Pings::new(
            &Ping::for_domain(DOMAIN),
            &[joined, used],
            ID,
            Some(DcFlags::LDAP),
            STAGGER,
            TIMEOUT,
        )
        .unwrap();
        assert!(matches!(pings.poll(start), Action::Send { to, .. } if to == joined));
        assert!(matches!(pings.poll(start + STAGGER), Action::Send { to, .. } if to == used));
        pings.received(used, &reply(ID, &answer));
        assert_eq!(pings.poll(start + answered), Action::Done);
        assert_eq!(pings.silent(), silent);
        assert_eq!(pings.finish().unwrap().address, used);
    }
}

#[test]
fn a_round_is_staggered() {
    let (a, b) = (address(1), address(2));
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a, b, a],
        ID,
        Some(DcFlags::LDAP),
        STAGGER,
        TIMEOUT,
    )
    .unwrap();
    let request = Ping::for_domain(DOMAIN).encode(ID).unwrap();
    let start = Instant::now();
    assert_eq!(
        pings.poll(start),
        Action::Send {
            to: a,
            datagram: &request
        }
    );
    assert_eq!(pings.poll(start), Action::Wait(Some(start + STAGGER)));
    let second = start + STAGGER;
    assert_eq!(
        pings.poll(second),
        Action::Send {
            to: b,
            datagram: &request
        }
    );
    assert_eq!(pings.poll(second), Action::Wait(Some(second + TIMEOUT)));
    assert_eq!(
        pings.poll(second + TIMEOUT - STAGGER),
        Action::Wait(Some(second + TIMEOUT))
    );
    assert_eq!(pings.poll(second + TIMEOUT), Action::Done);
    assert_eq!(pings.finish(), None);
}

#[test]
fn a_round_ends_once() {
    let (a, b) = (address(1), address(2));
    let stagger = Duration::from_secs(5);
    let timeout = Duration::from_secs(1);
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a, b],
        ID,
        Some(DcFlags::LDAP),
        stagger,
        timeout,
    )
    .unwrap();
    let start = Instant::now();
    assert!(matches!(pings.poll(start), Action::Send { to, .. } if to == a));
    assert_eq!(pings.poll(start + timeout), Action::Wait(Some(start + stagger)));
    assert!(matches!(pings.poll(start + stagger), Action::Send { to, .. } if to == b));
    assert_eq!(pings.poll(start + stagger + timeout), Action::Done);
    assert_eq!(pings.poll(start), Action::Done);
    pings.received(b, &reply(ID, &writable()));
    assert_eq!(pings.poll(start + stagger), Action::Done);
    assert_eq!(pings.finish(), None);
}

#[test]
fn timings_past_the_clock() {
    let (a, b) = (address(1), address(2));
    let start = Instant::now();
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a, b],
        ID,
        Some(DcFlags::LDAP),
        Duration::MAX,
        Duration::MAX,
    )
    .unwrap();
    assert!(matches!(pings.poll(start), Action::Send { to, .. } if to == a));
    assert_eq!(pings.poll(start), Action::Wait(None));
    pings.received(a, &reply(ID, &writable()));
    assert_eq!(pings.poll(start), Action::Done);
    assert_eq!(pings.finish(), Some(dc(a, &writable())));

    let mut last = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a],
        ID,
        Some(DcFlags::LDAP),
        STAGGER,
        Duration::MAX,
    )
    .unwrap();
    assert!(matches!(last.poll(start), Action::Send { .. }));
    assert_eq!(last.poll(start), Action::Wait(None));
}

#[test]
fn the_first_reply_as_asked() {
    let (a, b, c) = (address(1), address(2), address(3));
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a, b, c],
        ID,
        Some(DcFlags::WRITABLE),
        Duration::ZERO,
        TIMEOUT,
    )
    .unwrap();
    let start = Instant::now();
    for _ in 0..3 {
        assert!(matches!(pings.poll(start), Action::Send { .. }));
    }
    let read_only = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "Here", "Here");
    pings.received(a, &reply(ID, &read_only));
    let paused = netlogon(
        LOGON_SAM_PAUSE_RESPONSE_EX,
        DcFlags::LDAP | DcFlags::WRITABLE,
        "Here",
        "Here",
    );
    pings.received(b, &reply(ID, &paused));
    assert_eq!(pings.poll(start), Action::Wait(Some(start + TIMEOUT)));
    pings.received(c, &reply(ID, &writable()));
    assert_eq!(pings.poll(start), Action::Done);
    assert_eq!(pings.finish(), Some(dc(c, &writable())));
}

/// [MS-ADTS] 6.3.3.2, where a DC answers for the domain that the ping names.
#[test]
fn a_reply_for_another_domain_does_not_count() {
    let (a, b) = (address(1), address(2));
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a, b],
        ID,
        Some(DcFlags::LDAP),
        Duration::ZERO,
        TIMEOUT,
    )
    .unwrap();
    let start = Instant::now();
    pings.poll(start);
    pings.poll(start);
    let flags = DcFlags::LDAP | DcFlags::WRITABLE | DcFlags::CLOSEST;
    let other = netlogon_for("other.test", LOGON_SAM_LOGON_RESPONSE_EX, flags, "Here", "Here");
    pings.received(a, &reply(ID, &other));
    assert_eq!(pings.poll(start), Action::Wait(Some(start + TIMEOUT)));
    let upper = netlogon_for("AD.TEST", LOGON_SAM_LOGON_RESPONSE_EX, flags, "Here", "Here");
    pings.received(b, &reply(ID, &upper));
    assert_eq!(pings.poll(start), Action::Done);
    assert_eq!(pings.finish(), Some(dc(b, &upper)));
}

#[test]
fn replies_that_do_not_count() {
    let (a, b) = (address(1), address(2));
    let mut pings = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a, b],
        ID,
        Some(DcFlags::LDAP),
        Duration::ZERO,
        TIMEOUT,
    )
    .unwrap();
    let start = Instant::now();
    pings.poll(start);
    pings.poll(start);
    pings.received(address(9), &reply(ID, &writable()));
    assert_eq!(pings.poll(start), Action::Wait(Some(start + TIMEOUT)));
    pings.received(a, &reply(ID + 1, &writable()));
    assert_eq!(pings.poll(start), Action::Wait(Some(start + TIMEOUT)));
    pings.received(b, b"\x30\x00");
    assert_eq!(pings.poll(start), Action::Done);
    assert_eq!(pings.finish(), None);

    let mut unsent = Pings::new(
        &Ping::for_domain(DOMAIN),
        &[a],
        ID,
        Some(DcFlags::LDAP),
        STAGGER,
        TIMEOUT,
    )
    .unwrap();
    unsent.poll(start);
    unsent.send_failed(a);
    assert_eq!(unsent.poll(start), Action::Done);
    assert_eq!(unsent.finish(), None);
}

#[test]
fn a_mapped_address_and_any_reply() {
    let a = address(1);
    let mut pings = Pings::new(&Ping::for_domain(DOMAIN), &[a], ID, None, STAGGER, TIMEOUT).unwrap();
    let start = Instant::now();
    pings.poll(start);
    let mapped = SocketAddr::V6(SocketAddrV6::new(
        Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped(),
        389,
        0,
        0,
    ));
    let paused = netlogon(LOGON_SAM_PAUSE_RESPONSE_EX, DcFlags::LDAP, "Here", "Here");
    pings.received(mapped, &reply(ID, &paused));
    assert_eq!(pings.poll(start), Action::Done);
    assert_eq!(pings.finish(), Some(dc(a, &paused)));
}

#[test]
fn what_is_refused() {
    let search = Search::new(DOMAIN, None, DcFlags::LDAP);
    assert!(matches!(search.finish(), Err(Error::Invalid(_))));
    assert!(matches!(
        Pings::new(
            &Ping::for_domain(DOMAIN),
            &[address(1)],
            0,
            None,
            STAGGER,
            TIMEOUT
        ),
        Err(Error::Invalid(_))
    ));
}

/// [MS-NRPC] 3.5.4.3.1 and [MS-ADTS] 6.3.1.1: NETLOGON_NT_VERSION_5EX and AVOID_NT4EMUL, and
/// WITH_CLOSEST_SITE where the next-closest site is tried, with the client's name as `Host` and the account
/// and its bits as `User` and `AAC`.
#[test]
fn the_ping_of_a_search() {
    let plain = Search::new(DOMAIN, None, DcFlags::LDAP);
    assert_eq!(
        plain.ping(),
        Ping {
            domain: Some(DOMAIN.into()),
            nt_version: 0x0100_0004,
            ..Ping::default()
        }
    );
    let wanted = Wanted {
        needs: DcFlags::LDAP,
        prefers: DcFlags::GOOD_TIMESERV,
        account: Some(("alice".into(), 0x10)),
    };
    let mut search = Search::wanting(DOMAIN, None, &wanted);
    search.set_host("NAS1");
    search.set_next_closest(true);
    assert_eq!(
        search.ping(),
        Ping {
            domain: Some(DOMAIN.into()),
            host: Some("NAS1".into()),
            user: Some("alice".into()),
            account_control: Some(0x10),
            nt_version: 0x0100_0014,
            ..Ping::default()
        }
    );
    assert_eq!(
        (search.needs(), search.prefers()),
        (DcFlags::LDAP, DcFlags::GOOD_TIMESERV)
    );
}

/// [MS-NRPC] 3.5.4.3.1: with the P flag, the client's own site, then the next-closest site that the DC
/// named, then any DC of the domain.
#[test]
fn the_next_closest_site() {
    let elsewhere = netlogon(LOGON_SAM_LOGON_RESPONSE_EX, DcFlags::LDAP, "There", "Here");
    let far = |next: &str| {
        let mut far = dc(address(1), &elsewhere);
        far.netlogon.next_closest_site = Some(next.into());
        far
    };
    let near_dcs = "_ldap._tcp.Near._sites.dc._msdcs.ad.test";
    let mut search = Search::new(DOMAIN, None, DcFlags::LDAP);
    search.set_next_closest(true);
    search.resolved(Ok(vec![address(1)]));
    search.pinged(Some(far("Near")));
    for name in [SITE_DCS, near_dcs, DOMAIN_DCS] {
        assert_eq!(search.next(), Next::Resolve(name));
        search.resolved(Ok(Vec::new()));
    }
    assert_eq!(search.finish().unwrap(), far("Near"));

    for (next_closest, named) in [(false, "Near"), (true, "here")] {
        let mut search = Search::new(DOMAIN, None, DcFlags::LDAP);
        search.set_next_closest(next_closest);
        search.resolved(Ok(vec![address(1)]));
        search.pinged(Some(far(named)));
        for name in [SITE_DCS, DOMAIN_DCS] {
            assert_eq!(search.next(), Next::Resolve(name), "{next_closest} {named}");
            search.resolved(Ok(Vec::new()));
        }
        assert_eq!(search.next(), Next::Done);
    }
}

/// [MS-NRPC] 3.5.4.3.1, the preferred flags: a DC with them ends the round, and one with only the flags
/// needed is taken where no DC of the round has them.
#[test]
fn a_preferred_dc() {
    let (a, b) = (address(1), address(2));
    let timeserv = netlogon(
        LOGON_SAM_LOGON_RESPONSE_EX,
        DcFlags::LDAP | DcFlags::TIMESERV,
        "Here",
        "Here",
    );
    let good = netlogon(
        LOGON_SAM_LOGON_RESPONSE_EX,
        DcFlags::LDAP | DcFlags::TIMESERV | DcFlags::GOOD_TIMESERV,
        "Here",
        "Here",
    );
    let round = || {
        let ping = Ping::for_domain(DOMAIN);
        let mut pings = Pings::new(
            &ping,
            &[a, b],
            ID,
            Some(DcFlags::TIMESERV),
            Duration::ZERO,
            TIMEOUT,
        )
        .unwrap();
        pings.set_prefers(DcFlags::GOOD_TIMESERV);
        let start = Instant::now();
        pings.poll(start);
        pings.poll(start);
        (pings, start)
    };
    let (mut preferred, start) = round();
    preferred.received(a, &reply(ID, &timeserv));
    assert_eq!(preferred.poll(start), Action::Wait(Some(start + TIMEOUT)));
    preferred.received(b, &reply(ID, &good));
    assert_eq!(preferred.poll(start), Action::Done);
    assert_eq!(preferred.finish(), Some(dc(b, &good)));

    let (mut fallback, start) = round();
    fallback.received(a, &reply(ID, &timeserv));
    fallback.received(b, &reply(ID, &timeserv));
    assert_eq!(fallback.poll(start), Action::Done);
    assert_eq!(fallback.finish(), Some(dc(a, &timeserv)));
}

/// [MS-ADTS] 6.3.2.3 and its example record, and [MS-DTYP] 2.3.4.2 and 2.3.4.3: the GUID
/// 52f6c43b-99ec-4040-a2b0-e9ebf2ec02b8, whose first three fields are little-endian. The pings name the GUID,
/// a reply counts only where it gives the same GUID, and the search does not turn to a site.
#[test]
fn a_search_by_guid() {
    let guid = [
        0x3b, 0xc4, 0xf6, 0x52, 0xec, 0x99, 0x40, 0x40, 0xa2, 0xb0, 0xe9, 0xeb, 0xf2, 0xec, 0x02, 0xb8,
    ];
    let wanted = Wanted {
        needs: DcFlags::LDAP,
        ..Wanted::default()
    };
    let mut search = Search::by_guid(guid, "fabrikam.com", &wanted);
    assert_eq!(
        search.next(),
        Next::Resolve("_ldap._tcp.52f6c43b-99ec-4040-a2b0-e9ebf2ec02b8.domains._msdcs.fabrikam.com")
    );
    let ping = search.ping();
    assert_eq!((ping.domain.as_deref(), ping.domain_guid), (None, Some(guid)));

    let (a, b) = (address(1), address(2));
    let mut pings = Pings::new(&ping, &[a, b], ID, Some(DcFlags::LDAP), Duration::ZERO, TIMEOUT).unwrap();
    let start = Instant::now();
    pings.poll(start);
    pings.poll(start);
    let elsewhere = netlogon_for(
        "renamed.test",
        LOGON_SAM_LOGON_RESPONSE_EX,
        DcFlags::LDAP,
        "There",
        "Here",
    );
    pings.received(a, &reply(ID, &elsewhere));
    assert_eq!(pings.poll(start), Action::Wait(Some(start + TIMEOUT)));
    let mut same = elsewhere.clone();
    // The domain's GUID, after the opcode, Sbz and the flags.
    same[8..24].copy_from_slice(&guid);
    pings.received(b, &reply(ID, &same));
    assert_eq!(pings.poll(start), Action::Done);
    let found = pings.finish().unwrap();
    assert_eq!(
        (found.address, found.netlogon.domain.as_str()),
        (b, "renamed.test")
    );

    search.resolved(Ok(vec![b]));
    search.pinged(Some(found.clone()));
    assert_eq!(search.next(), Next::Done);
    assert_eq!(search.finish().unwrap(), found);

    let nameless = Ping::default();
    assert!(matches!(
        Pings::new(&nameless, &[a], ID, None, STAGGER, TIMEOUT),
        Err(Error::Invalid(_))
    ));
}
