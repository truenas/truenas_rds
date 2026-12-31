// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! [MS-ADTS] 3.1.1.3.1.3.3.

mod common;

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use truenas_testkit::event_loop::{new_loop, wait};
use truenas_testkit::{ber_message, dns_name};

use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

use truenas_ad::cache::DcCache;
use truenas_dns::{Answer, Data, HostAnswers, Record, Response};
use truenas_ds_cache::config::{Config, Secrets};
use truenas_ds_cache::{Cache, Error, Page, Report};
use truenas_ldap::client::Loop;
use truenas_ldap::extended::{PAGED_RESULTS, PagedResults};
use truenas_ldap::{
    Authentication, BindResponse, Control, LdapResult, Message, Op, PartialAttribute, ResultCode,
    SearchResultEntry,
};

use common::send;

const BASE: &str = "dc=ds,dc=test";
const ALICE: &str = "uid=alice,dc=ds,dc=test";
const BOB: &str = "uid=bob,dc=ds,dc=test";
const BIG: &str = "cn=big,dc=ds,dc=test";
const SMALL: &str = "cn=small,dc=ds,dc=test";
const READER: &str = "cn=reader,dc=ds,dc=test";
const PASSWORD: &str = "the reader's password";

fn attribute<'a>(name: &'a str, values: &[&'a str]) -> PartialAttribute<'a> {
    PartialAttribute {
        name: Cow::Borrowed(name),
        values: values
            .iter()
            .map(|value| Cow::Borrowed(value.as_bytes()))
            .collect(),
    }
}

fn entry<'a>(dn: &'a str, attributes: Vec<PartialAttribute<'a>>) -> Op<'a> {
    Op::SearchResultEntry(SearchResultEntry {
        dn: Cow::Borrowed(dn),
        attributes,
    })
}

fn success() -> Op<'static> {
    Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS))
}

/// RFC 2696 §2.
fn page(cookie: &'static [u8]) -> Vec<Control<'static>> {
    vec![
        PagedResults {
            size: 0,
            cookie: Cow::Borrowed(cookie),
        }
        .control(false),
    ]
}

fn directory(listener: TcpListener) -> JoinHandle<Vec<(String, Vec<String>)>> {
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut asked = Vec::new();
        while let Some(bytes) = ber_message(&mut stream) {
            let message = Message::decode(&bytes).unwrap();
            if let Op::BindRequest(bind) = &message.op {
                assert_eq!(bind.name, READER);
                let Authentication::Simple(password) = &bind.auth else {
                    panic!("a bind that is not simple");
                };
                assert_eq!(&password[..], PASSWORD.as_bytes());
                let bound = BindResponse {
                    result: LdapResult::new(ResultCode::SUCCESS),
                    server_sasl_creds: None,
                };
                send(&mut stream, message.id, Op::BindResponse(bound), Vec::new());
                asked.push(("the bind".to_owned(), Vec::new()));
                continue;
            }
            let Op::SearchRequest(search) = &message.op else {
                assert!(matches!(message.op, Op::UnbindRequest), "{:?}", message.op);
                break;
            };
            let attributes: Vec<String> = search.attributes.iter().map(|name| name.to_string()).collect();
            asked.push((search.base.to_string(), attributes.clone()));
            let id = message.id;
            if search.base == BIG {
                assert!(message.controls.is_empty(), "{:?}", message.controls);
                assert_eq!(attributes, ["member;range=1-*"]);
                send(
                    &mut stream,
                    id,
                    entry(BIG, vec![attribute("member;range=1-*", &[BOB])]),
                    Vec::new(),
                );
                send(&mut stream, id, success(), Vec::new());
                continue;
            }
            let paging = message
                .controls
                .iter()
                .find(|control| control.oid == PAGED_RESULTS)
                .expect("a search of the directory that is not paged");
            assert!(paging.critical);
            if attributes.iter().any(|name| name == "member") {
                let big = vec![
                    attribute("cn", &["big"]),
                    attribute("gidNumber", &["3001"]),
                    attribute("member", &[]),
                    attribute("member;range=0-0", &[ALICE]),
                ];
                let small = vec![
                    attribute("cn", &["small"]),
                    attribute("gidNumber", &["3002"]),
                    attribute("member", &[BOB]),
                ];
                send(&mut stream, id, entry(BIG, big), Vec::new());
                send(&mut stream, id, entry(SMALL, small), Vec::new());
            } else {
                let asked = PagedResults::find(&message.controls)
                    .unwrap()
                    .unwrap()
                    .cookie
                    .into_owned();
                let (dn, uid, number, cookie) = match &asked[..] {
                    b"" => (ALICE, "alice", "2001", &b"more"[..]),
                    b"more" => (BOB, "bob", "2002", &b""[..]),
                    other => panic!("a page that follows {other:?}"),
                };
                let user = vec![
                    attribute("uid", &[uid]),
                    attribute("uidNumber", &[number]),
                    attribute("gidNumber", &[number]),
                ];
                send(&mut stream, id, entry(dn, user), Vec::new());
                send(&mut stream, id, success(), page(cookie));
                continue;
            }
            send(&mut stream, id, success(), page(b""));
        }
        asked
    })
}

#[test]
fn a_member_list_given_in_parts_is_read_whole() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = directory(listener);
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain ds.test]\nkind = ldap\nuris = ldap://127.0.0.1:{port}\nbase = {BASE}\nschema = rfc2307bis\n\
         bind = simple\nbind_dn = {READER}\n\n\
         [domain off.test]\nkind = ldap\nuris = ldap://127.0.0.1:1\nbase = dc=off,dc=test\nenumerate = no\n",
        dir.path().join("cache").display(),
    );
    let settings = Config::parse(&text).unwrap();
    let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
        return;
    };
    let secrets_file = dir.path().join("secrets");
    std::fs::write(
        &secrets_file,
        format!("[domain ds.test]\nbind_password = {PASSWORD}\n"),
    )
    .unwrap();
    let secrets = Rc::new(Secrets::read(&secrets_file).unwrap());
    let report = built(&mut lp, &settings, secrets).unwrap_or_else(|err| panic!("the build: {err}"));
    assert_eq!(report.domains.len(), 1);
    assert_eq!((report.domains[0].users, report.domains[0].groups), (2, 2));
    let asked = server.join().unwrap();
    assert_eq!(asked.len(), 5, "{asked:?}");
    assert_eq!(asked[0].0, "the bind");
    assert_eq!(asked[4].0, BIG);

    let cache = Cache::open(&settings.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let users: Vec<String> = cache
        .users(&all)
        .unwrap()
        .into_iter()
        .map(|user| user.name)
        .collect();
    assert_eq!(users, ["alice", "bob"]);
    let groups: Vec<(String, Vec<String>)> = cache
        .groups(&all)
        .unwrap()
        .into_iter()
        .map(|group| (group.name, group.members))
        .collect();
    assert_eq!(
        groups,
        [
            ("big".to_owned(), vec!["alice".to_owned(), "bob".to_owned()]),
            ("small".to_owned(), vec!["bob".to_owned()]),
        ]
    );
    assert_eq!(cache.gids_of("alice").unwrap(), [3001]);
    assert_eq!(cache.gids_of("bob").unwrap(), [3001, 3002]);
}

fn built(lp: &mut Loop, settings: &Config, secrets: Rc<Secrets>) -> truenas_ds_cache::Result<Report> {
    wait(lp, |lp, done| {
        truenas_ds_cache::build(lp, settings, secrets, done)
    })
}

fn loopback(host: &str) -> HostAnswers {
    let record = Record {
        name: host.to_owned(),
        class: 1,
        ttl: 3600,
        data: Data::A(Ipv4Addr::LOCALHOST),
    };
    let answer = Answer {
        qname: host.to_owned(),
        rdtype: 1,
        canonical_name: host.to_owned(),
        records: vec![record.clone()],
        ttl: 3600,
        authenticated: false,
        nameserver: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53),
        response: Response {
            id: 1,
            truncated: false,
            opcode: 0,
            authentic_data: false,
            checking_disabled: false,
            rcode: 0,
            question: None,
            answers: vec![record],
            additional: Vec::new(),
        },
    };
    HostAnswers {
        canonical_name: host.to_owned(),
        addresses: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        v6: None,
        v4: Some(answer),
    }
}

#[test]
fn a_servers_name_comes_from_the_cache_of_lookups() {
    let Some(mut lp) = new_loop() else { return };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = directory(listener);
    let dir = tempfile::tempdir().unwrap();
    let lookups = dir.path().join("lookups");
    let host = "directory.cache.test";
    truenas_dns::cache::Cache::open(&lookups)
        .unwrap()
        .store_host(host, &loopback(host), SystemTime::now())
        .unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\nresolve_cache = {}\n\n\
         [domain ds.test]\nkind = ldap\nuris = ldap://{host}:{port}\nbase = {BASE}\nschema = rfc2307bis\n\
         bind = simple\nbind_dn = {READER}\n",
        dir.path().join("cache").display(),
        lookups.display(),
    );
    let settings = Config::parse(&text).unwrap();
    let secrets_file = dir.path().join("secrets");
    std::fs::write(
        &secrets_file,
        format!("[domain ds.test]\nbind_password = {PASSWORD}\n"),
    )
    .unwrap();
    let secrets = Rc::new(Secrets::read(&secrets_file).unwrap());
    let report = built(&mut lp, &settings, secrets).unwrap_or_else(|err| panic!("the build: {err}"));
    assert_eq!(report.domains.len(), 1);
    server.join().unwrap();
}

#[test]
fn a_cache_of_lookups_that_cannot_be_opened_stops_the_build() {
    let Some(mut lp) = new_loop() else { return };
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    std::fs::write(&file, "").unwrap();
    let text = format!(
        "[cache]\npath = {}\nresolve_cache = {}\n\n\
         [domain ds.test]\nkind = ldap\nuris = ldap://127.0.0.1:1\nbase = {BASE}\n",
        dir.path().join("cache").display(),
        file.join("lookups").display(),
    );
    let settings = Config::parse(&text).unwrap();
    let stopped = built(&mut lp, &settings, Rc::new(Secrets::default()));
    assert!(
        matches!(&stopped, Err(Error::Lookups(why)) if why.contains("cache of lookups")),
        "{stopped:?}"
    );
    assert!(!dir.path().join("cache").exists());
}

/// [`Report::passed_over`]: the trusted domains of a joined domain that is not read are passed over, since
/// its trusts are not known, and one that the configuration gives a section of its own is not.
#[test]
fn the_trusted_domains_of_a_joined_domain_that_is_not_read() {
    let Some(mut lp) = new_loop() else { return };
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain ad.cache.test]\nkind = ad\nnetbios_name = ADCACHE\nidmap = rid\nrange = 100000-199999\n\
         trusted_domains = yes\nenumerate = no\n\n\
         [domain brook.cache.test]\nkind = ad\nnetbios_name = BROOK\nidmap = rid\nrange = 300000-399999\n\
         enumerate = no\n\n\
         [trusted OTHER]\nidmap = rid\nrange = 200000-299999\n\n\
         [trusted BROOK]\nidmap = rid\nrange = 400000-499999\n",
        dir.path().join("cache").display(),
    );
    let settings = Config::parse(&text).unwrap();
    let report = built(&mut lp, &settings, Rc::new(Secrets::default()))
        .unwrap_or_else(|err| panic!("the build: {err}"));
    assert_eq!(report.passed_over, ["OTHER"]);
    assert!(report.domains.is_empty());
}

/// [MS-ADTS] 6.3.1.9.
fn netlogon() -> Vec<u8> {
    // The opcode, the zero that follows, and the flags LDAP, DS, KDC, CLOSEST and WRITABLE of 6.3.1.2.
    let mut bytes = vec![23, 0, 0, 0, 0xb8, 0x01, 0, 0];
    bytes.extend_from_slice(&[0; 16]);
    for name in [
        "ad.cache.test",
        "ad.cache.test",
        "dc1.ad.cache.test",
        "ADCACHE",
        "DC1",
        "",
        "Here",
        "Here",
    ] {
        bytes.extend(dns_name(name));
    }
    // NETLOGON_NT_VERSION_1 and NETLOGON_NT_VERSION_5EX, and the two tokens.
    bytes.extend_from_slice(&[5, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    bytes
}

/// [MS-ADTS] 6.3.3.
fn scripted_dc() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let pinged = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&pinged);
    thread::spawn(move || {
        let mut buffer = [0; 1500];
        while let Ok((size, from)) = socket.recv_from(&mut buffer) {
            count.fetch_add(1, Ordering::SeqCst);
            let id = Message::decode(&buffer[..size]).unwrap().id;
            let value = netlogon();
            let reply = Message {
                id,
                op: Op::SearchResultEntry(SearchResultEntry {
                    dn: Cow::Borrowed(""),
                    attributes: vec![PartialAttribute {
                        name: Cow::Borrowed("netlogon"),
                        values: vec![Cow::Owned(value)],
                    }],
                }),
                controls: Vec::new(),
            };
            let done = Message {
                id,
                op: success(),
                controls: Vec::new(),
            };
            let _ = socket.send_to(&[reply.encode(), done.encode()].concat(), from);
        }
    });
    (address, pinged)
}

#[test]
fn the_locator_pings_the_dcs_that_the_cache_keeps() {
    let Some(mut lp) = new_loop() else { return };
    let (dc, pinged) = scripted_dc();
    let dir = tempfile::tempdir().unwrap();
    let lookups = dir.path().join("lookups");
    let cache = truenas_dns::cache::Cache::open(&lookups).unwrap();
    let now = SystemTime::now();
    DcCache::new(&cache)
        .unwrap()
        .set_affinity("ad.cache.test", dc, now)
        .unwrap();
    let host = "dc1.ad.cache.test";
    cache.store_host(host, &loopback(host), now).unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\nresolve_cache = {}\n\n\
         [domain ad.cache.test]\nkind = ad\nnetbios_name = ADCACHE\nidmap = rid\nrange = 100000-199999\n",
        dir.path().join("cache").display(),
        lookups.display(),
    );
    let settings = Config::parse(&text).unwrap();
    let stopped = built(&mut lp, &settings, Rc::new(Secrets::default()));
    assert!(matches!(&stopped, Err(Error::Ldap(_))), "{stopped:?}");
    assert_eq!(pinged.load(Ordering::SeqCst), 1);
}

#[test]
fn a_directory_that_stops_answering_ends_the_read_at_the_timeout() {
    let Some(mut lp) = new_loop() else { return };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let bytes = ber_message(&mut stream).unwrap();
        let search = Message::decode(&bytes).unwrap();
        assert!(matches!(search.op, Op::SearchRequest(_)), "{:?}", search.op);
        ber_message(&mut stream)
    });
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain ds.test]\nkind = ldap\nuris = ldap://127.0.0.1:{port}\nbase = {BASE}\ntimeout = 1\n",
        dir.path().join("cache").display(),
    );
    let settings = Config::parse(&text).unwrap();
    let started = Instant::now();
    let ended = built(&mut lp, &settings, Rc::new(Secrets::default()));
    let took = started.elapsed();
    assert!(
        matches!(&ended, Err(Error::Ldap(truenas_ldap::Error::Io(error)))
            if error.kind() == std::io::ErrorKind::TimedOut),
        "{ended:?}"
    );
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert_eq!(server.join().unwrap(), None);
}
