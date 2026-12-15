// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A build of a directory far larger than what a build holds at a time, against a scripted directory.

use std::borrow::Cow;
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use truenas_ds_cache::config::{Config, Secrets};
use truenas_ds_cache::{Cache, Case, Report};
use truenas_ldap::client::{self, Options};
use truenas_ldap::extended::PagedResults;
use truenas_ldap::{LdapResult, Message, Op, PartialAttribute, ResultCode, SearchResultEntry};

const PEOPLE: &str = "ou=people,dc=big,dc=test";
const GROUPS: &str = "ou=groups,dc=big,dc=test";

const USERS: usize = 120_000;

const GROUP_COUNT: usize = 10;
const PER_GROUP: usize = 1_000;

const BUDGET: u64 = 120 << 20;

fn receive(stream: &mut TcpStream) -> Option<Vec<u8>> {
    let mut head = [0; 2];
    stream.read_exact(&mut head).ok()?;
    let mut bytes = head.to_vec();
    let length = if head[1] < 0x80 {
        usize::from(head[1])
    } else {
        let mut long = vec![0; usize::from(head[1] & 0x7f)];
        stream.read_exact(&mut long).unwrap();
        bytes.extend(&long);
        long.iter()
            .fold(0, |length, byte| length << 8 | usize::from(*byte))
    };
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    bytes.extend(body);
    Some(bytes)
}

fn attribute(name: &'static str, value: String) -> PartialAttribute<'static> {
    PartialAttribute {
        name: Cow::Borrowed(name),
        values: vec![Cow::Owned(value.into_bytes())],
    }
}

fn user_dn(at: usize) -> String {
    format!("uid=u{at:06},{PEOPLE}")
}

fn user(at: usize) -> Op<'static> {
    Op::SearchResultEntry(SearchResultEntry {
        dn: Cow::Owned(user_dn(at)),
        attributes: vec![
            attribute("uid", format!("u{at:06}")),
            attribute("uidNumber", (100_000 + at).to_string()),
            attribute("gidNumber", "100000".to_owned()),
            attribute("homeDirectory", format!("/home/u{at:06}")),
            attribute("loginShell", "/bin/sh".to_owned()),
        ],
    })
}

fn group(at: usize) -> Op<'static> {
    let mut members: Vec<Cow<'static, [u8]>> = (at * PER_GROUP..(at + 1) * PER_GROUP)
        .map(|user| Cow::Owned(user_dn(user).into_bytes()))
        .collect();
    if at == 0 {
        members.push(Cow::Owned(format!("cn=g1,{GROUPS}").into_bytes()));
    }
    Op::SearchResultEntry(SearchResultEntry {
        dn: Cow::Owned(format!("cn=g{at},{GROUPS}")),
        attributes: vec![
            attribute("cn", format!("g{at}")),
            attribute("gidNumber", (200_000 + at).to_string()),
            PartialAttribute {
                name: Cow::Borrowed("member"),
                values: members,
            },
        ],
    })
}

fn directory(listener: TcpListener) -> JoinHandle<()> {
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        while let Some(bytes) = receive(&mut stream) {
            let message = Message::decode(&bytes).unwrap();
            let Op::SearchRequest(search) = &message.op else {
                assert!(matches!(message.op, Op::UnbindRequest), "{:?}", message.op);
                break;
            };
            let paging = PagedResults::find(&message.controls).unwrap().unwrap();
            let size = usize::try_from(paging.size).unwrap();
            let page: usize = match &paging.cookie[..] {
                b"" => 0,
                cookie => std::str::from_utf8(cookie).unwrap().parse().unwrap(),
            };
            let (held, make): (usize, fn(usize) -> Op<'static>) = match &*search.base {
                PEOPLE => (USERS, user),
                GROUPS => (GROUP_COUNT, group),
                other => panic!("a search of {other}"),
            };
            let mut out = Vec::new();
            for at in page * size..((page + 1) * size).min(held) {
                out.extend(
                    Message {
                        id: message.id,
                        op: make(at),
                        controls: Vec::new(),
                    }
                    .encode(),
                );
            }
            let cookie = if (page + 1) * size < held {
                (page + 1).to_string().into_bytes()
            } else {
                Vec::new()
            };
            let done = Message {
                id: message.id,
                op: Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS)),
                controls: vec![
                    PagedResults {
                        size: 0,
                        cookie: Cow::Owned(cookie),
                    }
                    .control(false),
                ],
            };
            out.extend(done.encode());
            stream.write_all(&out).unwrap();
        }
    })
}

fn anonymous() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("RssAnon:"))
        .map(|value| value.trim().trim_end_matches("kB").trim().parse().unwrap())
        .unwrap();
    kib << 10
}

fn under_memcheck() -> bool {
    std::fs::read_to_string("/proc/self/maps").is_ok_and(|maps| maps.contains("vgpreload"))
}

#[test]
fn a_build_holds_no_whole_directory() {
    if under_memcheck() {
        return;
    }
    let mut lp = match client::new_loop(&Options::default()) {
        Ok(lp) => lp,
        Err(truenas_ldap::Error::Io(err))
            if matches!(
                err.raw_os_error(),
                Some(
                    truenas_ros::libc::ENOSYS
                        | truenas_ros::libc::EPERM
                        | truenas_ros::libc::EACCES
                        | truenas_ros::libc::ENOMEM
                )
            ) =>
        {
            assert!(
                std::env::var_os("TRUENAS_LDAP_REQUIRE_IO_URING").is_none_or(|gate| gate != "1"),
                "io_uring is unavailable: {err}"
            );
            eprintln!("skipped: io_uring is unavailable: {err}");
            return;
        }
        Err(err) => panic!("the loop: {err}"),
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = directory(listener);
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain big.test]\nkind = ldap\nuris = ldap://127.0.0.1:{port}\nbase = dc=big,dc=test\n\
         schema = rfc2307bis\nuser_base = {PEOPLE}\ngroup_base = {GROUPS}\n",
        dir.path().join("cache").display(),
    );
    let settings = Config::parse(&text).unwrap();
    let before = anonymous();
    let kept: Rc<RefCell<Option<truenas_ds_cache::Result<Report>>>> = Rc::default();
    let put = Rc::clone(&kept);
    truenas_ds_cache::build(
        &mut lp,
        &settings,
        Rc::new(Secrets::default()),
        move |_, report| {
            *put.borrow_mut() = Some(report);
        },
    );
    let deadline = Instant::now() + Duration::from_secs(600);
    let mut peak = before;
    let mut sampled = Instant::now();
    while kept.borrow().is_none() {
        assert!(Instant::now() < deadline, "the build did not end");
        lp.turn(Some(Duration::from_millis(50))).unwrap();
        if sampled.elapsed() >= Duration::from_millis(50) {
            sampled = Instant::now();
            peak = peak.max(anonymous());
        }
    }
    let report = kept
        .take()
        .unwrap()
        .unwrap_or_else(|err| panic!("the build: {err}"));
    server.join().unwrap();
    let grew = peak.saturating_sub(before);
    eprintln!("the build took {} MiB at its peak", grew >> 20);
    assert!(grew < BUDGET, "the build took {} MiB at its peak", grew >> 20);
    assert_eq!(
        (report.domains[0].users, report.domains[0].groups),
        (USERS, GROUP_COUNT)
    );

    let cache = Cache::open(&settings.cache.path).unwrap();
    for at in [0, USERS / 2, USERS - 1] {
        let name = format!("u{at:06}");
        let found = cache.user_by_name(&name, Case::Sensitive).unwrap();
        assert_eq!(
            found.map(|user| user.uid),
            Some(100_000 + u32::try_from(at).unwrap())
        );
    }
    let first = cache.group_by_name("g0", Case::Sensitive).unwrap().unwrap();
    assert_eq!(first.members.len(), 2 * PER_GROUP);
    assert_eq!(first.members[0], "u000000");
    assert_eq!(
        first.members[2 * PER_GROUP - 1],
        format!("u{:06}", 2 * PER_GROUP - 1)
    );
    let last = cache.group_by_name("g9", Case::Sensitive).unwrap().unwrap();
    assert_eq!(last.members.len(), PER_GROUP);
}
