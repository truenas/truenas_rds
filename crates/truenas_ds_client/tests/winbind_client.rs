// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The winbindd client against a scripted daemon.

mod common;

use std::io::ErrorKind;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::winbind::{Answer, Fake, failed, ok, response, text_at, u32_at};
use truenas_ds_client::winbind::{Client, SidType};
use truenas_ds_client::{Error, Sid, Status, UnixId};

fn sid(text: &str) -> Sid {
    text.parse().unwrap()
}

fn passwd(name: &str, uid: u32) -> Answer {
    let bytes = u32_at(text_at(response(2, b""), 8, name), 520, uid);
    Answer::Bytes(bytes)
}

#[test]
fn connect_checks_the_version_first() {
    let fake = Fake::answering(|_| ok(b""));
    let mut client = fake.connect();
    client.ping().unwrap();

    let seen = fake.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].command(), 0);
    assert_eq!(seen[1].command(), 32);
    let exe = std::env::current_exe().unwrap();
    let name = exe.file_name().unwrap().to_str().unwrap();
    for request in &seen {
        assert_eq!(request.pid(), std::process::id());
        assert_eq!(request.client_name(), name[..name.len().min(31)]);
    }
}

#[test]
fn another_version_is_refused() {
    let fake = Fake::speaking(32, |_| ok(b""));
    let err = Client::connect_as(fake.dir(), fake.uid()).unwrap_err();
    assert!(matches!(err, Error::Version(32)), "{err:?}");
    assert_eq!(fake.commands(), Vec::<u32>::new());
}

#[test]
fn only_the_daemons_socket_is_trusted() {
    let fake = Fake::answering(|_| ok(b""));
    let uid = fake.uid();

    let err = Client::connect_as(fake.dir(), uid + 1).unwrap_err();
    assert!(matches!(err, Error::Untrusted("socket directory")), "{err:?}");

    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("winbindd");
    std::os::unix::fs::symlink(fake.dir(), &link).unwrap();
    let err = Client::connect_as(&link, uid).unwrap_err();
    assert!(matches!(err, Error::Untrusted("socket directory")), "{err:?}");

    let plain = common::socket_dir();
    std::fs::write(plain.path().join("pipe"), b"").unwrap();
    let err = Client::connect_as(plain.path(), uid).unwrap_err();
    assert!(matches!(err, Error::Untrusted("socket")), "{err:?}");

    for mode in [0o720, 0o702, 0o777] {
        set_mode(fake.dir(), mode);
        let err = Client::connect_as(fake.dir(), uid).unwrap_err();
        assert!(
            matches!(err, Error::Untrusted("socket directory writable by others")),
            "{mode:o} {err:?}"
        );
    }
    assert_eq!(fake.seen().len(), 0);
    set_mode(fake.dir(), 0o1777);
    Client::connect_as(fake.dir(), uid).unwrap();
    set_mode(fake.dir(), 0o700);
}

fn set_mode(dir: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn a_daemon_that_is_not_running() {
    let empty = common::socket_dir();
    let uid = Fake::answering(|_| ok(b"")).uid();
    let err = Client::connect_as(empty.path(), uid).unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::NotFound),
        "{err:?}"
    );

    let stale = common::socket_dir();
    drop(UnixListener::bind(stale.path().join("pipe")).unwrap());
    let err = Client::connect_as(stale.path(), uid).unwrap_err();
    assert!(
        matches!(&err, Error::Io(io)
            if io.kind() == ErrorKind::ConnectionRefused),
        "{err:?}"
    );
}

/// `winbind::Client::set_timeout`: a wait that the clock cannot add to the time has no limit, so a connection
/// that the daemon closed is replaced under it.
#[test]
fn a_wait_past_the_clock_has_no_limit() {
    let fake = Fake::answering(|request| match request.command() {
        32 => Answer::Last(response(2, b"")),
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();
    client.set_timeout(Some(Duration::MAX)).unwrap();
    client.ping().unwrap();
    client.ping().unwrap();
    assert_eq!(fake.connections(), 2);
}

#[test]
fn each_call_sends_its_command() {
    let fake = Fake::answering(|request| match request.command() {
        1..=3 => passwd("alice", 70001),
        4 | 5 => {
            let bytes = u32_at(response(2, b"alice\0"), 524, 1);
            Answer::Bytes(u32_at(text_at(bytes, 8, "staff"), 520, 70513))
        }
        6 => {
            let mut data = 70513u32.to_ne_bytes().to_vec();
            data.extend_from_slice(&70600u32.to_ne_bytes());
            Answer::Bytes(u32_at(response(2, &data), 8, 2))
        }
        18 | 19 => Answer::Bytes(u32_at(response(2, b"alice,bob\0"), 8, 2)),
        20 => {
            let line = b"DOM\\dom.example\\S-1-5-21-1-2-3\\Workstation\
\\No\\No\\Yes\\Online\0";
            Answer::Bytes(u32_at(response(2, line), 8, 1))
        }
        21 => {
            let bytes = text_at(response(2, b""), 8, "DOM");
            Answer::Bytes(u32_at(text_at(bytes, 264, "alice"), 520, 1))
        }
        22 => {
            let bytes = text_at(response(2, b""), 8, "S-1-5-21-1-2-3-1104");
            Answer::Bytes(u32_at(bytes, 264, 1))
        }
        31 => ok(b"dc1.dom.example\0"),
        33 => {
            let mut bytes = text_at(response(2, b""), 9, "4.24.4");
            bytes[8] = b'\\';
            Answer::Bytes(bytes)
        }
        34 => Answer::Bytes(text_at(response(2, b""), 8, "DOM")),
        42 => Answer::Bytes(text_at(response(2, b""), 8, "HOST")),
        35 => {
            let bytes = text_at(response(2, b""), 8, "DOM");
            Answer::Bytes(text_at(bytes, 520, "S-1-5-21-1-2-3"))
        }
        38 => Answer::Bytes(u32_at(response(2, b"dc1\n192.0.2.1\n\0"), 8, 1)),
        44 => Answer::Bytes(u32_at(response(2, b"S-1-5-21-1-2-3-513\n\0"), 8, 1)),
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();
    let user = sid("S-1-5-21-1-2-3-1104");

    assert_eq!(client.getpwnam("DOM\\alice").unwrap().unwrap().uid, 70001);
    assert_eq!(client.getpwuid(70001).unwrap().unwrap().name, "alice");
    assert_eq!(client.getpwsid(&user).unwrap().unwrap().name, "alice");
    let group = client.getgrnam("DOM\\staff").unwrap().unwrap();
    assert_eq!((group.gid, &group.members[..]), (70513, &["alice".into()][..]));
    assert_eq!(client.getgrgid(70513).unwrap().unwrap().name, "staff");
    assert_eq!(
        client.getgrouplist("DOM\\alice").unwrap().unwrap(),
        [70513, 70600]
    );
    assert_eq!(client.user_names("DOM").unwrap(), ["alice", "bob"]);
    assert_eq!(client.group_names("").unwrap(), ["alice", "bob"]);
    assert_eq!(client.domains().unwrap()[0].dns_name, "dom.example");
    assert_eq!(client.lookup_sid(&user).unwrap().unwrap().name, "alice");
    assert_eq!(
        client.lookup_name("DOM", "alice").unwrap(),
        Some((user.clone(), SidType::User))
    );
    assert_eq!(client.ping_dc("DOM").unwrap(), "dc1.dom.example");
    assert_eq!(client.info().unwrap().version, "4.24.4");
    assert_eq!(client.domain_name().unwrap(), "DOM");
    assert_eq!(client.netbios_name().unwrap(), "HOST");
    assert!(client.domain_info("DOM").unwrap().unwrap().sid.is_some());
    assert_eq!(client.dcs("DOM").unwrap().unwrap()[0].name, "dc1");
    assert_eq!(
        client.user_sids(&user).unwrap().unwrap(),
        [sid("S-1-5-21-1-2-3-513")]
    );

    assert_eq!(
        fake.commands(),
        [1, 2, 3, 4, 5, 6, 18, 19, 20, 21, 22, 31, 33, 34, 42, 35, 38, 44]
    );
    let seen: Vec<_> = fake.seen().into_iter().filter(|r| r.command() != 0).collect();
    assert_eq!(seen[0].text(), "DOM\\alice");
    assert_eq!(seen[1].number(), 70001);
    assert_eq!(seen[2].text(), "S-1-5-21-1-2-3-1104");
    assert_eq!(seen[6].domain(), "DOM");
    assert_eq!(seen[7].domain(), "");
    assert_eq!(seen[11].domain(), "DOM");
}

#[test]
fn failures_by_kind_of_call() {
    let fake = Fake::answering(|request| match request.command() {
        31 if request.domain() == "SENT" => {
            let mut bytes = u32_at(response(0, b""), 8, 0xc000_005e);
            bytes = text_at(bytes, 12, "NT_STATUS_NO_LOGON_SERVERS");
            Answer::Bytes(text_at(bytes, 268, "No logon servers"))
        }
        // The null SID, type unknown.
        22 => Answer::Bytes(u32_at(text_at(response(2, b""), 8, "S-0-0"), 264, 8)),
        _ => failed(),
    });
    let mut client = fake.connect();

    assert_eq!(client.getpwnam("nobody-here").unwrap(), None);
    assert_eq!(client.getgrgid(1).unwrap(), None);
    assert_eq!(client.getgrouplist("nobody-here").unwrap(), None);
    assert_eq!(client.domain_info("NOPE").unwrap(), None);
    assert_eq!(client.lookup_sid(&sid("S-1-5-21-9")).unwrap(), None);
    assert_eq!(client.lookup_name("", "nobody-here").unwrap(), None);
    assert!(matches!(client.ping(), Err(Error::Failed)));
    assert!(matches!(client.domains(), Err(Error::Failed)));
    assert!(matches!(client.ping_dc("DOM"), Err(Error::Failed)));
    match client.ping_dc("SENT") {
        Err(Error::Status(Status::Nt { code, name, message })) => {
            assert_eq!(code, 0xc000_005e);
            assert_eq!(name, "NT_STATUS_NO_LOGON_SERVERS");
            assert_eq!(message, "No logon servers");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(client.ping(), Err(Error::Failed)));
}

#[test]
fn mapping_is_batched() {
    let fake = Fake::answering(|request| match request.command() {
        25 => {
            let mut data = String::new();
            for line in request.extra_text().lines() {
                let rid = line.rsplit('-').next().unwrap();
                data.push_str(&format!("U{rid}\n"));
            }
            data.push('\0');
            ok(data.as_bytes())
        }
        26 => {
            let mut data = String::new();
            for line in request.extra_text().lines() {
                data.push_str(&format!("S-1-5-21-7-{}\n", &line[1..]));
            }
            data.push('\0');
            ok(data.as_bytes())
        }
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();

    let sids: Vec<Sid> = (0..600).map(|n| sid(&format!("S-1-5-21-7-{n}"))).collect();
    let ids = client.sids_to_ids(&sids).unwrap();
    let expected: Vec<_> = (0..600).map(|n| Some(UnixId::uid(n))).collect();
    assert_eq!(ids, expected);

    let ids: Vec<UnixId> = (0..600).map(UnixId::gid).collect();
    assert_eq!(
        client.ids_to_sids(&ids).unwrap(),
        sids.into_iter().map(Some).collect::<Vec<_>>()
    );

    let lines: Vec<usize> = fake
        .seen()
        .iter()
        .filter(|r| r.command() != 0)
        .map(|r| r.extra_text().lines().count())
        .collect();
    assert_eq!(lines, [512, 88, 512, 88]);
    assert!(client.sids_to_ids(&[]).unwrap().is_empty());
}

#[test]
fn enumeration_walks_in_batches() {
    let step = Arc::new(AtomicU32::new(0));
    let counter = step.clone();
    let fake = Fake::answering(move |request| match request.command() {
        7 | 8 => ok(b""),
        9 => {
            assert_eq!(request.number(), 500);
            let names: &[&str] = match counter.fetch_add(1, Ordering::SeqCst) {
                0 => &["alice", "bob"],
                1 => &["carol"],
                _ => return failed(),
            };
            let mut data = Vec::new();
            for name in names {
                data.extend_from_slice(&text_at(vec![0; 1288], 0, name));
            }
            Answer::Bytes(u32_at(response(2, &data), 8, names.len() as u32))
        }
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();

    let names: Vec<String> = client
        .passwd_entries()
        .unwrap()
        .map(|entry| entry.unwrap().name)
        .collect();
    assert_eq!(names, ["alice", "bob", "carol"]);
    assert_eq!(fake.commands(), [7, 9, 9, 9, 8]);

    step.store(0, Ordering::SeqCst);
    let mut walk = client.passwd_entries().unwrap();
    assert_eq!(walk.next().unwrap().unwrap().name, "alice");
    drop(walk);
    assert_eq!(fake.commands(), [7, 9, 9, 9, 8, 7, 9, 8]);
}

#[test]
fn group_enumeration() {
    let sent = Arc::new(AtomicU32::new(0));
    let counter = sent.clone();
    let fake = Fake::answering(move |request| match request.command() {
        10 | 11 => ok(b""),
        12 if counter.fetch_add(1, Ordering::SeqCst) == 0 => {
            let mut data = u32_at(text_at(vec![0; 524], 0, "staff"), 516, 1);
            data.extend_from_slice(b"alice\0");
            Answer::Bytes(u32_at(response(2, &data), 8, 1))
        }
        12 => failed(),
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();
    let groups: Vec<_> = client
        .group_entries()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].members, ["alice"]);
    assert_eq!(fake.commands(), [10, 12, 12, 11]);
}

#[test]
fn enumeration_stops_at_a_bad_batch() {
    let fake = Fake::answering(|request| match request.command() {
        7 | 8 => ok(b""),
        9 => Answer::Bytes(u32_at(response(2, &[0; 1288]), 8, 2)),
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();
    let mut walk = client.passwd_entries().unwrap();
    assert!(matches!(walk.next(), Some(Err(Error::Malformed(_)))));
    assert!(walk.next().is_none());
}

#[test]
fn a_connection_closed_while_idle_is_reopened() {
    let fake = Fake::answering(|request| match request.command() {
        32 => Answer::Last(response(2, b"")),
        _ => passwd("alice", 70001),
    });
    let mut client = fake.connect();
    client.ping().unwrap();
    assert_eq!(client.getpwuid(70001).unwrap().unwrap().name, "alice");
    assert_eq!(client.getpwuid(70001).unwrap().unwrap().name, "alice");
    assert_eq!(fake.connections(), 2);
    assert_eq!(fake.commands(), [32, 2, 2]);
}

#[test]
fn a_daemon_that_hangs_up() {
    let fake = Fake::answering(|_| Answer::Hang);
    let mut client = fake.connect();
    let err = client.ping().unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::UnexpectedEof),
        "{err:?}"
    );
    assert_eq!(fake.connections(), 2);
    assert!(matches!(client.getpwnam("alice"), Err(Error::Io(_))));
    assert_eq!(fake.connections(), 3);
    assert_eq!(fake.commands(), [32, 32, 1]);
}

#[test]
fn a_walk_ends_with_its_connection() {
    let fake = Fake::answering(|request| match request.command() {
        7 => ok(b""),
        9 => {
            let entry = text_at(vec![0; 1288], 0, "alice");
            Answer::Last(u32_at(response(2, &entry), 8, 1))
        }
        other => panic!("unexpected command {other}"),
    });
    let mut client = fake.connect();
    let mut walk = client.passwd_entries().unwrap();
    assert_eq!(walk.next().unwrap().unwrap().name, "alice");
    assert!(matches!(walk.next(), Some(Err(Error::Io(_)))));
    assert!(walk.next().is_none());
    drop(walk);
    assert_eq!(fake.connections(), 1);
    assert_eq!(fake.commands(), [7, 9]);
}

#[test]
fn a_bad_length_ends_the_connection() {
    let fake = Fake::answering(|_| {
        let mut bytes = response(2, b"");
        bytes[0..4].copy_from_slice(&100u32.to_ne_bytes());
        Answer::Bytes(bytes)
    });
    let mut client = fake.connect();
    assert!(matches!(client.ping(), Err(Error::Malformed(_))));
    assert!(matches!(client.ping(), Err(Error::Malformed(_))));
    assert_eq!(fake.connections(), 2);
}

#[test]
fn a_silent_daemon_times_out() {
    let hold = Arc::new(Mutex::new(()));
    let guard = hold.lock().unwrap();
    let waiting = hold.clone();
    let fake = Fake::answering(move |_| {
        drop(waiting.lock().unwrap());
        Answer::Hang
    });
    let mut client = fake.connect();
    client.set_timeout(Some(Duration::from_millis(50))).unwrap();
    let err = client.ping().unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if matches!(
            io.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        )),
        "{err:?}"
    );
    drop(guard);
}
