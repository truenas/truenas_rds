// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The sssd client against a scripted responder.

mod common;

use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::sss::{Answer, Fake, group_entry, pam_once, passwd_entry, refusal, reply, results, words};
use truenas_ds_client::sss::{Account, Client, PamStatus};
use truenas_ds_client::{Error, IdKind, Sid, Status, UnixId};

fn sid(text: &str) -> Sid {
    text.parse().unwrap()
}

fn passwd(command: u32, name: &str, uid: u32) -> Answer {
    let entry = passwd_entry(uid, 70513, [name, "x", "", "/", "/bin/sh"]);
    Answer::Bytes(reply(command, &results(1, &entry)))
}

fn object(command: u32, kind: u32, data: &[u8]) -> Answer {
    let mut body = words(&[kind]);
    body.extend_from_slice(data);
    Answer::Bytes(reply(command, &results(1, &body)))
}

fn none(command: u32) -> Answer {
    Answer::Bytes(reply(command, &results(0, b"")))
}

#[test]
fn connect_offers_the_version_first() {
    let fake = Fake::answering(|request| passwd(request.command, "alice", 1));
    let mut client = fake.connect();
    client.getpwnam("alice").unwrap();

    let seen = fake.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!((seen[0].command, seen[0].number()), (1, 1));
    assert_eq!(seen[1].command, 0x11);
}

#[test]
fn another_version_is_refused() {
    let fake = Fake::speaking(0, |request| none(request.command));
    let err = Client::connect_as(fake.dir(), fake.uid()).unwrap_err();
    assert!(matches!(err, Error::Version(0)), "{err:?}");
    assert_eq!(fake.commands(), Vec::<u32>::new());
}

#[test]
fn the_socket_is_the_nss_responders() {
    let fake = Fake::answering(|request| none(request.command));
    let err = Client::connect_as(fake.dir(), fake.uid() + 1).unwrap_err();
    assert!(matches!(err, Error::Untrusted("socket directory")), "{err:?}");

    let other = common::socket_dir();
    let _pam = UnixListener::bind(other.path().join("pam")).unwrap();
    let err = Client::connect_as(other.path(), fake.uid()).unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::NotFound),
        "{err:?}"
    );
    assert_eq!(fake.seen().len(), 0);
}

#[test]
fn each_call_sends_its_command() {
    let fake = Fake::answering(|request| match request.command {
        0x11 | 0x12 => passwd(request.command, "alice", 70001),
        0x21 | 0x22 => {
            let entry = group_entry(70600, "ops", &["alice", "bob"]);
            Answer::Bytes(reply(request.command, &results(1, &entry)))
        }
        0x26 => Answer::Bytes(reply(0x26, &results(2, &words(&[70600, 70601, 0])))),
        0x111 | 0x11c | 0x118 => object(request.command, 1, b"S-1-5-21-1-2-3-1104\0"),
        0x11d | 0x119 => object(request.command, 2, b"S-1-5-21-1-2-3-1105\0"),
        0x113 => object(0x113, 3, b"alice@example.test\0"),
        0x114 => object(0x114, 1, &words(&[70001])),
        0x11a | 0x11b => object(request.command, 1, b"originalDN\0uid=alice,dc=example\0"),
        0x116 => object(0x116, 1, b"alice@ipa.test\0"),
        0x117 => {
            let mut body = words(&[1]);
            body.extend_from_slice(b"alice@ipa.test\0");
            Answer::Bytes(reply(0x117, &results(1, &body)))
        }
        other => panic!("unexpected command {other:#x}"),
    });
    let mut client = fake.connect();
    let user = sid("S-1-5-21-1-2-3-1104");
    let group = sid("S-1-5-21-1-2-3-1105");

    assert_eq!(client.getpwnam("alice").unwrap().unwrap().uid, 70001);
    assert_eq!(client.getpwuid(70001).unwrap().unwrap().name, "alice");
    assert_eq!(client.getgrnam("ops").unwrap().unwrap().members, ["alice", "bob"]);
    assert_eq!(client.getgrgid(70600).unwrap().unwrap().name, "ops");
    assert_eq!(client.initgroups("alice").unwrap(), [70600, 70601]);
    let found = Some((user.clone(), IdKind::Uid));
    assert_eq!(client.sid_by_name("alice").unwrap(), found);
    assert_eq!(client.sid_by_user_name("alice").unwrap(), found);
    assert_eq!(client.sid_by_uid(70001).unwrap(), found);
    let found = Some((group.clone(), IdKind::Gid));
    assert_eq!(client.sid_by_group_name("ops").unwrap(), found);
    assert_eq!(client.sid_by_gid(70600).unwrap(), found);
    assert_eq!(
        client.name_by_sid(&user).unwrap(),
        Some(("alice@example.test".into(), IdKind::Both))
    );
    assert_eq!(client.id_by_sid(&user).unwrap(), Some(UnixId::uid(70001)));
    let attributes = client.user_attributes("alice").unwrap().unwrap();
    assert_eq!(attributes[0].0, "originalDN");
    assert_eq!(client.group_attributes("ops").unwrap().unwrap().len(), 1);
    assert_eq!(
        client.name_by_certificate(&[0x30, 0x00]).unwrap(),
        Some(("alice@ipa.test".into(), IdKind::Uid))
    );
    assert_eq!(
        client.names_by_certificate(&[0x30, 0x00]).unwrap(),
        [("alice@ipa.test".to_owned(), IdKind::Uid)]
    );

    assert_eq!(
        fake.commands(),
        [
            0x11, 0x12, 0x21, 0x22, 0x26, 0x111, 0x11c, 0x118, 0x11d, 0x119, 0x113, 0x114, 0x11a, 0x11b,
            0x116, 0x117
        ]
    );
    let seen: Vec<_> = fake.seen().into_iter().filter(|r| r.command != 1).collect();
    assert_eq!(seen[0].text(), "alice");
    assert_eq!(seen[1].number(), 70001);
    assert_eq!(seen[3].number(), 70600);
    assert_eq!(seen[10].text(), "S-1-5-21-1-2-3-1104");
    assert_eq!(seen[14].text(), "MAA=");
    assert_eq!(fake.connections(), 1);
}

#[test]
fn no_entry_and_refusal() {
    let fake = Fake::answering(|request| match request.command {
        0x111 => Answer::Bytes(refusal(0x111, 22)),
        command => none(command),
    });
    let mut client = fake.connect();

    assert_eq!(client.getpwnam("nobody-here").unwrap(), None);
    assert_eq!(client.getgrgid(1).unwrap(), None);
    assert_eq!(client.initgroups("nobody-here").unwrap(), Vec::<u32>::new());
    assert_eq!(client.id_by_sid(&sid("S-1-5-21-9")).unwrap(), None);
    assert_eq!(client.user_attributes("nobody-here").unwrap(), None);
    let err = client.sid_by_name("alice").unwrap_err();
    assert!(matches!(err, Error::Status(Status::Errno(22))), "{err:?}");
    assert_eq!(client.getpwuid(1).unwrap(), None);
    assert_eq!(fake.connections(), 1);
}

#[test]
fn a_reply_to_another_command() {
    let fake = Fake::answering(|_| passwd(0x12, "mallory", 0));
    let mut client = fake.connect();
    assert!(matches!(client.getpwnam("alice"), Err(Error::Malformed(_))));
    assert!(matches!(client.getpwnam("alice"), Err(Error::Malformed(_))));
    assert_eq!(fake.connections(), 2);
    assert_eq!(client.getpwuid(1).unwrap().unwrap().name, "mallory");
    assert_eq!(fake.connections(), 3);
}

#[test]
fn enumeration_walks_in_batches() {
    let step = Arc::new(AtomicU32::new(0));
    let counter = step.clone();
    let fake = Fake::answering(move |request| match request.command {
        0x13 | 0x15 => Answer::Bytes(reply(request.command, b"")),
        0x14 => {
            assert_eq!(request.number(), 256);
            let names: &[&str] = match counter.fetch_add(1, Ordering::SeqCst) {
                0 => &["alice", "bob"],
                1 => &["carol"],
                _ => return none(0x14),
            };
            let mut data = Vec::new();
            for name in names {
                data.extend(passwd_entry(1, 1, [name, "x", "", "/", "/sh"]));
            }
            Answer::Bytes(reply(0x14, &results(names.len() as u32, &data)))
        }
        other => panic!("unexpected command {other:#x}"),
    });
    let mut client = fake.connect();

    let names: Vec<String> = client
        .passwd_entries()
        .unwrap()
        .map(|entry| entry.unwrap().name)
        .collect();
    assert_eq!(names, ["alice", "bob", "carol"]);
    assert_eq!(fake.commands(), [0x13, 0x14, 0x14, 0x14, 0x15]);

    step.store(0, Ordering::SeqCst);
    let mut walk = client.passwd_entries().unwrap();
    assert_eq!(walk.next().unwrap().unwrap().name, "alice");
    drop(walk);
    assert_eq!(fake.commands(), [0x13, 0x14, 0x14, 0x14, 0x15, 0x13, 0x14, 0x15]);
}

#[test]
fn group_enumeration() {
    let sent = Arc::new(AtomicU32::new(0));
    let counter = sent.clone();
    let fake = Fake::answering(move |request| match request.command {
        0x23 | 0x25 => Answer::Bytes(reply(request.command, b"")),
        0x24 if counter.fetch_add(1, Ordering::SeqCst) == 0 => {
            let entry = group_entry(70600, "ops", &["alice"]);
            Answer::Bytes(reply(0x24, &results(1, &entry)))
        }
        0x24 => none(0x24),
        other => panic!("unexpected command {other:#x}"),
    });
    let mut client = fake.connect();
    let groups: Vec<_> = client
        .group_entries()
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].members, ["alice"]);
    assert_eq!(fake.commands(), [0x23, 0x24, 0x24, 0x25]);
}

#[test]
fn a_walk_ends_with_its_connection() {
    let fake = Fake::answering(|request| match request.command {
        0x13 => Answer::Bytes(reply(0x13, b"")),
        0x14 => {
            let entry = passwd_entry(1, 1, ["alice", "x", "", "/", "/sh"]);
            Answer::Last(reply(0x14, &results(1, &entry)))
        }
        other => panic!("unexpected command {other:#x}"),
    });
    let mut client = fake.connect();
    let mut walk = client.passwd_entries().unwrap();
    assert_eq!(walk.next().unwrap().unwrap().name, "alice");
    assert!(matches!(walk.next(), Some(Err(Error::Io(_)))));
    assert!(walk.next().is_none());
    drop(walk);
    assert_eq!(fake.connections(), 1);
    assert_eq!(fake.commands(), [0x13, 0x14]);
}

#[test]
fn a_connection_closed_while_idle_is_reopened() {
    let fake = Fake::answering(|request| match request.command {
        0x11 => {
            let entry = passwd_entry(1, 1, ["alice", "x", "", "/", "/sh"]);
            Answer::Last(reply(0x11, &results(1, &entry)))
        }
        command => passwd(command, "bob", 70002),
    });
    let mut client = fake.connect();
    assert_eq!(client.getpwnam("alice").unwrap().unwrap().name, "alice");
    assert_eq!(client.getpwuid(70002).unwrap().unwrap().name, "bob");
    assert_eq!(client.getpwuid(70002).unwrap().unwrap().name, "bob");
    assert_eq!(fake.connections(), 2);
    assert_eq!(fake.commands(), [0x11, 0x12, 0x12]);
}

#[test]
fn a_responder_that_hangs_up() {
    let fake = Fake::answering(|_| Answer::Hang);
    let mut client = fake.connect();
    let err = client.getpwuid(1).unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::UnexpectedEof),
        "{err:?}"
    );
    assert_eq!(fake.connections(), 2);
    assert_eq!(fake.commands(), [0x12, 0x12]);
}

#[test]
fn account_check() {
    let fake = Fake::pam(|request| {
        let denied = request.body.windows(4).any(|part| part == b"bob\0");
        let mut body = words(&[if denied { 6 } else { 0 }, 1, 2, 11]);
        body.extend_from_slice(b"files.test\0");
        Answer::Bytes(reply(0xf3, &body))
    });
    let mut pam = fake.connect_pam();
    assert_eq!(
        pam.account("alice", "sshd").unwrap(),
        Account {
            status: PamStatus::Success,
            domain: Some("files.test".into()),
        }
    );
    let denied = pam.account("bob", "sshd").unwrap();
    assert_eq!(denied.status, PamStatus::PermissionDenied);

    let seen = fake.seen();
    assert_eq!((seen[0].command, seen[0].number()), (1, 3));
    assert_eq!(seen[1].command, 0xf3);
    let mut body = words(&[0x4d41_5049, 1, 6]);
    body.extend_from_slice(b"alice\0");
    body.extend_from_slice(&words(&[2, 5]));
    body.extend_from_slice(b"sshd\0");
    body.extend_from_slice(&words(&[9, 4, std::process::id(), 0x4950_414d]));
    assert_eq!(seen[1].body, body);
    assert_eq!(fake.connections(), 1);
}

#[test]
fn account_check_failures() {
    let fake = Fake::pam(|request| {
        if request.body.windows(6).any(|part| part == b"carol\0") {
            Answer::Bytes(refusal(0xf3, 22))
        } else {
            Answer::Last(reply(0xf3, &words(&[10, 0])))
        }
    });
    let mut pam = fake.connect_pam();
    let err = pam.account("carol", "sshd").unwrap_err();
    assert!(matches!(err, Error::Status(Status::Errno(22))), "{err:?}");
    let unknown = pam.account("dave", "sshd").unwrap();
    assert_eq!(unknown.status, PamStatus::UnknownUser);
    assert_eq!(pam.account("dave", "sshd").unwrap(), unknown);
    assert_eq!(fake.connections(), 2);
}

#[test]
fn account_check_without_a_private_socket() {
    let fake = Fake::shared_pam(|_| Answer::Bytes(reply(0xf3, &words(&[13, 0]))));
    let mut pam = fake.connect_pam();
    let expired = pam.account("alice", "sshd").unwrap();
    assert_eq!(expired.status, PamStatus::AccountExpired);
    let seen = fake.seen();
    assert_eq!((seen[0].command, seen[0].number()), (1, 3));
    assert_eq!(seen[1].command, 0xf3);
}

/// `sss::Pam`: a private socket that refuses the connection, as one that an earlier sssd left behind does,
/// gives way to the socket for every caller, when the connection that it served closes and at a new connect.
#[test]
fn a_private_socket_that_refuses_gives_way() {
    let fake = Fake::shared_pam(|_| Answer::Bytes(reply(0xf3, &words(&[0, 0]))));
    let private = fake.dir().join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let earlier = pam_once(UnixListener::bind(private.join("pam")).unwrap());
    let mut pam = fake.connect_pam();
    assert_eq!(pam.account("alice", "sshd").unwrap().status, PamStatus::Success);
    assert_eq!(fake.connections(), 0);
    earlier.join().unwrap();
    assert_eq!(pam.account("alice", "sshd").unwrap().status, PamStatus::Success);
    assert_eq!(fake.connections(), 1);
    drop(pam);
    let mut fresh = fake.connect_pam();
    assert_eq!(fresh.account("bob", "sshd").unwrap().status, PamStatus::Success);
    assert_eq!(fake.connections(), 2);
}

/// `sss::Client::set_timeout`: a wait of zero is refused whether or not a connection is open, and the client
/// goes on under the wait that it had.
#[test]
fn a_wait_of_zero_is_refused() {
    let fake = Fake::answering(|request| match request.command {
        0x12 if request.number() == 7 => Answer::Bytes(reply(0x11, &results(0, b""))),
        command => none(command),
    });
    let mut client = fake.connect();
    let zero = |client: &mut Client| {
        let err = client.set_timeout(Some(Duration::ZERO)).unwrap_err();
        assert!(
            matches!(&err, Error::Io(io) if io.kind() == ErrorKind::InvalidInput),
            "{err:?}"
        );
    };
    zero(&mut client);
    assert!(matches!(client.getpwuid(7), Err(Error::Malformed(_))));
    zero(&mut client);
    assert_eq!(client.getpwuid(1).unwrap(), None);
    assert_eq!(fake.connections(), 2);
}
