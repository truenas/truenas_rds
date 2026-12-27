// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The one handle over either daemon, against a scripted winbindd and a scripted sssd.

mod common;

use std::io::ErrorKind;
use std::os::unix::net::UnixListener;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use common::{Answer, sss, winbind};
use truenas_ds_client::sss::PamStatus;
use truenas_ds_client::{Backend, Client, Error, Sid, Status, UnixId};

const UMASK_CHILD: &str = "TRUENAS_DS_UMASK_CHILD";

fn sid(text: &str) -> Sid {
    text.parse().unwrap()
}

/// `Client::connect_as`, whose socket directory no other user may write to: the scripted daemons' directories
/// take their modes from the suite and not from the umask, so the client trusts them under a umask of 002.
#[test]
fn scripted_daemons_under_a_wide_umask() {
    let Some(done) = std::env::var_os(UMASK_CHILD) else {
        let dir = tempfile::tempdir().unwrap();
        let done = dir.path().join("done");
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "scripted_daemons_under_a_wide_umask", "--nocapture"])
            .env(UMASK_CHILD, &done)
            .status()
            .unwrap();
        assert!(status.success(), "the suite under a umask of 002: {status}");
        assert!(done.exists(), "the child under a umask of 002 ran no test");
        return;
    };
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o002));
    let winbind = winbind::Fake::answering(|_| winbind::ok(b""));
    let mut client = Client::connect_as(Backend::Winbind, winbind.dir(), winbind.uid()).unwrap();
    client.winbind().unwrap().ping().unwrap();
    let pam = sss::Fake::pam(|_| Answer::Bytes(sss::reply(0xf3, &sss::words(&[0, 0]))));
    let checked = pam.connect_pam().account("alice", "sshd").unwrap();
    assert_eq!(checked.status, PamStatus::Success);
    std::fs::write(done, b"").unwrap();
}

#[test]
fn winbindd_behind_the_handle() {
    use winbind::{failed, ok, response, text_at, u32_at};
    let fake = winbind::Fake::answering(|request| match request.command() {
        1 | 2 => {
            let bytes = text_at(response(2, b""), 8, "DOM\\alice");
            Answer::Bytes(u32_at(u32_at(bytes, 520, 70001), 524, 70513))
        }
        4 | 5 => {
            let bytes = text_at(response(2, b""), 8, "DOM\\staff");
            Answer::Bytes(u32_at(bytes, 520, 70513))
        }
        6 => {
            let mut data = 70513u32.to_ne_bytes().to_vec();
            data.extend_from_slice(&70600u32.to_ne_bytes());
            Answer::Bytes(u32_at(response(2, &data), 8, 2))
        }
        25 => ok(b"U70001\n\n\0"),
        26 => ok(b"S-1-5-21-1-2-3-1104\n\0"),
        7 | 8 => ok(b""),
        9 => failed(),
        20 => {
            let line = b"DOM\\dom.example\\S-1-5-21-1-2-3\\Workstation\
\\No\\No\\Yes\\Online\0";
            Answer::Bytes(u32_at(response(2, line), 8, 1))
        }
        other => panic!("unexpected command {other}"),
    });
    let mut client = Client::connect_as(Backend::Winbind, fake.dir(), fake.uid()).unwrap();
    assert_eq!(client.backend(), Backend::Winbind);
    assert!(client.winbind().is_some() && client.sss().is_none());

    let user = sid("S-1-5-21-1-2-3-1104");
    assert_eq!(client.user_by_name("DOM\\alice").unwrap().unwrap().uid, 70001);
    assert_eq!(client.user_by_uid(70001).unwrap().unwrap().gid, 70513);
    assert_eq!(client.group_by_name("DOM\\staff").unwrap().unwrap().gid, 70513);
    assert_eq!(client.group_by_gid(70513).unwrap().unwrap().name, "DOM\\staff");
    assert_eq!(client.groups_of("DOM\\alice").unwrap(), Some(vec![70513, 70600]));
    assert_eq!(
        client
            .sids_to_ids(&[user.clone(), sid("S-1-5-21-9-9-9-9")])
            .unwrap(),
        [Some(UnixId::uid(70001)), None]
    );
    assert_eq!(client.ids_to_sids(&[UnixId::uid(70001)]).unwrap(), [Some(user)]);
    assert_eq!(client.users().unwrap().count(), 0);
    assert_eq!(client.domains().unwrap().unwrap()[0].name, "DOM");
    assert_eq!(client.account("DOM\\alice", "sshd").unwrap(), None);

    assert_eq!(fake.commands(), [1, 2, 4, 5, 1, 6, 25, 26, 7, 9, 8, 20]);
}

#[test]
fn winbindd_group_lists_gain_the_primary_group() {
    use winbind::{failed, response, text_at, u32_at};
    let fake = winbind::Fake::answering(|request| match request.command() {
        1 if request.text() == "DOM\\ghost" => failed(),
        1 => {
            let bytes = text_at(response(2, b""), 8, &request.text());
            Answer::Bytes(u32_at(u32_at(bytes, 520, 70001), 524, 70513))
        }
        6 => Answer::Bytes(u32_at(response(2, &70600u32.to_ne_bytes()), 8, 1)),
        other => panic!("unexpected command {other}"),
    });
    let mut client = Client::connect_as(Backend::Winbind, fake.dir(), fake.uid()).unwrap();
    let mut gids = client.groups_of("DOM\\alice").unwrap().unwrap();
    gids.sort_unstable();
    assert_eq!(gids, [70513, 70600]);
    assert_eq!(client.groups_of("DOM\\ghost").unwrap(), None);
    assert_eq!(fake.commands(), [1, 6, 1]);
}

/// `Client::groups_of`: a user that winbindd has an entry for and whose groups it then fails to list is
/// `Error::Failed`, since `None` is for a user that the daemon has no entry for.
#[test]
fn winbindd_failing_the_groups_of_a_found_user_is_an_error() {
    use winbind::{failed, response, text_at, u32_at};
    let fake = winbind::Fake::answering(|request| match request.command() {
        1 => {
            // The entry's name, its uid at 520 and its gid at 524.
            let bytes = text_at(response(2, b""), 8, &request.text());
            Answer::Bytes(u32_at(u32_at(bytes, 520, 70001), 524, 70513))
        }
        6 => failed(),
        other => panic!("unexpected command {other}"),
    });
    let mut client = Client::connect_as(Backend::Winbind, fake.dir(), fake.uid()).unwrap();
    let err = client.groups_of("DOM\\alice").unwrap_err();
    assert!(matches!(err, Error::Failed), "{err:?}");
    assert_eq!(fake.commands(), [1, 6]);
}

#[test]
fn winbindd_maps_an_id_of_both_kinds() {
    use winbind::ok;
    let fake = winbind::Fake::answering(|request| match request.command() {
        26 if request.extra_text().starts_with("G70600") => ok(b"S-1-5-21-1-2-3-1105\n\0"),
        26 => ok(b"-\n\0"),
        other => panic!("unexpected command {other}"),
    });
    let mut client = Client::connect_as(Backend::Winbind, fake.dir(), fake.uid()).unwrap();
    let both = UnixId {
        kind: truenas_ds_client::IdKind::Both,
        id: 70600,
    };
    assert_eq!(
        client.ids_to_sids(&[both]).unwrap(),
        [Some(sid("S-1-5-21-1-2-3-1105"))]
    );
    assert_eq!(fake.commands(), [26, 26]);
}

#[test]
fn sssd_group_lists_gain_the_primary_group() {
    use sss::{passwd_entry, reply, results, words};
    let fake = sss::Fake::answering(|request| match request.command {
        0x11 if request.text() == "ghost" => Answer::Bytes(reply(0x11, &results(0, b""))),
        0x11 => {
            let name = request.text();
            let entry = passwd_entry(1, 70513, [&name, "x", "", "/", "/sh"]);
            Answer::Bytes(reply(0x11, &results(1, &entry)))
        }
        0x26 if request.text() == "carol" => Answer::Bytes(reply(0x26, &results(2, &words(&[70513, 70600])))),
        0x26 => Answer::Bytes(reply(0x26, &results(1, &words(&[70600])))),
        other => panic!("unexpected command {other:#x}"),
    });
    let mut client = Client::connect_as(Backend::Sss, fake.dir(), fake.uid()).unwrap();
    assert_eq!(client.backend(), Backend::Sss);
    assert!(client.sss().is_some() && client.winbind().is_none());

    let mut gids = client.groups_of("alice").unwrap().unwrap();
    gids.sort_unstable();
    assert_eq!(gids, [70513, 70600]);
    let mut gids = client.groups_of("carol").unwrap().unwrap();
    gids.sort_unstable();
    assert_eq!(gids, [70513, 70600]);
    assert_eq!(client.groups_of("ghost").unwrap(), None);
    assert_eq!(fake.commands(), [0x11, 0x26, 0x11, 0x26, 0x11]);
}

#[test]
fn sssd_maps_one_at_a_time() {
    use sss::{refusal, reply, results, words};
    let object = |command: u32, kind: u32, data: &[u8]| {
        let mut body = words(&[kind]);
        body.extend_from_slice(data);
        Answer::Bytes(reply(command, &results(1, &body)))
    };
    let fake = sss::Fake::answering(move |request| {
        let none = Answer::Bytes(reply(request.command, &results(0, b"")));
        match request.command {
            0x114 if request.text().ends_with("-1104") => object(0x114, 1, &words(&[70001])),
            0x114 if request.text() == "S-1-1-0" => Answer::Bytes(refusal(0x114, 22)),
            0x118 => match request.number() {
                70001 => object(0x118, 1, b"S-1-5-21-1-2-3-1104\0"),
                70002 => Answer::Bytes(refusal(0x118, 22)),
                70009 => Answer::Bytes(refusal(0x118, 5)),
                _ => none,
            },
            0x119 if request.number() == 70600 => object(0x119, 2, b"S-1-5-21-1-2-3-1105\0"),
            _ => none,
        }
    });
    let mut client = Client::connect_as(Backend::Sss, fake.dir(), fake.uid()).unwrap();
    let user = sid("S-1-5-21-1-2-3-1104");
    let group = sid("S-1-5-21-1-2-3-1105");

    assert_eq!(
        client
            .sids_to_ids(&[user.clone(), sid("S-1-5-21-9-9-9-9"), sid("S-1-1-0")])
            .unwrap(),
        [Some(UnixId::uid(70001)), None, None]
    );
    assert_eq!(fake.commands(), [0x114, 0x114, 0x114]);

    let ids = [
        UnixId::uid(70001),
        UnixId::uid(70002),
        UnixId::uid(70003),
        UnixId::gid(70600),
    ];
    assert_eq!(
        client.ids_to_sids(&ids).unwrap(),
        [Some(user), None, None, Some(group.clone())]
    );
    assert_eq!(fake.commands()[3..], [0x118, 0x118, 0x118, 0x119]);

    let both = UnixId {
        kind: truenas_ds_client::IdKind::Both,
        id: 70600,
    };
    assert_eq!(client.ids_to_sids(&[both]).unwrap(), [Some(group)]);
    assert_eq!(fake.commands()[7..], [0x118, 0x119]);

    let err = client.ids_to_sids(&[UnixId::uid(70009)]).unwrap_err();
    assert!(matches!(err, Error::Status(Status::Errno(5))), "{err:?}");
}

#[test]
fn what_sssd_alone_answers() {
    let fake =
        sss::Fake::answering(|request| Answer::Bytes(sss::reply(request.command, &sss::results(0, b""))));
    let mut client = Client::connect_as(Backend::Sss, fake.dir(), fake.uid()).unwrap();
    assert_eq!(client.domains().unwrap(), None);
    let err = client.account("alice", "sshd").unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::NotFound),
        "{err:?}"
    );
    assert_eq!(client.user_by_uid(1).unwrap(), None);
}

/// `Client::set_timeout`: the wait bounds the connection to the PAM responder that the handle opens at its
/// first account check, from the connect on, so a responder that never greets is given up after the wait.
#[test]
fn the_pam_connection_opens_under_the_handles_wait() {
    let fake =
        sss::Fake::answering(|request| Answer::Bytes(sss::reply(request.command, &sss::results(0, b""))));
    let _silent = UnixListener::bind(fake.dir().join("pam")).unwrap();
    let mut client = Client::connect_as(Backend::Sss, fake.dir(), fake.uid()).unwrap();
    client.set_timeout(Some(Duration::from_millis(300))).unwrap();
    let started = Instant::now();
    let err = client.account("alice", "sshd").unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::WouldBlock),
        "{err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// `Client::set_timeout`: a wait that the handle's connections refuse leaves the handle's wait as it was, so
/// the connection to the PAM responder that the handle opens later takes the wait that held before.
#[test]
fn a_refused_wait_is_not_kept() {
    let fake =
        sss::Fake::answering(|request| Answer::Bytes(sss::reply(request.command, &sss::results(0, b""))));
    let responder = sss::pam_once(UnixListener::bind(fake.dir().join("pam")).unwrap());
    let mut client = Client::connect_as(Backend::Sss, fake.dir(), fake.uid()).unwrap();
    let err = client.set_timeout(Some(Duration::ZERO)).unwrap_err();
    assert!(
        matches!(&err, Error::Io(io) if io.kind() == ErrorKind::InvalidInput),
        "{err:?}"
    );
    let checked = client.account("alice", "sshd").unwrap().unwrap();
    assert_eq!(checked.status, PamStatus::Success);
    responder.join().unwrap();
}

#[test]
fn winbindd_groups_behind_the_handle() {
    use winbind::{failed, ok, response, text_at, u32_at};
    let sent = Arc::new(AtomicU32::new(0));
    let counter = sent.clone();
    let fake = winbind::Fake::answering(move |request| match request.command() {
        10 | 11 => ok(b""),
        12 if counter.fetch_add(1, Ordering::SeqCst) == 0 => {
            // The group's name, its gid at 512 and one member, whose name follows the structure.
            let mut data = u32_at(u32_at(text_at(vec![0; 524], 0, "DOM\\staff"), 512, 70513), 516, 1);
            data.extend_from_slice(b"DOM\\alice\0");
            Answer::Bytes(u32_at(response(2, &data), 8, 1))
        }
        12 => failed(),
        other => panic!("unexpected command {other}"),
    });
    let mut client = Client::connect_as(Backend::Winbind, fake.dir(), fake.uid()).unwrap();
    let groups: Vec<_> = client.groups().unwrap().map(|entry| entry.unwrap()).collect();
    assert_eq!(groups.len(), 1);
    assert_eq!((groups[0].name.as_str(), groups[0].gid), ("DOM\\staff", 70513));
    assert_eq!(groups[0].members, ["DOM\\alice"]);
    assert_eq!(fake.commands(), [10, 12, 12, 11]);
}

#[test]
fn sssd_groups_behind_the_handle() {
    use sss::{group_entry, reply, results};
    let sent = Arc::new(AtomicU32::new(0));
    let counter = sent.clone();
    let fake = sss::Fake::answering(move |request| match request.command {
        0x23 | 0x25 => Answer::Bytes(reply(request.command, b"")),
        0x24 if counter.fetch_add(1, Ordering::SeqCst) == 0 => {
            let entry = group_entry(70600, "ops", &["alice", "bob"]);
            Answer::Bytes(reply(0x24, &results(1, &entry)))
        }
        0x24 => Answer::Bytes(reply(0x24, &results(0, b""))),
        other => panic!("unexpected command {other:#x}"),
    });
    let mut client = Client::connect_as(Backend::Sss, fake.dir(), fake.uid()).unwrap();
    let groups: Vec<_> = client.groups().unwrap().map(|entry| entry.unwrap()).collect();
    assert_eq!(groups.len(), 1);
    assert_eq!((groups[0].name.as_str(), groups[0].gid), ("ops", 70600));
    assert_eq!(groups[0].members, ["alice", "bob"]);
    assert_eq!(fake.commands(), [0x23, 0x24, 0x24, 0x25]);
}
