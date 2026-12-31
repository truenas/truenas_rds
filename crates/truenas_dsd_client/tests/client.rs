// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The client against a scripted daemon: what it asks and gives, how long it waits, and when it connects.

use std::io::{ErrorKind, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, listen, socket};
use truenas_dsd_client::wire::{Answer, Call, Outcome, Reply, Request, decode, encode};
use truenas_dsd_client::{Client, Domain, Error, Group, Key, Page, Range, Refusal, User};
use truenas_testkit::framed::Server;

const LIMIT: Duration = Duration::from_secs(120);
const SHORT: Duration = Duration::from_millis(300);

const ANN: User<'static> = User {
    domain: "ad.test",
    name: "AD\\ann",
    uid: 11104,
    gid: 10513,
    gecos: "Ann",
    home: "/var/empty",
    shell: "/bin/sh",
    display_name: None,
    principal: None,
    sid: Some("S-1-5-21-1-2-3-1104"),
    uuid: None,
};

fn staff(members: Vec<&str>) -> Group<'_> {
    Group {
        domain: "ds.test",
        name: "staff",
        gid: 3001,
        sid: None,
        uuid: None,
        members,
    }
}

fn reply(message: &[u8], outcome: impl FnOnce(Call<'_>) -> Outcome<'static>) -> Vec<u8> {
    let request: Request<'_> = decode(message).unwrap();
    let mut reply = Vec::new();
    encode(&Reply::to(request.head.id, outcome(request.call)), &mut reply).unwrap();
    reply
}

fn ann(message: &[u8]) -> Vec<u8> {
    reply(message, |_| Outcome::Answer(Answer::User(Some(ANN))))
}

fn answering(reply: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Server {
    Server::new(move |message, stream| stream.write_all(&reply(message)).is_ok())
}

fn client(path: &Path) -> Client {
    Client::new(path, LIMIT)
}

fn kind(err: Error) -> ErrorKind {
    match err {
        Error::Io(err) => err.kind(),
        err => panic!("{err:?}"),
    }
}

fn malformed(err: Error) -> String {
    match err {
        Error::Malformed(why) => why,
        err => panic!("{err:?}"),
    }
}

#[test]
fn what_each_call_asks_and_gives() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    let daemon = answering(move |message| {
        seen.lock().unwrap().push(message.to_vec());
        reply(message, |call| {
            Outcome::Answer(match call {
                Call::Domains => Answer::Domains(vec![Domain { name: "ad.test" }]),
                Call::User(Key::Id(0)) => Answer::User(None),
                Call::User(_) => Answer::User(Some(ANN)),
                Call::Group(Key::Id(0)) => Answer::Group(None),
                Call::Group(_) => Answer::Group(Some(staff(vec!["ann", "bo"]))),
                Call::Users(_) => Answer::Users(Page {
                    entries: vec![ANN],
                    next: Some("AD\\ann"),
                }),
                Call::Groups(_) => Answer::Groups(Page {
                    entries: vec![staff(Vec::new())],
                    next: None,
                }),
                Call::UserGids(Key::Id(0)) => Answer::UserGids(None),
                Call::UserGids(Key::Id(1)) => Answer::UserGids(Some(Vec::new())),
                Call::UserGids(_) => Answer::UserGids(Some(vec![10513, 3001, 3002])),
            })
        })
    });
    let mut client = client(&daemon.path());
    let range = Range {
        after: "a",
        prefix: "A",
        limit: 1,
    };
    assert_eq!(client.domains().unwrap(), [Domain { name: "ad.test" }]);
    assert_eq!(client.user(Key::Name("AD\\ann")).unwrap(), Some(ANN));
    assert_eq!(client.user(Key::Id(0)).unwrap(), None);
    assert_eq!(
        client.group(Key::Sid("S-1-1-0")).unwrap(),
        Some(staff(vec!["ann", "bo"]))
    );
    assert_eq!(client.group(Key::Id(0)).unwrap(), None);
    let page = client.users(range).unwrap();
    assert_eq!((&page.entries[..], page.next), (&[ANN][..], Some("AD\\ann")));
    let page = client.groups(range).unwrap();
    assert_eq!((&page.entries[..], page.next), (&[staff(Vec::new())][..], None));
    assert_eq!(
        client.user_gids(Key::Name("AD\\ann")).unwrap(),
        Some(vec![10513, 3001, 3002])
    );
    assert_eq!(client.user_gids(Key::Id(1)).unwrap(), Some(Vec::new()));
    assert_eq!(client.user_gids(Key::Id(0)).unwrap(), None);

    let asked = asked.lock().unwrap();
    let asked: Vec<Request<'_>> = asked.iter().map(|message| decode(message).unwrap()).collect();
    let calls = [
        Call::Domains,
        Call::User(Key::Name("AD\\ann")),
        Call::User(Key::Id(0)),
        Call::Group(Key::Sid("S-1-1-0")),
        Call::Group(Key::Id(0)),
        Call::Users(range),
        Call::Groups(range),
        Call::UserGids(Key::Name("AD\\ann")),
        Call::UserGids(Key::Id(1)),
        Call::UserGids(Key::Id(0)),
    ];
    assert_eq!(asked.len(), calls.len());
    for (at, (request, call)) in asked.iter().zip(calls).enumerate() {
        assert_eq!((request.head.version, request.call), (1, call));
        assert!(asked[..at].iter().all(|before| before.head.id != request.head.id));
    }
    assert_eq!(daemon.connections(), 1);
}

#[test]
fn an_answer_that_comes_in_pieces() {
    let names: Vec<String> = (0..100_000).map(|number| format!("user{number:06}")).collect();
    let names: &'static [String] = names.leak();
    let members = || names.iter().map(String::as_str).collect::<Vec<_>>();
    let daemon = answering(move |message| {
        reply(message, |call| {
            Outcome::Answer(match call {
                Call::Group(_) => Answer::Group(Some(staff(members()))),
                _ => Answer::User(Some(ANN)),
            })
        })
    });
    let mut client = client(&daemon.path());
    for _ in 0..2 {
        assert_eq!(client.group(Key::Id(3001)).unwrap(), Some(staff(members())));
        assert_eq!(client.user(Key::Id(11104)).unwrap(), Some(ANN));
    }
    assert_eq!(daemon.connections(), 1);
}

#[test]
fn a_connection_that_the_daemon_closed_is_replaced() {
    let daemon = Server::new(|message, stream| {
        stream.write_all(&ann(message)).unwrap();
        false
    });
    let mut client = client(&daemon.path());
    for connections in 1..=3 {
        assert_eq!(client.user(Key::Id(11104)).unwrap(), Some(ANN));
        assert_eq!(daemon.connections(), connections);
    }
}

#[test]
fn a_new_connection_that_closes_unanswered() {
    let daemon = Server::new(|_, _| false);
    let mut client = client(&daemon.path());
    assert_eq!(
        kind(client.user(Key::Id(1)).unwrap_err()),
        ErrorKind::ConnectionReset
    );
    assert_eq!(daemon.connections(), 1);
}

#[test]
fn an_answer_that_is_cut_off() {
    let daemon = Server::new(|message, stream| {
        let whole = ann(message);
        stream.write_all(&whole[..whole.len() - 1]).unwrap();
        false
    });
    let mut client = client(&daemon.path());
    assert_eq!(
        kind(client.user(Key::Id(1)).unwrap_err()),
        ErrorKind::ConnectionReset
    );
    assert_eq!(daemon.connections(), 1);
}

#[test]
fn where_no_daemon_listens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("socket");
    let mut client = client(&path);
    assert_eq!(kind(client.domains().unwrap_err()), ErrorKind::NotFound);
    drop(UnixListener::bind(&path).unwrap());
    assert_eq!(kind(client.domains().unwrap_err()), ErrorKind::ConnectionRefused);
    let daemon = answering(ann);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(daemon.path(), &path).unwrap();
    assert_eq!(client.user(Key::Id(1)).unwrap(), Some(ANN));
}

#[test]
fn an_empty_path_is_refused() {
    let mut client = Client::new("", SHORT);
    for _ in 0..2 {
        assert_eq!(kind(client.domains().unwrap_err()), ErrorKind::InvalidInput);
    }
}

#[test]
fn a_call_ends_within_the_timeout() {
    let timed_out = |path: &Path| {
        let began = Instant::now();
        let failed = Client::new(path, SHORT).user(Key::Id(1)).unwrap_err();
        let took = began.elapsed();
        assert_eq!(kind(failed), ErrorKind::TimedOut);
        assert!((SHORT..LIMIT / 2).contains(&took), "{took:?}");
    };
    let silent = Server::new(|_, _| true);
    timed_out(&silent.path());

    let slow = Server::new(|message, stream| {
        ann(message).iter().all(|byte| {
            thread::sleep(SHORT / 20);
            stream.write_all(&[*byte]).is_ok()
        })
    });
    timed_out(&slow.path());

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("socket");
    let full = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    bind(&full, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    listen(&full, 0).unwrap();
    let _queued = std::os::unix::net::UnixStream::connect(&path).unwrap();
    timed_out(&path);

    let daemon = answering(ann);
    let mut hasty = Client::new(daemon.path(), Duration::ZERO);
    assert_eq!(kind(hasty.user(Key::Id(1)).unwrap_err()), ErrorKind::TimedOut);
    let mut patient = Client::new(daemon.path(), Duration::MAX);
    assert_eq!(patient.user(Key::Id(1)).unwrap(), Some(ANN));
}

#[test]
fn a_call_that_follows_a_slow_one() {
    let daemon = Server::new(|message, stream| {
        ann(message).chunks(100).all(|piece| {
            thread::sleep(Duration::from_millis(5));
            stream.write_all(piece).is_ok()
        })
    });
    for timeout in [LIMIT, SHORT, Duration::from_secs(1)] {
        let mut client = Client::new(daemon.path(), timeout);
        for _ in 0..100 {
            assert_eq!(client.user(Key::Id(1)).unwrap(), Some(ANN));
        }
    }
    assert_eq!(daemon.connections(), 3);
}

#[test]
fn an_answer_that_comes_too_late_is_no_other_calls() {
    let (late, held) = mpsc::channel::<()>();
    let held = Mutex::new(Some(held));
    let daemon = Server::new(move |message, stream| {
        let first = held.lock().unwrap().take();
        if let Some(held) = first {
            held.recv().unwrap();
            let _ = stream.write_all(&reply(message, |_| Outcome::Answer(Answer::User(None))));
            return true;
        }
        stream.write_all(&ann(message)).is_ok()
    });
    let mut client = Client::new(daemon.path(), SHORT);
    assert_eq!(kind(client.user(Key::Id(1)).unwrap_err()), ErrorKind::TimedOut);
    late.send(()).unwrap();
    let mut patient = Client::new(daemon.path(), LIMIT);
    assert_eq!(patient.user(Key::Id(1)).unwrap(), Some(ANN));
    let next = loop {
        match client.user(Key::Id(1)) {
            Ok(user) => break user,
            Err(err) => assert_eq!(kind(err), ErrorKind::TimedOut),
        }
    };
    assert_eq!(next, Some(ANN));
}

/// `dsd_reply` and the head of `truenas_dsd.x`.
#[test]
fn a_reply_that_is_none_to_the_request() {
    let refused = |change: fn(Vec<u8>) -> Vec<u8>| {
        let daemon = answering(move |message| change(ann(message)));
        let mut client = client(&daemon.path());
        let err = client.user(Key::Id(1)).unwrap_err();
        assert!(client.user(Key::Id(1)).is_err());
        assert_eq!(daemon.connections(), 2, "{err}");
        err
    };
    assert_eq!(
        malformed(refused(|mut reply| {
            reply[8] ^= 1; // the first byte of id
            reply
        })),
        "it answers another request"
    );
    assert!(matches!(
        refused(|mut reply| {
            reply[7] = 2; // the last byte of vers
            reply
        }),
        Error::Version(2)
    ));
    assert_eq!(
        malformed(refused(|mut reply| {
            reply.extend([0; 4]);
            reply
        })),
        "bytes follow it"
    );
    assert_eq!(
        malformed(refused(|mut reply| {
            reply[..4].copy_from_slice(&[4, 0, 0, 1]); // the length, a byte over 64 MiB
            reply
        })),
        "it takes 67108865 bytes"
    );
    assert_eq!(malformed(refused(|_| vec![0; 4])), "it is too short");
    malformed(refused(|_| b"\x00\x00\x00\x04abcd".to_vec()));
    malformed(refused(|mut reply| {
        reply[15] = 11; // the last byte of status
        reply
    }));
}

/// `dsd_answer` is of the kind of the call.
#[test]
fn an_answer_of_another_kind() {
    let daemon = answering(ann);
    let mut client = client(&daemon.path());
    let why = "it is of another kind than the request";
    assert_eq!(malformed(client.domains().unwrap_err()), why);
    assert_eq!(malformed(client.group(Key::Id(1)).unwrap_err()), why);
    assert_eq!(malformed(client.users(Range::default()).unwrap_err()), why);
    assert_eq!(malformed(client.groups(Range::default()).unwrap_err()), why);
    assert_eq!(malformed(client.user_gids(Key::Id(1)).unwrap_err()), why);
    assert_eq!(client.user(Key::Id(1)).unwrap(), Some(ANN));
}

#[test]
fn a_request_that_is_refused() {
    let daemon = answering(|message| {
        reply(message, |call| match call {
            Call::User(_) => Outcome::Refused(Refusal::Unavailable, "no build has been kept"),
            _ => Outcome::Answer(Answer::Domains(Vec::new())),
        })
    });
    let mut client = client(&daemon.path());
    let err = client.user(Key::Id(1)).unwrap_err();
    assert_eq!(err.to_string(), "no build has been kept");
    let Error::Refused { refusal, reason } = err else {
        panic!("{err:?}");
    };
    assert_eq!(
        (refusal, &reason[..]),
        (Refusal::Unavailable, "no build has been kept")
    );
    assert!(client.domains().unwrap().is_empty());
    assert_eq!(daemon.connections(), 1);
}

/// `DSD_REQUEST_MAX`. The request takes its vers, id, op, kind of key and length of the name beside the name.
#[test]
fn the_longest_request() {
    let daemon = answering(ann);
    let mut client = client(&daemon.path());
    let longest = "n".repeat((64 << 10) - 5 * 4);
    assert_eq!(client.user(Key::Name(&longest)).unwrap(), Some(ANN));
    let longer = "n".repeat(longest.len() + 1);
    assert!(matches!(client.user(Key::Name(&longer)), Err(Error::TooLong)));
    assert_eq!(client.user(Key::Name("n")).unwrap(), Some(ANN));
    assert_eq!(daemon.connections(), 1);
}

#[test]
fn what_an_error_says() {
    let said = [
        (Error::TooLong, "the request is longer than the daemon takes"),
        (Error::Version(2), "the daemon speaks version 2 of the protocol"),
        (
            Error::Malformed("it is too short".to_owned()),
            "the daemon's reply is malformed: it is too short",
        ),
    ];
    for (err, text) in said {
        assert_eq!(err.to_string(), text);
        assert!(std::error::Error::source(&err).is_none());
    }
    let err = Error::Io(std::io::Error::other("gone"));
    assert_eq!(err.to_string(), "the daemon's socket: gone");
    assert!(std::error::Error::source(&err).is_some());
}

/// errno(3) names what each number stands for.
#[test]
fn the_errno_of_an_error() {
    let refused = |refusal| Error::Refused {
        refusal,
        reason: String::new(),
    };
    let io = std::io::Error::from_raw_os_error;
    let errors = [
        (Error::Io(io(libc::ENOENT)), libc::ENOENT),
        (Error::Io(io(libc::ETIMEDOUT)), libc::ETIMEDOUT),
        (Error::Io(std::io::Error::other("gone")), libc::EIO),
        (Error::TooLong, libc::EINVAL),
        (Error::Version(2), libc::EPROTONOSUPPORT),
        (Error::Malformed(String::new()), libc::EPROTO),
        (refused(Refusal::BadVersion), libc::EPROTONOSUPPORT),
        (refused(Refusal::BadRequest), libc::EPROTO),
        (refused(Refusal::BadArgument), libc::EINVAL),
        (refused(Refusal::Unavailable), libc::EAGAIN),
        (refused(Refusal::Ambiguous), libc::ENOTUNIQ),
        (refused(Refusal::Unconfirmed), libc::ENOTUNIQ),
        (refused(Refusal::Stopping), libc::EAGAIN),
        (refused(Refusal::Failed), libc::EIO),
        (refused(Refusal::TooLarge), libc::EMSGSIZE),
        (refused(Refusal::Unasked), libc::EAGAIN),
    ];
    for (err, errno) in errors {
        assert_eq!(err.errno(), errno, "{err:?}");
    }
}
