// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A scripted daemon that speaks the protocol of `truenas_dsd_client`, for the suites of that client's users.
//!
//! The daemon has three users, of whom the first has three gids, the second one and the third none, and three
//! groups. It gives two entries to a page where the range gives no limit. A name in a request can ask for
//! something else, whether the request is for a user, a group or a user's gids.
//!
//! | Name | What the daemon does |
//! | --- | --- |
//! | that of a [`Refusal`] | refuses the request for that reason |
//! | `silent` | answers nothing |
//! | `closed` | closes the connection |
//! | `garbled` | answers with bytes that are no reply |
//! | `newer` | answers in a later version of the protocol |
//! | `held` | answers once a request names `release` |
//! | `is held` | gives a user while `held` waits |

use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use truenas_dsd_client::wire::{self, Answer, Call, Head, Outcome, Reply, Request};
use truenas_dsd_client::{Domain, Group, Key, Page, Range, Refusal, User};

use crate::framed::Server;

const USERS: [User<'static>; 3] = [
    User {
        domain: "ad.test",
        name: "AD\\ann",
        uid: 11104,
        gid: 10513,
        gecos: "Ann Ås",
        home: "/home/AD/ann",
        shell: "/bin/sh",
        display_name: Some("Ann Ås"),
        principal: Some("ann@AD.TEST"),
        sid: Some("S-1-5-21-1-2-3-1104"),
        uuid: Some("6f1c0f5e-0d5b-4c4e-9a53-0a1b2c3d4e5f"),
    },
    User {
        domain: "ad.test",
        name: "AD\\bo",
        uid: 4294967294,
        gid: 10513,
        gecos: "",
        home: "/",
        shell: "",
        display_name: Some(""),
        principal: None,
        sid: Some("S-1-5-21-1-2-3-1105"),
        uuid: None,
    },
    User {
        domain: "ds.test",
        name: "cy",
        uid: 3001,
        gid: 3000,
        gecos: "Cy",
        home: "/home/cy",
        shell: "/bin/bash",
        display_name: None,
        principal: None,
        sid: None,
        uuid: None,
    },
];

fn groups() -> Vec<Group<'static>> {
    vec![
        Group {
            domain: "ad.test",
            name: "AD\\admins",
            gid: 10512,
            sid: Some("S-1-5-21-1-2-3-512"),
            uuid: None,
            members: vec!["AD\\ann"],
        },
        Group {
            domain: "ad.test",
            name: "AD\\staff",
            gid: 10513,
            sid: Some("S-1-5-21-1-2-3-513"),
            uuid: Some("0f0e0d0c-0b0a-4908-8706-050403020100"),
            members: vec!["AD\\ann", "AD\\bo"],
        },
        Group {
            domain: "ds.test",
            name: "nobody",
            gid: 3000,
            sid: None,
            uuid: None,
            members: Vec::new(),
        },
    ]
}

const REFUSALS: [Refusal; 10] = [
    Refusal::BadVersion,
    Refusal::BadRequest,
    Refusal::BadArgument,
    Refusal::Unavailable,
    Refusal::Ambiguous,
    Refusal::Unconfirmed,
    Refusal::Stopping,
    Refusal::Failed,
    Refusal::TooLarge,
    Refusal::Unasked,
];

fn user(key: Key<'_>) -> Option<User<'static>> {
    USERS.into_iter().find(|user| match key {
        Key::Name(name) => user.name == name,
        Key::Id(uid) => user.uid == uid,
        Key::Sid(sid) => user.sid == Some(sid),
        Key::Uuid(uuid) => user.uuid == Some(uuid),
    })
}

fn group(groups: &[Group<'static>], key: Key<'_>) -> Option<Group<'static>> {
    let found = groups.iter().find(|group| match key {
        Key::Name(name) => group.name == name,
        Key::Id(gid) => group.gid == gid,
        Key::Sid(sid) => group.sid == Some(sid),
        Key::Uuid(uuid) => group.uuid == Some(uuid),
    });
    found.cloned()
}

fn gids(user: &User<'_>) -> Vec<u32> {
    match user.name {
        "AD\\ann" => vec![10513, 10512, 4294967295],
        "AD\\bo" => vec![10513],
        _ => Vec::new(),
    }
}

fn page<T: Clone>(entries: &[T], name: impl Fn(&T) -> &'static str, range: Range<'_>) -> Page<'static, T> {
    let mut entries: Vec<T> = entries
        .iter()
        .filter(|entry| name(entry) > range.after && name(entry).starts_with(range.prefix))
        .cloned()
        .collect();
    let limit = if range.limit == 0 { 2 } else { range.limit as usize };
    let more = entries.len() > limit;
    entries.truncate(limit);
    let next = entries.last().map(name).filter(|_| more);
    Page { entries, next }
}

fn said(call: &Call<'_>) -> String {
    let key = |key: &Key<'_>| match key {
        Key::Name(name) => format!("named {name}"),
        Key::Id(id) => format!("of id {id}"),
        Key::Sid(sid) => format!("of SID {sid}"),
        Key::Uuid(uuid) => format!("of UUID {uuid}"),
    };
    match call {
        Call::Domains => "the domains".to_owned(),
        Call::User(user) => format!("the user {}", key(user)),
        Call::Group(group) => format!("the group {}", key(group)),
        Call::UserGids(user) => format!("the gids of the user {}", key(user)),
        Call::Users(range) => format!("users after {:?}", range.after),
        Call::Groups(range) => format!("groups after {:?}", range.after),
    }
}

/// The daemon, which answers for as long as the process runs.
#[derive(Debug)]
pub struct Daemon {
    server: Server,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Daemon {
    /// Start a daemon that has the groups `more` beside its own.
    pub fn new(more: impl IntoIterator<Item = Group<'static>>) -> Daemon {
        let mut groups = groups();
        groups.extend(more);
        groups.sort_by_key(|group| group.name);
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::clone(&asked);
        let (held, released) = (AtomicBool::new(false), AtomicBool::new(false));
        let server = Server::new(move |message, stream| {
            let Request { head, call } = wire::decode(message).expect("a request");
            heard.lock().expect("what was asked").push(said(&call));
            let name = match call {
                Call::User(Key::Name(name))
                | Call::Group(Key::Name(name))
                | Call::UserGids(Key::Name(name)) => name,
                _ => "",
            };
            let mut version = head.version;
            match name {
                "silent" => return true,
                "closed" => return false,
                "garbled" => {
                    let mut garbled = 12u32.to_be_bytes().to_vec();
                    garbled.extend(message[..8].iter().chain(&[0xff; 4]));
                    return stream.write_all(&garbled).is_ok();
                }
                "newer" => version = 2,
                "held" => {
                    held.store(true, Ordering::SeqCst);
                    while !released.load(Ordering::SeqCst) {
                        thread::sleep(Duration::from_millis(1));
                    }
                }
                "release" => released.store(true, Ordering::SeqCst),
                _ => {}
            }
            let answer = match call {
                Call::Domains => {
                    Answer::Domains(vec![Domain { name: "ad.test" }, Domain { name: "ds.test" }])
                }
                Call::User(Key::Name("is held")) => {
                    Answer::User(held.load(Ordering::SeqCst).then_some(USERS[0]))
                }
                Call::User(key) => Answer::User(user(key)),
                Call::Group(key) => Answer::Group(group(&groups, key)),
                Call::Users(range) => Answer::Users(page(&USERS, |user| user.name, range)),
                Call::Groups(range) => Answer::Groups(page(&groups, |group| group.name, range)),
                Call::UserGids(key) => Answer::UserGids(user(key).as_ref().map(gids)),
            };
            let refusal = REFUSALS
                .into_iter()
                .find(|refusal| format!("{refusal:?}") == name);
            let reply = Reply {
                head: Head { version, ..head },
                outcome: match refusal {
                    Some(refusal) => Outcome::Refused(refusal, "refused as asked"),
                    None => Outcome::Answer(answer),
                },
            };
            let mut bytes = Vec::new();
            wire::encode(&reply, &mut bytes).expect("a reply");
            stream.write_all(&bytes).is_ok()
        });
        Daemon { server, asked }
    }

    /// The path of the daemon's socket.
    pub fn path(&self) -> PathBuf {
        self.server.path()
    }

    /// How many connections the daemon has taken so far.
    pub fn connections(&self) -> usize {
        self.server.connections()
    }

    /// What the daemon was asked so far, in the order that it was asked, such as `the user named cy`,
    /// `the gids of the user of id 3001` and `groups after ""`.
    pub fn asked(&self) -> Vec<String> {
        self.asked.lock().expect("what was asked").clone()
    }
}
