// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The messages, held to bytes written out by hand from `truenas_dsd.x` as RFC 4506 encodes it.

use truenas_dsd_client::wire::{
    Answer, Call, Domain, Group, Head, Key, LENGTH, Outcome, Page, PageWriter, REPLY_MAX, REQUEST_MAX, Range,
    Refusal, Reply, Request, User, VERSION, decode, encode, head, length, size,
};

const ANN: User<'static> = User {
    domain: "ad.test",
    name: "AD\\ann",
    uid: 11104,
    gid: 10513,
    gecos: "Ann",
    home: "/var/empty",
    shell: "/bin/sh",
    display_name: Some("Ann Lee"),
    principal: Some("ann@AD.TEST"),
    sid: Some("S-1-5-21-1-2-3-1104"),
    uuid: Some("f81d4fae-7dec-11d0-a765-00a0c91e6bf6"),
};

const ANN_BYTES: &[&[u8]] = &[
    b"\x00\x00\x00\x07ad.test\x00",                             // domain
    b"\x00\x00\x00\x06AD\\ann\x00\x00",                         // name
    b"\x00\x00\x2b\x60",                                        // uid
    b"\x00\x00\x29\x11",                                        // gid
    b"\x00\x00\x00\x03Ann\x00",                                 // gecos
    b"\x00\x00\x00\x0a/var/empty\x00\x00",                      // home
    b"\x00\x00\x00\x07/bin/sh\x00",                             // shell
    b"\x00\x00\x00\x01\x00\x00\x00\x07Ann Lee\x00",             // display_name
    b"\x00\x00\x00\x01\x00\x00\x00\x0bann@AD.TEST\x00",         // principal
    b"\x00\x00\x00\x01\x00\x00\x00\x13S-1-5-21-1-2-3-1104\x00", // sid
    b"\x00\x00\x00\x01\x00\x00\x00\x24f81d4fae-7dec-11d0-a765-00a0c91e6bf6", // uuid
];

const BO: User<'static> = User {
    domain: "ds.test",
    name: "bo",
    uid: 2002,
    gid: 3001,
    gecos: "",
    home: "/home/bo",
    shell: "/bin/zsh",
    display_name: None,
    principal: None,
    sid: None,
    uuid: None,
};

const BO_BYTES: &[&[u8]] = &[
    b"\x00\x00\x00\x07ds.test\x00", // domain
    b"\x00\x00\x00\x02bo\x00\x00",  // name
    b"\x00\x00\x07\xd2",            // uid
    b"\x00\x00\x0b\xb9",            // gid
    b"\x00\x00\x00\x00",            // gecos
    b"\x00\x00\x00\x08/home/bo",    // home
    b"\x00\x00\x00\x08/bin/zsh",    // shell
    b"\x00\x00\x00\x00",            // display_name
    b"\x00\x00\x00\x00",            // principal
    b"\x00\x00\x00\x00",            // sid
    b"\x00\x00\x00\x00",            // uuid
];

fn staff() -> Group<'static> {
    Group {
        domain: "ds.test",
        name: "staff",
        gid: 3001,
        sid: None,
        uuid: Some("f81d4fae-7dec-11d0-a765-00a0c91e6bf6"),
        members: vec!["ann", "bo"],
    }
}

const STAFF_BYTES: &[&[u8]] = &[
    b"\x00\x00\x00\x07ds.test\x00",       // domain
    b"\x00\x00\x00\x05staff\x00\x00\x00", // name
    b"\x00\x00\x0b\xb9",                  // gid
    b"\x00\x00\x00\x00",                  // sid
    b"\x00\x00\x00\x01\x00\x00\x00\x24f81d4fae-7dec-11d0-a765-00a0c91e6bf6", // uuid
    b"\x00\x00\x00\x02",                  // members
    b"\x00\x00\x00\x03ann\x00",
    b"\x00\x00\x00\x02bo\x00\x00",
];

fn users(entries: Vec<User<'static>>, next: Option<&'static str>) -> Answer<'static> {
    Answer::Users(Page { entries, next })
}

fn groups(entries: Vec<Group<'static>>, next: Option<&'static str>) -> Answer<'static> {
    Answer::Groups(Page { entries, next })
}

/// The replies of the suite with the bytes of each `dsd_outcome`.
fn outcomes() -> Vec<(Outcome<'static>, Vec<u8>)> {
    let answers = [
        (
            Answer::Domains(vec![Domain { name: "ad.test" }, Domain { name: "ds.test" }]),
            [
                b"\x00\x00\x00\x01".to_vec(), // op, DSD_DOMAINS
                b"\x00\x00\x00\x02".to_vec(), // domains
                b"\x00\x00\x00\x07ad.test\x00".to_vec(),
                b"\x00\x00\x00\x07ds.test\x00".to_vec(),
            ]
            .concat(),
        ),
        (
            Answer::User(Some(ANN)),
            [&b"\x00\x00\x00\x02\x00\x00\x00\x01"[..], &ANN_BYTES.concat()].concat(),
        ),
        (Answer::User(None), b"\x00\x00\x00\x02\x00\x00\x00\x00".to_vec()),
        (
            Answer::Group(Some(staff())),
            [&b"\x00\x00\x00\x03\x00\x00\x00\x01"[..], &STAFF_BYTES.concat()].concat(),
        ),
        (Answer::Group(None), b"\x00\x00\x00\x03\x00\x00\x00\x00".to_vec()),
        (
            users(vec![ANN, BO], Some("bo")),
            [
                &b"\x00\x00\x00\x04"[..], // op, DSD_USERS
                b"\x00\x00\x00\x02",      // entries
                &ANN_BYTES.concat(),
                &BO_BYTES.concat(),
                b"\x00\x00\x00\x01\x00\x00\x00\x02bo\x00\x00", // next
            ]
            .concat(),
        ),
        (
            users(Vec::new(), None),
            b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        ),
        (
            groups(vec![staff()], None),
            [
                &b"\x00\x00\x00\x05"[..], // op, DSD_GROUPS
                b"\x00\x00\x00\x01",      // entries
                &STAFF_BYTES.concat(),
                b"\x00\x00\x00\x00", // next
            ]
            .concat(),
        ),
        (
            Answer::UserGids(Some(vec![3001, 2, u32::MAX])),
            [
                &b"\x00\x00\x00\x06"[..], // op, DSD_USER_GIDS
                b"\x00\x00\x00\x01",      // gids, which are present
                b"\x00\x00\x00\x03",      // how many
                b"\x00\x00\x0b\xb9",
                b"\x00\x00\x00\x02",
                b"\xff\xff\xff\xff",
            ]
            .concat(),
        ),
        (
            Answer::UserGids(Some(Vec::new())),
            b"\x00\x00\x00\x06\x00\x00\x00\x01\x00\x00\x00\x00".to_vec(),
        ),
        (
            Answer::UserGids(None),
            b"\x00\x00\x00\x06\x00\x00\x00\x00".to_vec(),
        ),
    ];
    let answers = answers.into_iter().map(|(answer, bytes)| {
        let bytes = [&b"\x00\x00\x00\x00"[..], &bytes].concat(); // status, DSD_OK
        (Outcome::Answer(answer), bytes)
    });
    let refusals = [
        (Refusal::BadVersion, b"\x00\x00\x00\x01"),
        (Refusal::BadRequest, b"\x00\x00\x00\x02"),
        (Refusal::BadArgument, b"\x00\x00\x00\x03"),
        (Refusal::Unavailable, b"\x00\x00\x00\x04"),
        (Refusal::Ambiguous, b"\x00\x00\x00\x05"),
        (Refusal::Unconfirmed, b"\x00\x00\x00\x06"),
        (Refusal::Stopping, b"\x00\x00\x00\x07"),
        (Refusal::Failed, b"\x00\x00\x00\x08"),
        (Refusal::TooLarge, b"\x00\x00\x00\x09"),
        (Refusal::Unasked, b"\x00\x00\x00\x0a"),
    ];
    let refusals = refusals.into_iter().map(|(refusal, status)| {
        let bytes = [&status[..], b"\x00\x00\x00\x02no\x00\x00"].concat(); // status, reason
        (Outcome::Refused(refusal, "no"), bytes)
    });
    answers.chain(refusals).collect()
}

/// `dsd_request` and RFC 4506 §4.1, §4.2, §4.11 and §4.15.
#[test]
fn requests() {
    let range = Range {
        after: "ann",
        prefix: "AD\\",
        limit: 500,
    };
    let cases: [(Call<'_>, &[u8]); 11] = [
        (Call::Domains, b"\x00\x00\x00\x01"),
        (
            Call::User(Key::Name("AD\\ann")),
            b"\x00\x00\x00\x02\x00\x00\x00\x01\x00\x00\x00\x06AD\\ann\x00\x00",
        ),
        (
            Call::User(Key::Id(u32::MAX)),
            b"\x00\x00\x00\x02\x00\x00\x00\x02\xff\xff\xff\xff",
        ),
        (
            Call::User(Key::Sid("S-1-1-0")),
            b"\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x07S-1-1-0\x00",
        ),
        (
            Call::User(Key::Uuid("u")),
            b"\x00\x00\x00\x02\x00\x00\x00\x04\x00\x00\x00\x01u\x00\x00\x00",
        ),
        (
            Call::Group(Key::Id(3001)),
            b"\x00\x00\x00\x03\x00\x00\x00\x02\x00\x00\x0b\xb9",
        ),
        (
            Call::Users(range),
            b"\x00\x00\x00\x04\x00\x00\x00\x03ann\x00\x00\x00\x00\x03AD\\\x00\x00\x00\x01\xf4",
        ),
        (
            Call::Users(Range::default()),
            b"\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        ),
        (
            Call::Groups(range),
            b"\x00\x00\x00\x05\x00\x00\x00\x03ann\x00\x00\x00\x00\x03AD\\\x00\x00\x00\x01\xf4",
        ),
        (
            Call::UserGids(Key::Name("bo")),
            b"\x00\x00\x00\x06\x00\x00\x00\x01\x00\x00\x00\x02bo\x00\x00",
        ),
        (
            Call::UserGids(Key::Id(2002)),
            b"\x00\x00\x00\x06\x00\x00\x00\x02\x00\x00\x07\xd2",
        ),
    ];
    let mut buffer = b"what was here before".to_vec();
    for (call, bytes) in cases {
        let request = Request {
            head: Head {
                version: VERSION,
                id: 0x0102_0304,
            },
            call,
        };
        encode(&request, &mut buffer).unwrap();
        let bytes = [&b"\x00\x00\x00\x01\x01\x02\x03\x04"[..], bytes].concat(); // vers, id
        assert_eq!(buffer[LENGTH..], bytes, "{call:?}");
        assert_eq!(length(&buffer), Some(bytes.len()), "{call:?}");
        assert_eq!(size(&request).unwrap(), bytes.len(), "{call:?}");
        assert_eq!(decode::<Request<'_>>(&bytes).unwrap(), request);
        refused_when_cut::<Request<'_>>(&bytes);
    }
}

/// `dsd_reply` and RFC 4506 §4.13, §4.14, §4.15 and §4.19.
#[test]
fn replies() {
    let mut buffer = Vec::new();
    for (outcome, bytes) in outcomes() {
        let reply = Reply::to(7, outcome);
        encode(&reply, &mut buffer).unwrap();
        let bytes = [&b"\x00\x00\x00\x01\x00\x00\x00\x07"[..], &bytes].concat(); // vers, id
        assert_eq!(buffer[LENGTH..], bytes, "{reply:?}");
        assert_eq!(length(&buffer), Some(bytes.len()), "{reply:?}");
        assert_eq!(size(&reply).unwrap(), bytes.len(), "{reply:?}");
        assert_eq!(decode::<Reply<'_>>(&bytes).unwrap(), reply);
        refused_when_cut::<Reply<'_>>(&bytes);
    }
}

fn refused_when_cut<'a, T: serde::Deserialize<'a>>(bytes: &'a [u8]) {
    for end in 0..bytes.len() {
        assert!(decode::<T>(&bytes[..end]).is_err(), "cut at {end}");
    }
}

/// The head of the file: the length is an unsigned int, RFC 4506 §4.2, that does not count itself.
#[test]
fn the_length_before_a_message() {
    let mut buffer = Vec::new();
    let reply = Reply::to(7, Outcome::Answer(Answer::User(None)));
    encode(&reply, &mut buffer).unwrap();
    assert_eq!(buffer[..LENGTH], [0, 0, 0, 20]);
    assert_eq!(length(&buffer), Some(20));
    assert_eq!(length(&[0, 1, 0, 0]), Some(REQUEST_MAX));
    assert_eq!(length(&[0, 0, 0]), None);
}

/// The head of the file: every message of every version begins with `vers` and `id`.
#[test]
fn the_head_of_a_message() {
    let message = b"\x00\x00\x00\x02\x00\x00\x00\x09what version 2 has here";
    assert_eq!(head(message), Some(Head { version: 2, id: 9 }));
    assert_eq!(head(&message[..8]), Some(Head { version: 2, id: 9 }));
    assert_eq!(head(&message[..7]), None);
}

/// RFC 4506 §3 has padding zero, §4.3 refuses a value that an enum does not have, and §4.4 gives a bool its
/// two. The file has no NUL in a `dsd_text`.
#[test]
fn what_no_message_holds() {
    let reply = |outcome: &[u8]| [&b"\x00\x00\x00\x01\x00\x00\x00\x07"[..], outcome].concat();
    let refused = |outcome: &[u8]| decode::<Reply<'_>>(&reply(outcome)).unwrap_err().to_string();
    let next = b"\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x02bo\x00\x00";
    assert!(decode::<Reply<'_>>(&reply(next)).is_ok());
    let with = |at: usize, byte: u8| {
        let mut changed = next.to_vec();
        changed[at] = byte;
        changed
    };
    assert_eq!(refused(&with(3, 11)), "unknown Refusal discriminant 11");
    assert_eq!(refused(&with(7, 7)), "unknown Answer discriminant 7");
    assert_eq!(refused(&with(15, 2)), "boolean discriminant 2 is neither 0 nor 1");
    assert_eq!(refused(&with(21, 0)), "embedded NUL in string");
    assert_eq!(refused(&with(21, 0xff)), "invalid UTF-8 in string");
    assert_eq!(refused(&with(23, 1)), "non-zero padding byte");
    assert_eq!(
        refused(&[&next[..], &[0; 4]].concat()),
        "4 trailing byte(s) after value"
    );
}

/// `dsd_users_page` and `dsd_groups_page`: a page written an entry at a time is the page encoded whole.
#[test]
fn a_page_written_an_entry_at_a_time() {
    let whole = |answer| {
        let mut buffer = Vec::new();
        encode(&Reply::to(7, Outcome::Answer(answer)), &mut buffer).unwrap();
        buffer
    };
    let empty = PageWriter::users(7);
    assert_eq!((empty.entries(), empty.size()), (0, 0));
    assert_eq!(empty.finish(None).unwrap(), whole(users(Vec::new(), None)));

    let mut page = PageWriter::users(7);
    assert!(page.push(&ANN).unwrap());
    assert_eq!((page.entries(), page.size()), (1, ANN_BYTES.concat().len()));
    assert!(page.push(&BO).unwrap());
    assert_eq!(page.entries(), 2);
    assert_eq!(
        page.finish(Some("bo")).unwrap(),
        whole(users(vec![ANN, BO], Some("bo")))
    );

    let mut page = PageWriter::groups(7);
    assert!(page.push(&staff()).unwrap());
    assert_eq!((page.entries(), page.size()), (1, STAFF_BYTES.concat().len()));
    assert_eq!(page.finish(None).unwrap(), whole(groups(vec![staff()], None)));
}

/// `DSD_REPLY_MAX`: a page ends before an entry that would make its reply longer.
///
/// The reply takes vers, id, status, op and the count of the entries, which are 20 bytes. The group takes its
/// domain and its name in 8 bytes each, its gid, the absence of its sid and of its uuid and the count of its
/// members in 4 each, and its one member behind 4. A `next` that is its name takes 12.
#[test]
fn a_page_takes_no_entry_that_makes_its_reply_too_long() {
    let room = REPLY_MAX - 20 - 8 - 8 - 4 - 4 - 4 - 4 - 4 - 12;
    let member = "m".repeat(room + 1);
    let group = |members| Group {
        domain: "d",
        name: "g",
        gid: 3001,
        sid: None,
        uuid: None,
        members,
    };

    let mut page = PageWriter::groups(7);
    assert!(!page.push(&group(vec![&member[..]])).unwrap());
    assert_eq!((page.entries(), page.size()), (0, 0));
    assert!(page.push(&staff()).unwrap());
    assert!(
        !page
            .push(&group(vec![&member[..room - STAFF_BYTES.concat().len() + 1]]))
            .unwrap()
    );
    assert_eq!(
        page.finish(None).unwrap().len(),
        LENGTH + 20 + STAFF_BYTES.concat().len() + 4
    );

    let mut page = PageWriter::groups(7);
    assert!(page.push(&group(vec![&member[..room]])).unwrap());
    assert_eq!(page.finish(Some("g")).unwrap().len(), LENGTH + REPLY_MAX);
}
