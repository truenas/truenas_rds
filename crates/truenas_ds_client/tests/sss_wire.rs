// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! sssd's request and reply layouts against bytes placed by hand.

use truenas_ds_client::sss::{
    Account, HEADER_LEN, MAX_CERTIFICATE_REQUEST, MAX_REQUEST, PamStatus, Reply, Request,
};
use truenas_ds_client::{Error, Group, IdKind, Passwd, Sid, UnixId};

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

fn reply(body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 16];
    bytes[0..4].copy_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    bytes[4..8].copy_from_slice(&0x11u32.to_ne_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn results(count: u32, data: &[u8]) -> Vec<u8> {
    let mut body = words(&[count, 0]);
    body.extend_from_slice(data);
    body
}

fn sid(text: &str) -> Sid {
    text.parse().unwrap()
}

fn read<T>(body: &[u8], reader: impl FnOnce(&Reply<'_>) -> Result<T, Error>) -> Result<T, Error> {
    reader(&Reply::parse(&reply(body)).unwrap())
}

fn malformed<T: std::fmt::Debug>(result: Result<T, Error>) {
    assert!(matches!(result, Err(Error::Malformed(_))), "{result:?}");
}

#[test]
fn request_header() {
    let request = Request::getpwnam("alice").unwrap();
    let bytes = request.as_bytes();
    assert_eq!(bytes.len(), 22);
    assert_eq!(word(bytes, 0), 22);
    assert_eq!(word(bytes, 4), 0x11);
    assert_eq!(word(bytes, 8), 0);
    assert_eq!(word(bytes, 12), 0);
    assert_eq!(&bytes[16..], b"alice\0");
    assert_eq!(request.command(), 0x11);
    assert_eq!(HEADER_LEN, 16);
}

#[test]
fn request_with_a_number() {
    let request = Request::getpwuid(70001);
    let bytes = request.as_bytes();
    assert_eq!((word(bytes, 0), word(bytes, 4)), (20, 0x12));
    assert_eq!(word(bytes, 16), 70001);

    let offer = Request::version(1);
    assert_eq!((word(offer.as_bytes(), 0), offer.command()), (20, 1));
    assert_eq!(word(offer.as_bytes(), 16), 1);
}

#[test]
fn command_codes() {
    let sid = sid("S-1-5-21-1-2-3-1104");
    let text = |request: Request, code: u32, body: &[u8]| {
        assert_eq!(request.command(), code);
        assert_eq!(&request.as_bytes()[16..], body, "{code:#x}");
    };
    text(Request::getgrnam("ops").unwrap(), 0x21, b"ops\0");
    text(Request::initgroups("alice").unwrap(), 0x26, b"alice\0");
    text(Request::sid_by_name("alice").unwrap(), 0x111, b"alice\0");
    text(Request::sid_by_user_name("alice").unwrap(), 0x11c, b"alice\0");
    text(Request::sid_by_group_name("ops").unwrap(), 0x11d, b"ops\0");
    text(Request::user_attributes("alice").unwrap(), 0x11a, b"alice\0");
    text(Request::group_attributes("ops").unwrap(), 0x11b, b"ops\0");
    text(
        Request::name_by_sid(&sid).unwrap(),
        0x113,
        b"S-1-5-21-1-2-3-1104\0",
    );
    text(Request::id_by_sid(&sid).unwrap(), 0x114, b"S-1-5-21-1-2-3-1104\0");
    text(
        Request::name_by_certificate(&[1, 2, 3]).unwrap(),
        0x116,
        b"AQID\0",
    );
    text(
        Request::names_by_certificate(&[1, 2, 3]).unwrap(),
        0x117,
        b"AQID\0",
    );
    text(Request::getgrgid(70600), 0x22, &70600u32.to_ne_bytes());
    text(Request::sid_by_uid(70001), 0x118, &70001u32.to_ne_bytes());
    text(Request::sid_by_gid(70600), 0x119, &70600u32.to_ne_bytes());
    text(Request::setpwent(), 0x13, b"");
    text(Request::getpwent(256), 0x14, &256u32.to_ne_bytes());
    text(Request::endpwent(), 0x15, b"");
    text(Request::setgrent(), 0x23, b"");
    text(Request::getgrent(256), 0x24, &256u32.to_ne_bytes());
    text(Request::endgrent(), 0x25, b"");
}

#[test]
fn arguments_that_cannot_be_sent() {
    let longest = "a".repeat(1007);
    let request = Request::getpwnam(&longest).unwrap();
    assert_eq!(request.as_bytes().len(), MAX_REQUEST);
    assert_eq!(MAX_REQUEST, 1024);
    let longer = "a".repeat(1008);
    assert!(matches!(Request::getpwnam(&longer), Err(Error::Argument(_))));
    assert!(matches!(Request::getgrnam("al\0ice"), Err(Error::Argument(_))));
}

#[test]
fn a_certificate_request_may_be_ten_times_longer() {
    assert_eq!(MAX_CERTIFICATE_REQUEST, 10 * 1024);
    let longest = Request::name_by_certificate(&[0; 7665]).unwrap();
    assert_eq!(longest.as_bytes().len(), 16 + 10220 + 1);
    assert!(matches!(
        Request::names_by_certificate(&[0; 7668]),
        Err(Error::Argument(_))
    ));
}

#[test]
fn reply_header() {
    let mut bytes = reply(&[1, 2, 3, 4]);
    assert_eq!(Reply::body_len(&bytes[..16]).unwrap(), 4);
    let parsed = Reply::parse(&bytes).unwrap();
    assert_eq!((parsed.command(), parsed.errno()), (0x11, None));

    bytes[8..12].copy_from_slice(&22u32.to_ne_bytes());
    assert_eq!(Reply::parse(&bytes).unwrap().errno(), Some(22));
}

#[test]
fn reply_lengths() {
    let bytes = reply(b"");
    malformed(Reply::body_len(&bytes[..15]));
    let mut low = bytes.clone();
    low[0..4].copy_from_slice(&15u32.to_ne_bytes());
    malformed(Reply::body_len(&low));
    let mut huge = bytes.clone();
    huge[0..4].copy_from_slice(&(16 + 256 * 1024 * 1024 + 1u32).to_ne_bytes());
    malformed(Reply::body_len(&huge));

    let mut long = reply(b"");
    long.push(0);
    malformed(Reply::parse(&long));
    let mut short = reply(&[0; 8]);
    short.pop();
    malformed(Reply::parse(&short));
}

#[test]
fn version_reply() {
    assert_eq!(read(&words(&[1]), |r| r.version()).unwrap(), 1);
    malformed(read(&[0; 3], |r| r.version()));
}

#[test]
fn passwd_reply() {
    let mut data = words(&[70001, 70513]);
    data.extend_from_slice(b"alice\0secret\0Alice A.\0/home/alice\0/bin/sh\0");
    let entry = read(&results(1, &data), |r| r.passwd()).unwrap();
    assert_eq!(
        entry,
        Some(Passwd {
            name: "alice".into(),
            uid: 70001,
            gid: 70513,
            gecos: "Alice A.".into(),
            dir: "/home/alice".into(),
            shell: "/bin/sh".into(),
        })
    );

    assert_eq!(read(&results(0, b""), |r| r.passwd()).unwrap(), None);
    malformed(read(&results(2, &data), |r| r.passwd()));
    malformed(read(&[0; 7], |r| r.passwd()));
    malformed(read(&results(1, &data[..data.len() - 1]), |r| r.passwd()));
    malformed(read(&results(1, &data[..6]), |r| r.passwd()));
}

#[test]
fn passwd_fields() {
    let entry = |name: &[u8], gecos: &[u8]| {
        let mut data = words(&[1, 1]);
        for field in [name, b"x", gecos, b"/", b"/bin/sh"] {
            data.extend_from_slice(field);
            data.push(0);
        }
        read(&results(1, &data), |r| r.passwd())
    };
    malformed(entry(b"al\xffice", b""));
    malformed(entry(b"", b""));
    let lossy = entry(b"alice", b"Al\xffice").unwrap().unwrap();
    assert_eq!(lossy.gecos, "Al\u{fffd}ice");
}

#[test]
fn group_reply() {
    let mut data = words(&[70600, 2]);
    data.extend_from_slice(b"ops\0*\0alice\0bob\0");
    let entry = read(&results(1, &data), |r| r.group()).unwrap();
    assert_eq!(
        entry,
        Some(Group {
            name: "ops".into(),
            gid: 70600,
            members: vec!["alice".into(), "bob".into()],
        })
    );

    let mut none = words(&[70601, 0]);
    none.extend_from_slice(b"empty\0*\0");
    let entry = read(&results(1, &none), |r| r.group()).unwrap().unwrap();
    assert!(entry.members.is_empty());

    assert_eq!(read(&results(0, b""), |r| r.group()).unwrap(), None);
    let mut short = words(&[70600, 3]);
    short.extend_from_slice(b"ops\0*\0alice\0bob\0");
    malformed(read(&results(1, &short), |r| r.group()));
    let mut blank = words(&[70600, 2]);
    blank.extend_from_slice(b"ops\0*\0alice\0\0");
    malformed(read(&results(1, &blank), |r| r.group()));
    let mut absurd = words(&[70600, u32::MAX]);
    absurd.extend_from_slice(b"ops\0*\0");
    malformed(read(&results(1, &absurd), |r| r.group()));
}

#[test]
fn batches() {
    let mut data = words(&[70001, 70513]);
    data.extend_from_slice(b"alice\0x\0\0/home/alice\0/bin/sh\0");
    data.extend_from_slice(&words(&[70002, 70513]));
    data.extend_from_slice(b"bob\0x\0\0/home/bob\0/bin/bash\0");
    let entries = read(&results(2, &data), |r| r.passwd_batch()).unwrap();
    let ids: Vec<_> = entries.iter().map(|e| (e.name.as_str(), e.uid)).collect();
    assert_eq!(ids, [("alice", 70001), ("bob", 70002)]);
    malformed(read(&results(3, &data), |r| r.passwd_batch()));
    malformed(read(&results(u32::MAX, &data), |r| r.passwd_batch()));
    assert!(read(&results(0, b""), |r| r.passwd_batch()).unwrap().is_empty());

    let mut data = words(&[70600, 1]);
    data.extend_from_slice(b"ops\0*\0alice\0");
    data.extend_from_slice(&words(&[70601, 0]));
    data.extend_from_slice(b"empty\0*\0");
    let entries = read(&results(2, &data), |r| r.group_batch()).unwrap();
    assert_eq!(entries[0].members, ["alice"]);
    assert_eq!((entries[1].name.as_str(), entries[1].gid), ("empty", 70601));
    malformed(read(&results(3, &data), |r| r.group_batch()));
    assert!(read(&results(0, b""), |r| r.group_batch()).unwrap().is_empty());
}

#[test]
fn group_list_reply() {
    let body = results(2, &words(&[70513, 70600, 0xdead_beef]));
    assert_eq!(read(&body, |r| r.gids()).unwrap(), [70513, 70600]);
    assert!(read(&results(0, &words(&[7])), |r| r.gids()).unwrap().is_empty());
    assert!(read(&results(0, b""), |r| r.gids()).unwrap().is_empty());
    malformed(read(&results(3, &words(&[70513, 70600])), |r| r.gids()));
    malformed(read(&results(u32::MAX, b""), |r| r.gids()));
}

#[test]
fn sid_reply() {
    let body = |kind: u32, text: &[u8]| {
        let mut data = words(&[kind]);
        data.extend_from_slice(text);
        results(1, &data)
    };
    let user = b"S-1-5-21-1-2-3-1104\0";
    let expected = sid("S-1-5-21-1-2-3-1104");
    for (kind, name) in [(1, IdKind::Uid), (2, IdKind::Gid), (3, IdKind::Both)] {
        assert_eq!(
            read(&body(kind, user), |r| r.sid()).unwrap(),
            Some((expected.clone(), name))
        );
    }
    assert_eq!(read(&results(0, b""), |r| r.sid()).unwrap(), None);
    malformed(read(&body(0, user), |r| r.sid()));
    malformed(read(&body(4, user), |r| r.sid()));
    malformed(read(&results(1, b"\x01\0"), |r| r.sid()));
    malformed(read(&body(1, b"S-1-5-21-1-2-3-1104"), |r| r.sid()));
    malformed(read(&body(1, b"alice\0"), |r| r.sid()));
    malformed(read(&body(1, b"S-1-5-32\0S-1-5-33\0"), |r| r.sid()));
    let mut two = body(1, user);
    two[0..4].copy_from_slice(&2u32.to_ne_bytes());
    malformed(read(&two, |r| r.sid()));
}

#[test]
fn name_and_id_replies() {
    let mut data = words(&[3]);
    data.extend_from_slice(b"alice@example.test\0");
    assert_eq!(
        read(&results(1, &data), |r| r.name()).unwrap(),
        Some(("alice@example.test".into(), IdKind::Both))
    );
    assert_eq!(read(&results(0, b""), |r| r.name()).unwrap(), None);
    malformed(read(&results(1, &words(&[1, 0])[..5]), |r| r.name()));

    assert_eq!(
        read(&results(1, &words(&[2, 70600])), |r| r.id()).unwrap(),
        Some(UnixId::gid(70600))
    );
    assert_eq!(
        read(&results(1, &words(&[1, 70001])), |r| r.id()).unwrap(),
        Some(UnixId::uid(70001))
    );
    assert_eq!(read(&results(0, b""), |r| r.id()).unwrap(), None);
    malformed(read(&results(1, &words(&[2])), |r| r.id()));
    malformed(read(&results(1, &words(&[2, 70600, 0])), |r| r.id()));
}

#[test]
fn name_list_reply() {
    let mut data = words(&[1]);
    data.extend_from_slice(b"alice@ipa.test\0");
    data.extend_from_slice(&words(&[1]));
    data.extend_from_slice(b"bob@ipa.test\0");
    assert_eq!(
        read(&results(2, &data), |r| r.names()).unwrap(),
        [
            ("alice@ipa.test".to_owned(), IdKind::Uid),
            ("bob@ipa.test".to_owned(), IdKind::Uid)
        ]
    );
    assert_eq!(read(&results(0, b""), |r| r.names()).unwrap(), []);
    malformed(read(&results(2, &data[..data.len() - 1]), |r| r.names()));
    malformed(read(&results(3, &data), |r| r.names()));
    let mut kind = words(&[9]);
    kind.extend_from_slice(b"x\0");
    malformed(read(&results(1, &kind), |r| r.names()));
}

#[test]
fn attribute_reply() {
    let body = |list: &[u8]| {
        let mut data = words(&[1]);
        data.extend_from_slice(list);
        results(1, &data)
    };
    let pairs = read(
        &body(b"originalDN\0uid=alice,dc=example\0adAccountExpires\x000\0"),
        |r| r.attributes(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        pairs,
        [
            ("originalDN".to_owned(), "uid=alice,dc=example".to_owned()),
            ("adAccountExpires".to_owned(), "0".to_owned()),
        ]
    );
    assert_eq!(read(&body(b""), |r| r.attributes()).unwrap(), Some(Vec::new()));
    assert_eq!(read(&results(0, b""), |r| r.attributes()).unwrap(), None);
    malformed(read(&body(b"originalDN\0"), |r| r.attributes()));
    malformed(read(&body(b"originalDN\0uid=alice"), |r| r.attributes()));
    let lossy = read(&body(b"cn\0Al\xffice\0"), |r| r.attributes());
    assert_eq!(lossy.unwrap().unwrap()[0].1, "Al\u{fffd}ice");
    malformed(read(&body(b"c\xffn\0Alice\0"), |r| r.attributes()));
}

#[test]
fn account_request() {
    let request = Request::account("alice", "sshd", 4242).unwrap();
    let mut body = words(&[0x4d41_5049, 1, 6]);
    body.extend_from_slice(b"alice\0");
    body.extend_from_slice(&words(&[2, 5]));
    body.extend_from_slice(b"sshd\0");
    body.extend_from_slice(&words(&[9, 4, 4242, 0x4950_414d]));
    assert_eq!(request.command(), 0xf3);
    assert_eq!(word(request.as_bytes(), 0) as usize, 16 + body.len());
    assert_eq!(&request.as_bytes()[16..], body);

    let request = Request::account("alice", "", 4242).unwrap();
    let mut body = words(&[0x4d41_5049, 1, 6]);
    body.extend_from_slice(b"alice\0");
    body.extend_from_slice(&words(&[9, 4, 4242, 0x4950_414d]));
    assert_eq!(&request.as_bytes()[16..], body);
}

#[test]
fn account_arguments_that_cannot_be_sent() {
    let long = "a".repeat(1000);
    for refused in [
        Request::account("", "sshd", 1),
        Request::account("alice", "sshd", 0),
        Request::account("al\0ice", "sshd", 1),
        Request::account("alice", "ss\0hd", 1),
        Request::account(&long, "sshd", 1),
    ] {
        assert!(matches!(refused, Err(Error::Argument(_))), "{refused:?}");
    }
}

#[test]
fn account_reply() {
    let mut body = words(&[6, 2, 1, 4]);
    body.extend_from_slice(b"k=v\0");
    body.extend_from_slice(&words(&[2, 11]));
    body.extend_from_slice(b"files.test\0");
    assert_eq!(
        read(&body, |r| r.account()).unwrap(),
        Account {
            status: PamStatus::PermissionDenied,
            domain: Some("files.test".into()),
        }
    );

    for (code, status) in [
        (0, PamStatus::Success),
        (4, PamStatus::SystemError),
        (6, PamStatus::PermissionDenied),
        (9, PamStatus::Unavailable),
        (10, PamStatus::UnknownUser),
        (12, PamStatus::PasswordExpired),
        (13, PamStatus::AccountExpired),
        (7, PamStatus::Other(7)),
        (-1, PamStatus::Other(-1)),
    ] {
        let body = words(&[code as u32, 0]);
        let account = read(&body, |r| r.account()).unwrap();
        assert_eq!((account.status, account.domain), (status, None));
        assert_eq!(status.code(), code);
    }

    malformed(read(&words(&[0]), |r| r.account()));
    malformed(read(&words(&[0, 1]), |r| r.account()));
    malformed(read(&words(&[0, 1, 2, 12, 0]), |r| r.account()));
    let mut open = words(&[0, 1, 2, 10]);
    open.extend_from_slice(b"files.test");
    malformed(read(&open, |r| r.account()));
}
