// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The directory's client against a scripted LDAP server.

use std::borrow::Cow;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::str::FromStr;
use std::thread::JoinHandle;
use std::time::Duration;

use truenas_ad::Sid;
use truenas_ad::client::Directory;
use truenas_ad::computer::{Computer, ComputerAccount};
use truenas_dns::client::Resolver;
use truenas_ldap::client::{Ldap, Loop, Url};
use truenas_ldap::message::{LdapResult, Message, Op, PartialAttribute, SearchResultEntry};
use truenas_ldap::{Control, ResultCode};
use truenas_testkit::event_loop::{new_loop, turn_until, wait};

const BASE: &str = "DC=ad,DC=test";
const CONTAINER: &str = "CN=Computers,DC=ad,DC=test";
const NAS1: &str = "CN=NAS1,CN=Computers,DC=ad,DC=test";
const USER: &str = "CN=alice,CN=Users,DC=ad,DC=test";

struct Peer(TcpStream);

impl Peer {
    /// X.690 §8.1.3: one message, its length in the short or the long form.
    fn request(&mut self) -> Vec<u8> {
        let mut head = [0; 2];
        self.0.read_exact(&mut head).unwrap();
        let mut message = head.to_vec();
        let length = if head[1] & 0x80 == 0 {
            usize::from(head[1])
        } else {
            let mut octets = vec![0; usize::from(head[1] & 0x7f)];
            self.0.read_exact(&mut octets).unwrap();
            message.extend_from_slice(&octets);
            octets
                .iter()
                .fold(0, |length, octet| (length << 8) | usize::from(*octet))
        };
        let mut body = vec![0; length];
        self.0.read_exact(&mut body).unwrap();
        message.extend(body);
        message
    }

    fn send(&mut self, id: i32, op: Op<'_>) {
        let message = Message {
            id,
            op,
            controls: Vec::new(),
        };
        self.0.write_all(&message.encode()).unwrap();
    }

    fn quiet(&mut self) {
        let mut rest = Vec::new();
        self.0.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "asked for more: {rest:02x?}");
    }
}

fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        script(&mut Peer(stream));
    });
    (addr, server)
}

fn directory(lp: &mut Loop, addr: SocketAddr) -> Directory {
    let url: Url = format!("ldap://{addr}").parse().unwrap();
    let ldap: truenas_ldap::Result<Ldap> = wait(lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, done);
    });
    Directory::new(ldap.unwrap(), BASE)
}

fn finish(lp: &mut Loop, directory: &Directory, server: JoinHandle<()>) {
    directory.ldap().close(lp);
    turn_until(lp, Duration::from_secs(10), || server.is_finished());
    server.join().unwrap();
}

fn names(attributes: &[PartialAttribute<'_>]) -> Vec<String> {
    attributes
        .iter()
        .map(|attribute| attribute.name.to_string())
        .collect()
}

fn values(name: &str, values: &[&[u8]]) -> PartialAttribute<'static> {
    PartialAttribute {
        name: Cow::Owned(name.to_owned()),
        values: values.iter().map(|value| Cow::Owned(value.to_vec())).collect(),
    }
}

fn entry(dn: &str, attributes: Vec<PartialAttribute<'static>>) -> Op<'static> {
    Op::SearchResultEntry(SearchResultEntry {
        dn: Cow::Owned(dn.to_owned()),
        attributes,
    })
}

fn success() -> LdapResult<'static> {
    LdapResult::new(ResultCode::SUCCESS)
}

/// [MS-DTYP] 2.4.2.2: S-1-5-21-1-2-3-`rid`.
fn sid(rid: u16) -> Vec<u8> {
    let [low, high] = rid.to_le_bytes();
    vec![
        1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, low, high, 0, 0,
    ]
}

/// The account that a DC gives back for NAS1.
fn nas1_read_back(peer: &mut Peer) {
    let bytes = peer.request();
    let Message {
        id,
        op: Op::SearchRequest(search),
        ..
    } = Message::decode(&bytes).unwrap()
    else {
        panic!("a read of the account");
    };
    assert_eq!(search.base, NAS1);
    let account = vec![
        values("sAMAccountName", &[b"NAS1$"]),
        values("userAccountControl", &[b"4096"]),
        values("msDS-KeyVersionNumber", &[b"1"]),
    ];
    peer.send(id, entry(NAS1, account));
    peer.send(id, Op::SearchResultDone(success()));
}

/// [MS-ADTS] 3.1.1.5.2.2: the add that creates the account carries only the six attributes that a quota of
/// machine accounts may create, and a modify then sets the rest. A refused modify fails the join and leaves the
/// account unread.
#[test]
fn a_join_adds_what_a_quota_allows_and_modifies_the_rest() {
    let Some(mut lp) = new_loop() else { return };
    for refused in [false, true] {
        let (addr, server) = serve(move |peer| {
            let bytes = peer.request();
            let Message {
                id,
                op: Op::AddRequest(add),
                ..
            } = Message::decode(&bytes).unwrap()
            else {
                panic!("an add");
            };
            assert_eq!(add.dn, NAS1);
            assert_eq!(
                names(&add.attributes),
                [
                    "objectClass",
                    "sAMAccountName",
                    "userAccountControl",
                    "dNSHostName",
                    "servicePrincipalName",
                    "unicodePwd",
                ]
            );
            peer.send(id, Op::AddResponse(success()));
            let bytes = peer.request();
            let Message {
                id,
                op: Op::ModifyRequest(modify),
                ..
            } = Message::decode(&bytes).unwrap()
            else {
                panic!("a modify");
            };
            assert_eq!(modify.dn, NAS1);
            let changed: Vec<PartialAttribute<'_>> = modify
                .changes
                .into_iter()
                .map(|change| change.modification)
                .collect();
            assert_eq!(names(&changed), ["userPrincipalName"]);
            if refused {
                peer.send(
                    id,
                    Op::ModifyResponse(LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS)),
                );
                peer.quiet();
            } else {
                peer.send(id, Op::ModifyResponse(success()));
                nas1_read_back(peer);
                peer.quiet();
            }
        });
        let directory = directory(&mut lp, addr);
        let mut computer = Computer::new("nas1", "ad.test", CONTAINER).unwrap();
        computer.upn = true;
        let joined: truenas_ad::Result<ComputerAccount> =
            wait(&mut lp, |lp, done| directory.join(lp, &computer, "new", done));
        if refused {
            assert!(joined.is_err(), "{joined:?}");
        } else {
            assert_eq!(joined.unwrap().account, "NAS1$");
        }
        finish(&mut lp, &directory, server);
    }
}

/// [MS-ADTS] 3.1.1.3.4.1.15: a leave deletes the account with the tree delete control, which is critical, so
/// that an account that holds other entries goes with them.
#[test]
fn a_leave_deletes_the_tree() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        let bytes = peer.request();
        let message = Message::decode(&bytes).unwrap();
        assert_eq!(message.op, Op::DelRequest(Cow::Borrowed(NAS1)));
        assert_eq!(
            message.controls,
            [Control {
                oid: Cow::Borrowed("1.2.840.113556.1.4.805"),
                critical: true,
                value: None,
            }]
        );
        peer.send(message.id, Op::DelResponse(success()));
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    let left: truenas_ad::Result<()> = wait(&mut lp, |lp, done| directory.leave(lp, NAS1, done));
    left.unwrap();
    finish(&mut lp, &directory, server);
}

/// [MS-ADTS] 3.1.1.4.5.19 and 6.1.1.2.4.1.2: a DC gives `tokenGroups` in ranges of MaxValRange values, and the
/// ranges after the first are read as [MS-ADTS] 3.1.1.3.1.3.3 has it.
#[test]
fn token_groups_in_ranges() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        for (asked, given, rids) in [
            ("tokenGroups", "tokenGroups;range=0-1", &[513_u16, 1104][..]),
            ("tokenGroups;range=2-*", "tokenGroups;range=2-*", &[1105][..]),
        ] {
            let bytes = peer.request();
            let Message {
                id,
                op: Op::SearchRequest(search),
                ..
            } = Message::decode(&bytes).unwrap()
            else {
                panic!("a search");
            };
            assert_eq!(
                (search.base.as_ref(), &search.attributes[..]),
                (USER, &[Cow::Borrowed(asked)][..])
            );
            let sids: Vec<Vec<u8>> = rids.iter().map(|rid| sid(*rid)).collect();
            let sids: Vec<&[u8]> = sids.iter().map(Vec::as_slice).collect();
            peer.send(id, entry(USER, vec![values(given, &sids)]));
            peer.send(id, Op::SearchResultDone(success()));
        }
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    let groups: truenas_ad::Result<Option<Vec<Sid>>> =
        wait(&mut lp, |lp, done| directory.token_groups(lp, USER, done));
    let want: Vec<Sid> = ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1104", "S-1-5-21-1-2-3-1105"]
        .iter()
        .map(|sid| Sid::from_str(sid).unwrap())
        .collect();
    assert_eq!(groups.unwrap(), Some(want));
    finish(&mut lp, &directory, server);
}
