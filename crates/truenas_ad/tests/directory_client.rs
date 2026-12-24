// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The directory's client against a scripted LDAP server.

mod peer;

use std::borrow::Cow;
use std::net::SocketAddr;
use std::str::FromStr;
use std::thread::JoinHandle;
use std::time::Duration;

use truenas_ad::Sid;
use truenas_ad::client::Directory;
use truenas_ad::computer::{Computer, ComputerAccount};
use truenas_dns::client::Resolver;
use truenas_ldap::client::{Ldap, Loop, Url};
use truenas_ldap::message::{
    LdapResult, Message, ModifyDnRequest, ModifyOperation, Op, PartialAttribute, SearchResultEntry,
};
use truenas_ldap::{Control, ResultCode};
use truenas_testkit::event_loop::{new_loop, turn_until, wait};

use peer::{Peer, serve};

const BASE: &str = "DC=ad,DC=test";
const CONTAINER: &str = "CN=Computers,DC=ad,DC=test";
const NAS1: &str = "CN=NAS1,CN=Computers,DC=ad,DC=test";
const USER: &str = "CN=alice,CN=Users,DC=ad,DC=test";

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
/// machine accounts may create, and a modify then sets the rest. A refused modify fails the join and leaves
/// the account unread.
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

type Changes = Vec<(ModifyOperation, String, Vec<Vec<u8>>)>;

fn modify(peer: &mut Peer) -> (i32, Changes) {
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
    let changes = modify
        .changes
        .into_iter()
        .map(|change| {
            let values = change
                .modification
                .values
                .iter()
                .map(|value| value.to_vec())
                .collect();
            (change.operation, change.modification.name.to_string(), values)
        })
        .collect();
    (id, changes)
}

fn replaced(changes: &Changes) -> Vec<&str> {
    changes
        .iter()
        .map(|(operation, name, _)| {
            assert_eq!(*operation, ModifyOperation::Replace, "{name}");
            name.as_str()
        })
        .collect()
}

/// [MS-ADTS] 3.1.1.3.1.5.1 and RFC 4511 §4.6: a rejoin first sets the user principal name and the operating
/// system where they are given, and then sets the password in a modify that keeps the account's service
/// principal names and leaves out what a DC may refuse to the account's creator. A refusal of either modify
/// fails the rejoin with nothing sent after it, so a refused first modify leaves the password as it was.
#[test]
fn a_rejoin_sets_the_rest_and_then_the_password() {
    let Some(mut lp) = new_loop() else { return };
    for (named, refused) in [(true, None), (true, Some(0)), (true, Some(1)), (false, None)] {
        let (addr, server) = serve(move |peer| {
            let answer = |peer: &mut Peer, id, which| {
                if refused == Some(which) {
                    let refusal = LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
                    peer.send(id, Op::ModifyResponse(refusal));
                    peer.quiet();
                    return false;
                }
                peer.send(id, Op::ModifyResponse(success()));
                true
            };
            if named {
                let (id, changes) = modify(peer);
                assert_eq!(
                    replaced(&changes),
                    ["userPrincipalName", "operatingSystem", "operatingSystemVersion"]
                );
                if !answer(peer, id, 0) {
                    return;
                }
            }
            let (id, changes) = modify(peer);
            assert_eq!(
                replaced(&changes),
                [
                    "userAccountControl",
                    "dNSHostName",
                    "servicePrincipalName",
                    "unicodePwd"
                ]
            );
            assert_eq!(
                changes[2].2,
                [
                    &b"HOST/NAS1"[..],
                    b"nfs/nas1.ad.test",
                    b"HOST/nas1.ad.test",
                    b"RestrictedKrbHost/NAS1",
                    b"RestrictedKrbHost/nas1.ad.test",
                ]
            );
            if answer(peer, id, 1) {
                nas1_read_back(peer);
                peer.quiet();
            }
        });
        let directory = directory(&mut lp, addr);
        let mut computer = Computer::new("nas1", "ad.test", CONTAINER).unwrap();
        if named {
            computer.upn = true;
            computer.os = Some(("TrueNAS".into(), "26.04".into()));
        }
        let account = ComputerAccount {
            dn: NAS1.into(),
            account: "NAS1$".into(),
            control: 4096,
            dns_host_name: Some("nas1.ad.test".into()),
            spns: vec!["HOST/NAS1".into(), "nfs/nas1.ad.test".into()],
            additional_dns_host_names: Vec::new(),
            user_principal_name: None,
            enctypes: Some(24),
            kvno: 1,
            os: None,
            os_version: None,
        };
        let rejoined: truenas_ad::Result<ComputerAccount> = wait(&mut lp, |lp, done| {
            directory.rejoin(lp, &account, &computer, "new", done)
        });
        if refused.is_some() {
            assert!(rejoined.is_err(), "{rejoined:?}");
        } else {
            assert_eq!(rejoined.unwrap().account, "NAS1$");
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

/// [MS-ADTS] 3.1.1.4.5.19 and 6.1.1.2.4.1.2: a DC gives `tokenGroups` in ranges of MaxValRange values, and
/// the ranges after the first are read as [MS-ADTS] 3.1.1.3.1.3.3 has it.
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

/// [MS-ADTS] 3.1.1.4.5.19: `tokenGroupsNoGCAcceptable` is asked for by its own name and gives its SIDs, and
/// an entry without it is missing that attribute.
#[test]
fn token_groups_without_a_gc() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        for given in [Some(&[513_u16, 1104][..]), None] {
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
                &search.attributes[..],
                &[Cow::Borrowed("tokenGroupsNoGCAcceptable")][..]
            );
            let attributes = match given {
                Some(rids) => {
                    let sids: Vec<Vec<u8>> = rids.iter().map(|rid| sid(*rid)).collect();
                    let sids: Vec<&[u8]> = sids.iter().map(Vec::as_slice).collect();
                    vec![values("tokenGroupsNoGCAcceptable", &sids)]
                }
                None => Vec::new(),
            };
            peer.send(id, entry(USER, attributes));
            peer.send(id, Op::SearchResultDone(success()));
        }
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    let groups: truenas_ad::Result<Option<Vec<Sid>>> = wait(&mut lp, |lp, done| {
        directory.token_groups_without_gc(lp, USER, done)
    });
    let want: Vec<Sid> = ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1104"]
        .iter()
        .map(|sid| Sid::from_str(sid).unwrap())
        .collect();
    assert_eq!(groups.unwrap(), Some(want));
    let missing: truenas_ad::Result<Option<Vec<Sid>>> = wait(&mut lp, |lp, done| {
        directory.token_groups_without_gc(lp, USER, done)
    });
    assert!(
        matches!(
            missing,
            Err(truenas_ad::Error::Missing("tokenGroupsNoGCAcceptable"))
        ),
        "{missing:?}"
    );
    finish(&mut lp, &directory, server);
}

/// [MS-ADTS] 3.1.1.3.2.2: the offset is the DC's `currentTime` less the time here.
#[test]
fn the_clock_of_a_dc() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        let bytes = peer.request();
        let message = Message::decode(&bytes).unwrap();
        let Op::SearchRequest(search) = &message.op else {
            panic!("{:?}", message.op);
        };
        assert_eq!(search.base, "");
        assert_eq!(search.attributes, ["currentTime"]);
        peer.send(
            message.id,
            entry("", vec![values("currentTime", &[b"20000101000000.0Z"])]),
        );
        peer.send(message.id, Op::SearchResultDone(success()));
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    let now = || {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        i64::try_from(since.as_secs()).unwrap()
    };
    let before = now();
    let offset: truenas_ad::Result<i64> = wait(&mut lp, |lp, done| directory.clock_offset(lp, done));
    let after = now();
    let offset = offset.unwrap();
    assert!(
        (946_684_800 - after..=946_684_800 - before).contains(&offset),
        "{offset}"
    );
    finish(&mut lp, &directory, server);
}

/// RFC 4511 §4.9: a move into another container is a ModifyDN that keeps the RDN, escapes and all, under the
/// new superior. An account in its container already stays, whatever the case of either DN.
#[test]
fn a_move_keeps_the_rdn() {
    const SERVERS: &str = "OU=Servers,OU=TrueNAS,DC=ad,DC=test";
    const ESCAPED: &str = "CN=NAS\\,2,CN=Computers,DC=ad,DC=test";
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        for (dn, rdn) in [(NAS1, "CN=NAS1"), (ESCAPED, "CN=NAS\\,2")] {
            let bytes = peer.request();
            let message = Message::decode(&bytes).unwrap();
            assert_eq!(
                message.op,
                Op::ModifyDnRequest(ModifyDnRequest {
                    dn: Cow::Borrowed(dn),
                    new_rdn: Cow::Borrowed(rdn),
                    delete_old_rdn: true,
                    new_superior: Some(Cow::Borrowed(SERVERS)),
                })
            );
            peer.send(message.id, Op::ModifyDnResponse(success()));
        }
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    for (dn, moved) in [
        (NAS1, format!("CN=NAS1,{SERVERS}")),
        (ESCAPED, format!("CN=NAS\\,2,{SERVERS}")),
    ] {
        let result: truenas_ad::Result<String> =
            wait(&mut lp, |lp, done| directory.move_computer(lp, dn, SERVERS, done));
        assert_eq!(result.unwrap(), moved);
    }
    let stayed: truenas_ad::Result<String> = wait(&mut lp, |lp, done| {
        directory.move_computer(lp, NAS1, "cn=computers,dc=AD,dc=test", done)
    });
    assert_eq!(stayed.unwrap(), NAS1);
    finish(&mut lp, &directory, server);
}

/// RFC 4514 §3, which lets a reader take forms other than its own: a DC may write a backslash before a
/// character that needs no escape, and the move keeps the RDN as the DC wrote it and compares the container
/// by its values.
#[test]
fn a_move_takes_the_escapes_that_a_dc_writes() {
    const SERVERS: &str = "OU=Servers,OU=TrueNAS,DC=ad,DC=test";
    const NAS3: &str = "CN=NAS3\\?,OU=Lab\\?,DC=ad,DC=test";
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        let bytes = peer.request();
        let message = Message::decode(&bytes).unwrap();
        assert_eq!(
            message.op,
            Op::ModifyDnRequest(ModifyDnRequest {
                dn: Cow::Borrowed(NAS3),
                new_rdn: Cow::Borrowed("CN=NAS3\\?"),
                delete_old_rdn: true,
                new_superior: Some(Cow::Borrowed(SERVERS)),
            })
        );
        peer.send(message.id, Op::ModifyDnResponse(success()));
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    let moved: truenas_ad::Result<String> = wait(&mut lp, |lp, done| {
        directory.move_computer(lp, NAS3, SERVERS, done)
    });
    assert_eq!(moved.unwrap(), format!("CN=NAS3\\?,{SERVERS}"));
    let stayed: truenas_ad::Result<String> = wait(&mut lp, |lp, done| {
        directory.move_computer(lp, NAS3, "OU=lab?,DC=ad,DC=test", done)
    });
    assert_eq!(stayed.unwrap(), NAS3);
    finish(&mut lp, &directory, server);
}

/// [MS-ADTS] 3.1.1.3.2.16: the forest's root is the root DSE's `rootDomainNamingContext`.
#[test]
fn the_root_of_the_forest() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve(|peer| {
        let bytes = peer.request();
        let message = Message::decode(&bytes).unwrap();
        let Op::SearchRequest(search) = &message.op else {
            panic!("{:?}", message.op);
        };
        assert_eq!(search.base, "");
        assert_eq!(search.attributes, ["rootDomainNamingContext"]);
        let root = values("rootDomainNamingContext", &[b"DC=ad,DC=test"]);
        peer.send(message.id, entry("", vec![root]));
        peer.send(message.id, Op::SearchResultDone(success()));
        peer.quiet();
    });
    let directory = directory(&mut lp, addr);
    let root: truenas_ad::Result<String> = wait(&mut lp, |lp, done| directory.forest_root(lp, done));
    assert_eq!(root.unwrap(), "DC=ad,DC=test");
    finish(&mut lp, &directory, server);
}
