// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! winbindd's request and response layouts of interface version 33 against bytes placed by hand.

use truenas_ds_client::winbind::{
    Dc, Domain, DomainInfo, Info, Name, REQUEST_LEN, RESPONSE_LEN, Reply, Request, SidType, TrustKind,
};
use truenas_ds_client::{Error, Group, IdKind, Passwd, Sid, Status, UnixId};

fn request(command: u32) -> Vec<u8> {
    let mut bytes = vec![0; 2136];
    bytes[0..4].copy_from_slice(&2136u32.to_ne_bytes());
    bytes[4..8].copy_from_slice(&command.to_ne_bytes());
    bytes
}

fn text_at(mut bytes: Vec<u8>, offset: usize, text: &str) -> Vec<u8> {
    bytes[offset..offset + text.len()].copy_from_slice(text.as_bytes());
    bytes
}

fn u32_at(mut bytes: Vec<u8>, offset: usize, value: u32) -> Vec<u8> {
    bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    bytes
}

fn response(result: u32, extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 4008];
    let length = 4008 + extra.len() as u32;
    bytes[0..4].copy_from_slice(&length.to_ne_bytes());
    bytes[4..8].copy_from_slice(&result.to_ne_bytes());
    bytes.extend_from_slice(extra);
    bytes
}

fn sid(text: &str) -> Sid {
    text.parse().unwrap()
}

#[test]
fn structure_lengths() {
    assert_eq!(REQUEST_LEN, 2136);
    assert_eq!(RESPONSE_LEN, 4008);
}

#[test]
fn bare_requests() {
    let cases: [(Request, u32); 10] = [
        (Request::interface_version(), 0),
        (Request::setpwent(), 7),
        (Request::endpwent(), 8),
        (Request::setgrent(), 10),
        (Request::endgrent(), 11),
        (Request::list_domains(), 20),
        (Request::ping(), 32),
        (Request::info(), 33),
        (Request::domain_name(), 34),
        (Request::netbios_name(), 42),
    ];
    for (built, command) in cases {
        assert_eq!(built.as_bytes(), request(command), "command {command}");
    }
}

#[test]
fn argument_placement() {
    assert_eq!(
        Request::getpwnam("DOM\\alice").unwrap().as_bytes(),
        text_at(request(1), 320, "DOM\\alice")
    );
    assert_eq!(
        Request::getpwuid(0x0102_0304).as_bytes(),
        u32_at(request(2), 320, 0x0102_0304)
    );
    assert_eq!(
        Request::getpwsid(&sid("S-1-5-21-1-2-3-1104")).unwrap().as_bytes(),
        text_at(request(3), 320, "S-1-5-21-1-2-3-1104")
    );
    assert_eq!(
        Request::getgrnam("DOM\\staff").unwrap().as_bytes(),
        text_at(request(4), 320, "DOM\\staff")
    );
    assert_eq!(
        Request::getgrgid(70000).as_bytes(),
        u32_at(request(5), 320, 70000)
    );
    assert_eq!(
        Request::getgroups("DOM\\alice").unwrap().as_bytes(),
        text_at(request(6), 320, "DOM\\alice")
    );
    assert_eq!(Request::getpwent(500).as_bytes(), u32_at(request(9), 320, 500));
    assert_eq!(Request::getgrent(250).as_bytes(), u32_at(request(12), 320, 250));
    assert_eq!(
        Request::lookup_sid(&sid("S-1-5-32-544")).unwrap().as_bytes(),
        text_at(request(21), 320, "S-1-5-32-544")
    );
    assert_eq!(
        Request::user_sids(&sid("S-1-5-21-1-2-3-1104"))
            .unwrap()
            .as_bytes(),
        text_at(request(44), 320, "S-1-5-21-1-2-3-1104")
    );
    for (built, command) in [
        (Request::list_users("DOM").unwrap(), 18),
        (Request::list_groups("DOM").unwrap(), 19),
        (Request::ping_dc("DOM").unwrap(), 31),
        (Request::domain_info("DOM").unwrap(), 35),
        (Request::dc_info("DOM").unwrap(), 38),
    ] {
        assert_eq!(
            built.as_bytes(),
            text_at(request(command), 24, "DOM"),
            "command {command}"
        );
    }
}

#[test]
fn lookup_name_fields() {
    let expected = text_at(text_at(request(22), 320, "DOM"), 576, "alice");
    assert_eq!(Request::lookup_name("DOM", "alice").unwrap().as_bytes(), expected);
}

#[test]
fn sids_to_ids_data() {
    let sids = [sid("S-1-5-32-544"), sid("S-1-1-0")];
    let data = b"S-1-5-32-544\nS-1-1-0\n\0";
    let mut expected = u32_at(request(25), 2128, 22);
    expected.extend_from_slice(data);
    assert_eq!(data.len(), 22);
    assert_eq!(Request::sids_to_ids(&sids).unwrap().as_bytes(), expected);
}

#[test]
fn ids_to_sids_data() {
    let ids = [UnixId::uid(1000), UnixId::gid(4_294_967_295)];
    let data = b"U1000\nG4294967295\n\0";
    let mut expected = u32_at(request(26), 2128, 19);
    expected.extend_from_slice(data);
    assert_eq!(data.len(), 19);
    assert_eq!(Request::ids_to_sids(&ids).unwrap().as_bytes(), expected);
}

#[test]
fn caller_identity() {
    let mut built = Request::ping();
    built.identify(0x0a0b_0c0d, "s3d");
    let expected = text_at(u32_at(request(32), 12, 0x0a0b_0c0d), 280, "s3d");
    assert_eq!(built.as_bytes(), expected);

    let long = format!("{}é-tail", "a".repeat(30));
    built.identify(1, &long);
    let expected = text_at(u32_at(request(32), 12, 1), 280, &"a".repeat(30));
    assert_eq!(built.as_bytes(), expected);
    assert_eq!(built.as_bytes()[280 + 31], 0);

    built.identify(1, "x");
    assert_eq!(built.as_bytes(), text_at(u32_at(request(32), 12, 1), 280, "x"));
}

#[test]
fn arguments_refused() {
    assert!(Request::getpwnam(&"a".repeat(255)).is_ok());
    for bad in [&"a".repeat(256)[..], "al\0ice"] {
        assert!(matches!(Request::getpwnam(bad), Err(Error::Argument(_))));
        assert!(matches!(
            Request::lookup_name("DOM", bad),
            Err(Error::Argument(_))
        ));
        assert!(matches!(Request::domain_info(bad), Err(Error::Argument(_))));
    }
    let both = UnixId {
        kind: IdKind::Both,
        id: 1,
    };
    assert!(matches!(Request::ids_to_sids(&[both]), Err(Error::Argument(_))));
    let many = vec![sid("S-1-5-32-544"); 10082];
    assert!(Request::sids_to_ids(&many).is_ok());
    let more = vec![sid("S-1-5-32-544"); 10083];
    assert!(matches!(Request::sids_to_ids(&more), Err(Error::Argument(_))));
}

#[test]
fn response_length() {
    let whole = response(2, b"abc\0");
    assert_eq!(Reply::extra_len(&whole[..4008]).unwrap(), 4);
    assert!(Reply::parse(&whole).unwrap().is_ok());
    assert!(matches!(Reply::parse(&whole[..4010]), Err(Error::Malformed(_))));
    assert!(matches!(
        Reply::extra_len(&whole[..4007]),
        Err(Error::Malformed(_))
    ));
    let mut short = response(2, b"");
    short[0..4].copy_from_slice(&4007u32.to_ne_bytes());
    assert!(matches!(Reply::parse(&short), Err(Error::Malformed(_))));
}

#[test]
fn result_codes() {
    assert!(Reply::parse(&response(2, b"")).unwrap().is_ok());
    assert!(!Reply::parse(&response(0, b"")).unwrap().is_ok());
    assert!(!Reply::parse(&response(1, b"")).unwrap().is_ok());
}

#[test]
fn interface_version_report() {
    let bytes = u32_at(response(2, b""), 8, 33);
    assert_eq!(Reply::parse(&bytes).unwrap().interface_version(), 33);
}

#[test]
fn passwd_report() {
    let mut bytes = response(2, b"");
    bytes = text_at(bytes, 8, "DOM\\alice");
    bytes = text_at(bytes, 264, "*");
    bytes = u32_at(bytes, 520, 70001);
    bytes = u32_at(bytes, 524, 70513);
    bytes = text_at(bytes, 528, "Alice A.");
    bytes = text_at(bytes, 784, "/home/DOM/alice");
    bytes = text_at(bytes, 1040, "/bin/sh");
    assert_eq!(
        Reply::parse(&bytes).unwrap().passwd().unwrap(),
        Passwd {
            name: "DOM\\alice".into(),
            uid: 70001,
            gid: 70513,
            gecos: "Alice A.".into(),
            dir: "/home/DOM/alice".into(),
            shell: "/bin/sh".into(),
        }
    );
}

#[test]
fn passwd_text_rules() {
    let mut bytes = text_at(response(2, b""), 8, "alice");
    bytes[528] = 0xff;
    bytes[529] = b'x';
    let entry = Reply::parse(&bytes).unwrap().passwd().unwrap();
    assert_eq!(entry.gecos, "\u{fffd}x");

    let mut bad = response(2, b"");
    bad[8] = 0xff;
    assert!(matches!(
        Reply::parse(&bad).unwrap().passwd(),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        Reply::parse(&response(2, b"")).unwrap().passwd(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn group_report() {
    let mut bytes = response(2, b"DOM\\alice,DOM\\bob\0");
    bytes = text_at(bytes, 8, "DOM\\staff");
    bytes = u32_at(bytes, 520, 70513);
    bytes = u32_at(bytes, 524, 2);
    assert_eq!(
        Reply::parse(&bytes).unwrap().group().unwrap(),
        Group {
            name: "DOM\\staff".into(),
            gid: 70513,
            members: vec!["DOM\\alice".into(), "DOM\\bob".into()],
        }
    );

    let bytes = u32_at(text_at(response(2, b""), 8, "g"), 520, 7);
    assert_eq!(
        Reply::parse(&bytes).unwrap().group().unwrap().members,
        Vec::<String>::new()
    );
}

#[test]
fn group_member_count() {
    let bytes = u32_at(text_at(response(2, b"a,b\0"), 8, "g"), 524, 3);
    assert!(matches!(
        Reply::parse(&bytes).unwrap().group(),
        Err(Error::Malformed(_))
    ));
    let bytes = u32_at(text_at(response(2, b"a,,b\0"), 8, "g"), 524, 3);
    assert!(matches!(
        Reply::parse(&bytes).unwrap().group(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn gids_report() {
    let mut data = Vec::new();
    data.extend_from_slice(&70513u32.to_ne_bytes());
    data.extend_from_slice(&70001u32.to_ne_bytes());
    let bytes = u32_at(response(2, &data), 8, 2);
    assert_eq!(Reply::parse(&bytes).unwrap().gids().unwrap(), [70513, 70001]);

    let short = u32_at(response(2, &data), 8, 3);
    assert!(matches!(
        Reply::parse(&short).unwrap().gids(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn user_sids_report() {
    let bytes = u32_at(response(2, b"S-1-5-21-1-2-3-1104\nS-1-5-21-1-2-3-513\n\0"), 8, 2);
    assert_eq!(
        Reply::parse(&bytes).unwrap().sids().unwrap(),
        [sid("S-1-5-21-1-2-3-1104"), sid("S-1-5-21-1-2-3-513")]
    );
    let bad = u32_at(response(2, b"S-1-5-21-1-2-3-1104\nnot a sid\n\0"), 8, 2);
    assert!(matches!(
        Reply::parse(&bad).unwrap().sids(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn name_to_sid_report() {
    let bytes = u32_at(text_at(response(2, b""), 8, "S-1-5-32-544"), 264, 4);
    assert_eq!(
        Reply::parse(&bytes).unwrap().sid().unwrap(),
        Some((sid("S-1-5-32-544"), SidType::Alias))
    );
    let unknown = u32_at(text_at(response(2, b""), 8, "S-0-0"), 264, 8);
    assert_eq!(Reply::parse(&unknown).unwrap().sid().unwrap(), None);
    let bad = text_at(response(2, b""), 8, "S-1-x");
    assert!(matches!(
        Reply::parse(&bad).unwrap().sid(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn sid_to_name_report() {
    let mut bytes = response(2, b"");
    bytes = text_at(bytes, 8, "BUILTIN");
    bytes = text_at(bytes, 264, "Administrators");
    bytes = u32_at(bytes, 520, 4);
    assert_eq!(
        Reply::parse(&bytes).unwrap().lookup().unwrap(),
        Name {
            domain: "BUILTIN".into(),
            name: "Administrators".into(),
            kind: SidType::Alias,
        }
    );
}

#[test]
fn sid_type_codes() {
    let expected = [
        SidType::None,
        SidType::User,
        SidType::DomainGroup,
        SidType::Domain,
        SidType::Alias,
        SidType::WellKnownGroup,
        SidType::Deleted,
        SidType::Invalid,
        SidType::Unknown,
        SidType::Computer,
        SidType::Label,
        SidType::Other(11),
    ];
    for (code, kind) in expected.into_iter().enumerate() {
        let mut bytes = text_at(response(2, b""), 264, "n");
        bytes = u32_at(bytes, 520, code as u32);
        assert_eq!(Reply::parse(&bytes).unwrap().lookup().unwrap().kind, kind);
    }
}

#[test]
fn ids_report() {
    let bytes = response(2, b"U70001\n\nG70513\nB70600\n\0");
    assert_eq!(
        Reply::parse(&bytes).unwrap().ids(4).unwrap(),
        [
            Some(UnixId::uid(70001)),
            None,
            Some(UnixId::gid(70513)),
            Some(UnixId {
                kind: IdKind::Both,
                id: 70600
            }),
        ]
    );
}

#[test]
fn ids_report_refusals() {
    for data in [&b"U1\n\0"[..], b"U1\nG2\nU3\n\0", b"U1\nGx\n\0", b"U1\nG\n\0"] {
        let bytes = response(2, data);
        assert!(
            matches!(Reply::parse(&bytes).unwrap().ids(2), Err(Error::Malformed(_))),
            "{data:?}"
        );
    }
}

#[test]
fn mapped_sids_report() {
    let bytes = response(2, b"S-1-5-21-1-2-3-1104\n-\nS-1-5-32-544\n\0");
    assert_eq!(
        Reply::parse(&bytes).unwrap().mapped_sids(3).unwrap(),
        [Some(sid("S-1-5-21-1-2-3-1104")), None, Some(sid("S-1-5-32-544"))]
    );
    assert!(matches!(
        Reply::parse(&bytes).unwrap().mapped_sids(5),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn names_report() {
    let bytes = u32_at(response(2, b"alice,bob\0"), 8, 2);
    assert_eq!(Reply::parse(&bytes).unwrap().names().unwrap(), ["alice", "bob"]);
    assert_eq!(
        Reply::parse(&response(2, b"")).unwrap().names().unwrap(),
        Vec::<String>::new()
    );
    let miscounted = u32_at(response(2, b"alice,bob\0"), 8, 3);
    assert!(matches!(
        Reply::parse(&miscounted).unwrap().names(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn domains_report() {
    let data = b"BUILTIN\\\\S-1-5-32\\Local\\No\\No\\No\\Online\n\
DOM\\dom.example\\S-1-5-21-1-2-3\\Workstation\\No\\No\\Yes\\Offline\n\
OTHER\\other.example\\S-1-5-21-4-5-6\\Routed (via DOM)\\Yes\\Yes\\No\\Online\0";
    let bytes = u32_at(response(2, data), 8, 3);
    assert_eq!(
        Reply::parse(&bytes).unwrap().domains().unwrap(),
        [
            Domain {
                name: "BUILTIN".into(),
                dns_name: String::new(),
                sid: Some(sid("S-1-5-32")),
                kind: TrustKind::Local,
                transitive: false,
                incoming: false,
                outgoing: false,
                online: true,
            },
            Domain {
                name: "DOM".into(),
                dns_name: "dom.example".into(),
                sid: Some(sid("S-1-5-21-1-2-3")),
                kind: TrustKind::Workstation,
                transitive: false,
                incoming: false,
                outgoing: true,
                online: false,
            },
            Domain {
                name: "OTHER".into(),
                dns_name: "other.example".into(),
                sid: Some(sid("S-1-5-21-4-5-6")),
                kind: TrustKind::Other("Routed (via DOM)".into()),
                transitive: true,
                incoming: true,
                outgoing: false,
                online: true,
            },
        ]
    );
}

#[test]
fn trust_kinds() {
    for (text, kind) in [
        ("Local", TrustKind::Local),
        ("Workstation", TrustKind::Workstation),
        ("PDC", TrustKind::Pdc),
        ("RWDC", TrustKind::Rwdc),
        ("RODC", TrustKind::Rodc),
        ("External", TrustKind::External),
        ("In Forest", TrustKind::InForest),
        ("Forest", TrustKind::Forest),
    ] {
        let line = format!("D\\\\S-1-5-21-1-2-3\\{text}\\No\\No\\No\\Online\0");
        let bytes = u32_at(response(2, line.as_bytes()), 8, 1);
        let domains = Reply::parse(&bytes).unwrap().domains().unwrap();
        assert_eq!(domains[0].kind, kind, "{text}");
    }
}

#[test]
fn domains_report_refusals() {
    let short = u32_at(response(2, b"D\\\\S-1-5-21-1\\Local\\No\\No\\Online\0"), 8, 1);
    assert!(matches!(
        Reply::parse(&short).unwrap().domains(),
        Err(Error::Malformed(_))
    ));
    let line = b"D\\\\S-0-0\\Local\\No\\No\\No\\Online\0";
    let overcounted = u32_at(response(2, line), 8, 0);
    assert!(matches!(
        Reply::parse(&overcounted).unwrap().domains(),
        Err(Error::Malformed(_))
    ));
    let no_sid = u32_at(response(2, line), 8, 1);
    assert_eq!(Reply::parse(&no_sid).unwrap().domains().unwrap()[0].sid, None);
}

#[test]
fn domains_fewer_than_counted() {
    let line = b"D\\\\S-1-5-21-1-2-3\\Local\\No\\No\\No\\Online\0";
    let fewer = u32_at(response(2, line), 8, 4);
    let domains = Reply::parse(&fewer).unwrap().domains().unwrap();
    assert_eq!(domains.len(), 1);
    assert_eq!(domains[0].name, "D");
    let none = u32_at(response(2, b""), 8, 3);
    assert_eq!(Reply::parse(&none).unwrap().domains().unwrap(), Vec::new());
}

#[test]
fn domain_info_report() {
    let mut bytes = response(2, b"");
    bytes = text_at(bytes, 8, "DOM");
    bytes = text_at(bytes, 264, "dom.example");
    bytes = text_at(bytes, 520, "S-1-5-21-1-2-3");
    bytes[777] = 1;
    bytes[778] = 1;
    assert_eq!(
        Reply::parse(&bytes).unwrap().domain_info().unwrap(),
        DomainInfo {
            name: "DOM".into(),
            dns_name: "dom.example".into(),
            sid: Some(sid("S-1-5-21-1-2-3")),
            native_mode: false,
            active_directory: true,
            primary: true,
        }
    );
}

#[test]
fn info_report() {
    let mut bytes = text_at(response(2, b""), 9, "4.24.4");
    bytes[8] = b'\\';
    assert_eq!(
        Reply::parse(&bytes).unwrap().info().unwrap(),
        Info {
            separator: '\\',
            version: "4.24.4".into(),
        }
    );
    assert!(matches!(
        Reply::parse(&response(2, b"")).unwrap().info(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn name_and_text_reports() {
    let bytes = text_at(response(2, b"dc1.dom.example\0"), 8, "DOM");
    let reply = Reply::parse(&bytes).unwrap();
    assert_eq!(reply.name().unwrap(), "DOM");
    assert_eq!(reply.text().unwrap(), "dc1.dom.example");
}

#[test]
fn dcs_report() {
    let bytes = u32_at(response(2, b"dc1\n192.0.2.1\ndc2\n192.0.2.2\n\0"), 8, 2);
    assert_eq!(
        Reply::parse(&bytes).unwrap().dcs().unwrap(),
        [
            Dc {
                name: "dc1".into(),
                address: "192.0.2.1".into()
            },
            Dc {
                name: "dc2".into(),
                address: "192.0.2.2".into()
            },
        ]
    );
}

#[test]
fn status_report() {
    let mut bytes = u32_at(response(0, b""), 8, 0xc000_0022);
    bytes = text_at(bytes, 12, "NT_STATUS_ACCESS_DENIED");
    bytes = text_at(bytes, 268, "Access denied");
    assert_eq!(
        Reply::parse(&bytes).unwrap().status(),
        Some(Status::Nt {
            code: 0xc000_0022,
            name: "NT_STATUS_ACCESS_DENIED".into(),
            message: "Access denied".into(),
        })
    );
    assert_eq!(Reply::parse(&response(0, b"")).unwrap().status(), None);
}

fn passwd_entry(name: &str, uid: u32, shell: &str) -> Vec<u8> {
    let mut entry = vec![0; 1288];
    entry = text_at(entry, 0, name);
    entry = u32_at(entry, 512, uid);
    entry = u32_at(entry, 516, uid + 1);
    entry = text_at(entry, 520, "gecos");
    entry = text_at(entry, 776, "/home");
    text_at(entry, 1032, shell)
}

#[test]
fn passwd_batch_report() {
    let mut data = passwd_entry("alice", 70001, "/bin/sh");
    data.extend_from_slice(&passwd_entry("bob", 70002, "/bin/zsh"));
    let bytes = u32_at(response(2, &data), 8, 2);
    let batch = Reply::parse(&bytes).unwrap().passwd_batch().unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].name, "alice");
    assert_eq!((batch[0].uid, batch[0].gid), (70001, 70002));
    assert_eq!(batch[1].name, "bob");
    assert_eq!(batch[1].shell, "/bin/zsh");
    assert_eq!(batch[1].dir, "/home");

    let short = u32_at(response(2, &data), 8, 3);
    assert!(matches!(
        Reply::parse(&short).unwrap().passwd_batch(),
        Err(Error::Malformed(_))
    ));
}

fn group_entry(name: &str, gid: u32, members: u32, offset: u32) -> Vec<u8> {
    let mut entry = vec![0; 524];
    entry = text_at(entry, 0, name);
    entry = u32_at(entry, 512, gid);
    entry = u32_at(entry, 516, members);
    u32_at(entry, 520, offset)
}

#[test]
fn group_batch_report() {
    let mut data = group_entry("staff", 70513, 2, 0);
    data.extend_from_slice(&group_entry("empty", 70514, 0, 0));
    data.extend_from_slice(&group_entry("ops", 70515, 1, 10));
    data.extend_from_slice(b"alice,bob\0carol\0");
    let bytes = u32_at(response(2, &data), 8, 3);
    assert_eq!(
        Reply::parse(&bytes).unwrap().group_batch().unwrap(),
        [
            Group {
                name: "staff".into(),
                gid: 70513,
                members: vec!["alice".into(), "bob".into()],
            },
            Group {
                name: "empty".into(),
                gid: 70514,
                members: vec![],
            },
            Group {
                name: "ops".into(),
                gid: 70515,
                members: vec!["carol".into()],
            },
        ]
    );

    let mut data = group_entry("ops", 70515, 1, 99);
    data.extend_from_slice(b"carol\0");
    let bytes = u32_at(response(2, &data), 8, 1);
    assert!(matches!(
        Reply::parse(&bytes).unwrap().group_batch(),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn sid_forms() {
    assert_eq!(sid("S-1-5-21-0042-7").as_str(), "S-1-5-21-42-7");
    assert_eq!(sid("S-1-0x000000000005-32").as_str(), "S-1-5-32");
    assert_eq!(sid("S-1-4294967296").as_str(), "S-1-0x000100000000");
    assert_eq!(sid("S-1-5").to_string(), "S-1-5");
    let fifteen = format!("S-1-5{}", "-1".repeat(15));
    assert!(fifteen.parse::<Sid>().is_ok());
    for bad in [
        "",
        "S-1",
        "S-1-",
        "s-1-5",
        "S-2-5",
        "S-1-5-",
        "S-1-5--1",
        "S-1-5-+1",
        "S-1-5- 1",
        "S-1-5-4294967296",
        "S-1-281474976710656",
        "S-1-0x",
        &format!("S-1-5{}", "-1".repeat(16)),
    ] {
        assert!(bad.parse::<Sid>().is_err(), "{bad:?}");
    }
}
