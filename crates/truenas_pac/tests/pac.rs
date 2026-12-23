// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [MS-PAC], [MS-DTYP] and [MS-RPCE].

mod common;

use common::{Logon, client_info, logon, pac, sid, upn_dns};
use std::str::FromStr;

use truenas_pac::{GroupAttributes, Origin, Pac, Sid, TokenSid, member_keeps};

/// [MS-PAC] 2.2.1.
const GROUP: u32 = 0x7;

fn token(text: &str, attributes: u32, origin: Origin) -> TokenSid {
    TokenSid {
        sid: text.parse().unwrap(),
        attributes: GroupAttributes::from_bits_truncate(attributes),
        origin,
    }
}

/// [MS-PAC] 2.5 and [MS-RPCE] 2.2.6.
#[test]
fn a_logon_information_written_out_by_hand() {
    #[rustfmt::skip]
    let info: &[u8] = &[
        // The common type header of [MS-RPCE] 2.2.6.1: version 1, little-endian, a length of 8, filler.
        0x01, 0x10, 0x08, 0x00, 0xcc, 0xcc, 0xcc, 0xcc,
        // The private header of 2.2.6.2: a body of 264 bytes with its padding, and filler.
        0x08, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // The top-level pointer's referent id.
        0x00, 0x00, 0x02, 0x00,
        // LogonTime, LogoffTime, KickOffTime, PasswordLastSet, PasswordCanChange, PasswordMustChange.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // EffectiveName, FullName, LogonScript, ProfilePath, HomeDirectory and HomeDirectoryDrive, each a
        // length of 0, a maximum length of 0 and a null buffer.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // LogonCount and BadPasswordCount.
        0x00, 0x00, 0x00, 0x00,
        // UserId 1001, PrimaryGroupId 513, GroupCount 1, and the GroupIds pointer.
        0xe9, 0x03, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x02, 0x00,
        // UserFlags, then UserSessionKey.
        0x00, 0x00, 0x00, 0x00,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // LogonServer and LogonDomainName, empty, then the LogonDomainId pointer.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x08, 0x00, 0x02, 0x00,
        // Reserved1, UserAccountControl, SubAuthStatus.
        0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // LastSuccessfulILogon, LastFailedILogon, FailedILogonCount and Reserved3.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // SidCount, ExtraSids, ResourceGroupDomainSid, ResourceGroupCount and ResourceGroupIds.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // GroupIds: the count 1, then RelativeId 513 with the attributes 7.
        0x01, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x07, 0x00, 0x00, 0x00,
        // LogonDomainId, S-1-5-21-1-2-3: the count 4, revision 1, four sub-authorities, the authority 5,
        // then 21, 1, 2 and 3.
        0x04, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
        // Padding to a multiple of eight.
        0x00, 0x00, 0x00, 0x00,
    ];
    #[rustfmt::skip]
    let mut bytes = vec![
        // [MS-PAC] 2.3: one buffer, version 0. 2.4: the logon information, its size, at offset 24.
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x18, 0x01, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    bytes.extend_from_slice(info);
    let decoded = Pac::decode(&bytes).unwrap();
    assert_eq!(
        decoded.sids().unwrap(),
        [
            token("S-1-5-21-1-2-3-1001", 0, Origin::User),
            token("S-1-5-21-1-2-3-513", 0, Origin::PrimaryGroup),
            token("S-1-5-21-1-2-3-513", GROUP, Origin::Group),
        ]
    );
    assert_eq!((decoded.client(), decoded.upn_dns()), (None, None));
}

/// [MS-PAC] 2.5.
#[test]
fn the_sids_of_each_field_in_token_order() {
    let built = logon(&Logon {
        effective_name: Some("alice".into()),
        user_id: 1001,
        primary_group_id: 513,
        groups: Some(vec![(513, GROUP), (1105, GROUP)]),
        user_flags: 0x20 | 0x200,
        logon_domain_name: Some("AD".into()),
        domain: Some(sid(5, &[21, 1, 2, 3])),
        extra: Some(vec![
            (Some(sid(5, &[21, 7, 8, 9, 1200])), 0x2000_0000 | GROUP),
            (Some(sid(18, &[1])), GROUP),
        ]),
        resource_domain: Some(sid(5, &[21, 4, 5, 6])),
        resources: Some(vec![(1300, 0x2000_0000 | GROUP)]),
        ..Logon::default()
    });
    let decoded = Pac::decode(&pac(&[(1, built)])).unwrap();
    assert_eq!(
        decoded.sids().unwrap(),
        [
            token("S-1-5-21-1-2-3-1001", 0, Origin::User),
            token("S-1-5-21-1-2-3-513", 0, Origin::PrimaryGroup),
            token("S-1-5-21-1-2-3-513", GROUP, Origin::Group),
            token("S-1-5-21-1-2-3-1105", GROUP, Origin::Group),
            token("S-1-5-21-7-8-9-1200", 0x2000_0000 | GROUP, Origin::ExtraSid),
            token("S-1-18-1", GROUP, Origin::ExtraSid),
            token("S-1-5-21-4-5-6-1300", 0x2000_0000 | GROUP, Origin::ResourceGroup),
        ]
    );
    let resource = &decoded.sids().unwrap()[6];
    assert_eq!(resource.attributes.bits(), 0x2000_0007);
}

/// [MS-PAC] 4.1.2.2, each row of its table at the boundary of a member whose own account domain is
/// S-1-5-21-10-20-30. The AlwaysFilter SIDs and every SID of the member's own domain are dropped, and the rest are
/// kept: the NeverFilter SIDs, Enterprise Domain Controllers, the accounts of other domains and SIDs that the table
/// does not name.
#[test]
fn the_member_boundary() {
    let local = Sid::from_str("S-1-5-21-10-20-30").unwrap();
    let rows = [
        ("S-1-0-0", false),
        ("S-1-1-0", false),
        ("S-1-2-0", false),
        ("S-1-3-0", false),
        ("S-1-3-3", false),
        ("S-1-4-1", true),
        ("S-1-5-1", false),
        ("S-1-5-5-0-1234", false),
        ("S-1-5-7", false),
        ("S-1-5-9", true),
        ("S-1-5-11", false),
        ("S-1-5-15", true),
        ("S-1-5-17", false),
        ("S-1-5-18", false),
        ("S-1-5-21-1", false),
        ("S-1-5-21-1-2", false),
        ("S-1-5-21-1-2-3", false),
        ("S-1-5-21-1-2-3-4-5", false),
        ("S-1-5-21-0-0-0-496", true),
        ("S-1-5-21-0-0-0-497", true),
        ("S-1-5-21-1-2-3-500", true),
        ("S-1-5-21-1-2-3-519", true),
        ("S-1-5-21-1-2-3-1105", true),
        ("S-1-5-21-10-20-30-500", false),
        ("S-1-5-21-10-20-30-1001", false),
        ("S-1-5-32-544", false),
        ("S-1-5-32-555", false),
        ("S-1-5-64-10", false),
        ("S-1-5-999", false),
        ("S-1-5-1000-1", true),
        ("S-1-5-1100-7", true),
        ("S-1-6-1", false),
        ("S-1-7-1", false),
        ("S-1-8-1", false),
        ("S-1-9-1", false),
        ("S-1-10-1", true),
        ("S-1-18-1", true),
        ("S-1-18-2", true),
    ];
    for (text, kept) in rows {
        let sid = Sid::from_str(text).unwrap();
        assert_eq!(member_keeps(&sid, &local), kept, "{text}");
    }
}

/// [MS-PAC] 4.1.2.2: the SIDs that a member takes are those of the token that its boundary keeps, in their order.
#[test]
fn the_sids_that_a_member_takes() {
    let built = logon(&Logon {
        effective_name: Some("alice".into()),
        user_id: 1001,
        primary_group_id: 513,
        groups: Some(vec![(513, GROUP)]),
        user_flags: 0x20 | 0x200,
        logon_domain_name: Some("AD".into()),
        domain: Some(sid(5, &[21, 1, 2, 3])),
        extra: Some(vec![
            (Some(sid(5, &[32, 544])), GROUP),
            (Some(sid(5, &[21, 7, 8, 9, 1200])), 0x2000_0000 | GROUP),
        ]),
        resource_domain: Some(sid(5, &[21, 4, 5, 6])),
        resources: Some(vec![(1300, 0x2000_0000 | GROUP)]),
        ..Logon::default()
    });
    let decoded = Pac::decode(&pac(&[(1, built)])).unwrap();
    let local = Sid::from_str("S-1-5-21-4-5-6").unwrap();
    assert_eq!(
        decoded.member_sids(&local).unwrap(),
        [
            token("S-1-5-21-1-2-3-1001", 0, Origin::User),
            token("S-1-5-21-1-2-3-513", 0, Origin::PrimaryGroup),
            token("S-1-5-21-1-2-3-513", GROUP, Origin::Group),
            token("S-1-5-21-7-8-9-1200", 0x2000_0000 | GROUP, Origin::ExtraSid),
        ]
    );
    assert_eq!(Pac::decode(&pac(&[])).unwrap().member_sids(&local), None);
}

/// [MS-PAC] 2.5.
#[test]
fn a_user_id_of_zero_names_the_first_extra_sid() {
    let built = logon(&Logon {
        primary_group_id: 513,
        user_flags: 0x20,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        extra: Some(vec![
            (Some(sid(5, &[21, 9, 9, 9, 1001])), 0),
            (Some(sid(18, &[1])), GROUP),
        ]),
        ..Logon::default()
    });
    let decoded = Pac::decode(&pac(&[(1, built)])).unwrap();
    assert_eq!(
        decoded.sids().unwrap(),
        [
            token("S-1-5-21-9-9-9-1001", 0, Origin::User),
            token("S-1-5-21-1-2-3-513", 0, Origin::PrimaryGroup),
            token("S-1-18-1", GROUP, Origin::ExtraSid),
        ]
    );
    let without = logon(&Logon {
        primary_group_id: 513,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Logon::default()
    });
    let error = Pac::decode(&pac(&[(1, without)])).unwrap_err();
    assert_eq!(error.what(), "a UserId of 0 without extra SIDs");
}

/// [MS-PAC] 2.5.
#[test]
fn the_flags_must_say_what_the_fields_hold() {
    let base = Logon {
        user_id: 1001,
        primary_group_id: 513,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Logon::default()
    };
    let extra = Logon {
        extra: Some(vec![(Some(sid(18, &[1])), GROUP)]),
        ..base.clone()
    };
    let error = Pac::decode(&pac(&[(1, logon(&extra))])).unwrap_err();
    assert_eq!(error.what(), "extra SIDs without the D bit of UserFlags");
    let resources = Logon {
        resource_domain: Some(sid(5, &[21, 4, 5, 6])),
        resources: Some(vec![(1300, GROUP)]),
        ..base.clone()
    };
    let error = Pac::decode(&pac(&[(1, logon(&resources))])).unwrap_err();
    assert_eq!(error.what(), "resource groups without the H bit of UserFlags");
}

/// [MS-PAC] 2.5 and [MS-DTYP] 2.3.10.
#[test]
fn counts_that_disagree_are_refused() {
    let base = Logon {
        user_id: 1001,
        primary_group_id: 513,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Logon::default()
    };
    let miscounted = Logon {
        groups: Some(vec![(513, GROUP)]),
        group_count: Some(2),
        ..base.clone()
    };
    let error = Pac::decode(&pac(&[(1, logon(&miscounted))])).unwrap_err();
    assert_eq!(error.what(), "an array whose count is not the structure's");
    let null = Logon {
        user_flags: 0x20,
        extra: Some(vec![(None, GROUP)]),
        ..base.clone()
    };
    let error = Pac::decode(&pac(&[(1, logon(&null))])).unwrap_err();
    assert_eq!(error.what(), "an extra SID whose pointer is null");
    let named = Logon {
        effective_name: Some("alice".into()),
        ..base.clone()
    };
    let mut bytes = logon(&named);
    // EffectiveName's Length, after the 16 bytes of headers, the pointer and the six times.
    bytes[16 + 4 + 48] = 12;
    let error = Pac::decode(&pac(&[(1, bytes)])).unwrap_err();
    assert_eq!(error.what(), "a string whose lengths are not those of its buffer");
}

/// [MS-PAC] 2.7.
#[test]
fn the_client_information() {
    #[rustfmt::skip]
    let info = vec![
        // ClientId, a FILETIME, little-endian.
        0x00, 0x80, 0x3e, 0xd5, 0xde, 0xb1, 0x9d, 0x01,
        // NameLength, 8 bytes, then "user" in UTF-16.
        0x08, 0x00, 0x75, 0x00, 0x73, 0x00, 0x65, 0x00, 0x72, 0x00,
    ];
    let decoded = Pac::decode(&pac(&[(0xA, info)])).unwrap();
    let client = decoded.client().unwrap();
    assert_eq!(
        (client.auth_time, client.name.as_str()),
        (0x019d_b1de_d53e_8000, "user")
    );
    assert_eq!(decoded.sids(), None);
    // "u" and then a high surrogate with no low surrogate after it.
    let unpaired = vec![0, 0, 0, 0, 0, 0, 0, 0, 0x04, 0x00, 0x75, 0x00, 0x00, 0xd8];
    let error = Pac::decode(&pac(&[(0xA, unpaired)])).unwrap_err();
    assert_eq!(error.what(), "a client name that is not UTF-16");
}

/// [MS-PAC] 2.10.
#[test]
fn the_upn_and_dns_information() {
    #[rustfmt::skip]
    let info = vec![
        // UpnLength 10 at offset 16, DnsDomainNameLength 6 at offset 32, and the U flag.
        0x0a, 0x00, 0x10, 0x00, 0x06, 0x00, 0x20, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        // "a@B.C" in UTF-16.
        0x61, 0x00, 0x40, 0x00, 0x42, 0x00, 0x2e, 0x00, 0x43, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // "B.C" in UTF-16.
        0x42, 0x00, 0x2e, 0x00, 0x43, 0x00,
    ];
    let upn = Pac::decode(&pac(&[(0xC, info)]))
        .unwrap()
        .upn_dns()
        .cloned()
        .unwrap();
    assert_eq!(
        (upn.upn.as_str(), upn.dns_domain.as_str(), upn.constructed),
        ("a@B.C", "B.C", true)
    );
    assert_eq!((upn.sam_name, upn.sid), (None, None));

    let extended = upn_dns(
        "alice@ad.example",
        "AD.EXAMPLE",
        0x2,
        Some(("alice", sid(5, &[21, 1, 2, 3, 1001]))),
    );
    let upn = Pac::decode(&pac(&[(0xC, extended)]))
        .unwrap()
        .upn_dns()
        .cloned()
        .unwrap();
    assert_eq!(
        (
            upn.upn.as_str(),
            upn.dns_domain.as_str(),
            upn.constructed,
            upn.sam_name.as_deref()
        ),
        ("alice@ad.example", "AD.EXAMPLE", false, Some("alice"))
    );
    assert_eq!(upn.sid.unwrap().to_string(), "S-1-5-21-1-2-3-1001");
}

/// [MS-PAC] 2.3 and 2.4.
#[test]
fn the_container() {
    let client = || client_info(1, "user");
    let good = pac(&[(0x99, vec![1, 2, 3]), (0xA, client())]);
    assert_eq!(Pac::decode(&good).unwrap().client().unwrap().name, "user");

    let mut version = good.clone();
    version[4] = 1;
    assert_eq!(
        Pac::decode(&version).unwrap_err().what(),
        "a PAC whose version is not 0"
    );
    // The offset of the second buffer, the client information.
    let offset = 8 + 16 + 8;
    let mut misaligned = good.clone();
    misaligned[offset] += 1;
    assert_eq!(
        Pac::decode(&misaligned).unwrap_err().what(),
        "a buffer whose offset is not a multiple of eight"
    );
    let mut inside = good.clone();
    inside[offset] = 32;
    assert_eq!(
        Pac::decode(&inside).unwrap_err().what(),
        "a buffer that lies within the PAC's header"
    );
    let mut overrun = good.clone();
    overrun[offset - 4] = 0xff;
    assert_eq!(
        Pac::decode(&overrun).unwrap_err().what(),
        "a buffer that overruns the PAC"
    );
    let mut count = good.clone();
    count[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Pac::decode(&count).unwrap_err().what(),
        "a PAC whose buffers overrun it"
    );
    assert_eq!(
        Pac::decode(&pac(&[(0xA, client()), (0xA, client())]))
            .unwrap_err()
            .what(),
        "a second client information"
    );
    let base = Logon {
        user_id: 1001,
        primary_group_id: 513,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Logon::default()
    };
    assert_eq!(
        Pac::decode(&pac(&[(1, logon(&base)), (1, logon(&base))]))
            .unwrap_err()
            .what(),
        "a second logon information"
    );

    let mit = pac(&[
        (0xA, client()),
        (0x6, vec![0x10, 0, 0, 0, 1, 2, 3, 4]),
        (0x7, vec![0x10, 0, 0, 0, 5, 6, 7, 8]),
        (0x10, vec![0x10, 0, 0, 0, 9, 10, 11, 12]),
    ]);
    let mit = Pac::decode(&mit).unwrap();
    assert_eq!(
        (mit.sids(), mit.upn_dns(), mit.client().unwrap().name.as_str()),
        (None, None, "user")
    );
    assert_eq!(Pac::decode(&[0; 8]).unwrap(), Pac::decode(&pac(&[])).unwrap());
}
