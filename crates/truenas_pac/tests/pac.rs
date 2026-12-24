// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [MS-PAC], [MS-DTYP] and [MS-RPCE].

mod common;

use common::{Device, Logon, client_info, delegation, device, logon, pac, sid, upn_dns};
use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use truenas_pac::{Delegation, GroupAttributes, LogonTimes, Origin, Pac, Sid, TokenSid, member_keeps};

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

/// [MS-PAC] 2.5 and [MS-DTYP] 2.3.10, which hold a name of the logon information to its lengths and not its
/// units, so a FullName of U+D800 alone and a LogonDomainName of U+DC00 alone decode.
#[test]
fn a_name_that_is_not_utf16_decodes() {
    #[rustfmt::skip]
    let bytes = [
        // [MS-PAC] 2.3: one buffer, version 0. 2.4: the logon information, 296 bytes, at offset 24.
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x00, 0x28, 0x01, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // The common type header of [MS-RPCE] 2.2.6.1, then the private header of 2.2.6.2 with a body of
        // 280 bytes.
        0x01, 0x10, 0x08, 0x00, 0xcc, 0xcc, 0xcc, 0xcc,
        0x18, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // The top-level pointer's referent id.
        0x00, 0x00, 0x02, 0x00,
        // LogonTime, LogoffTime, KickOffTime, PasswordLastSet, PasswordCanChange, PasswordMustChange.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // EffectiveName, empty, then FullName, a length of 2, a maximum length of 2 and its buffer's
        // referent id.
        0, 0, 0, 0, 0, 0, 0, 0,
        0x02, 0x00, 0x02, 0x00, 0x04, 0x00, 0x02, 0x00,
        // LogonScript, ProfilePath, HomeDirectory and HomeDirectoryDrive, empty.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // LogonCount and BadPasswordCount.
        0x00, 0x00, 0x00, 0x00,
        // UserId 1001, PrimaryGroupId 513, GroupCount 0, and a null GroupIds.
        0xe9, 0x03, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // UserFlags, then UserSessionKey.
        0x00, 0x00, 0x00, 0x00,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // LogonServer, empty, then LogonDomainName, a length of 2, a maximum length of 2 and its buffer's
        // referent id, then the LogonDomainId pointer.
        0, 0, 0, 0, 0, 0, 0, 0,
        0x02, 0x00, 0x02, 0x00, 0x08, 0x00, 0x02, 0x00,
        0x0c, 0x00, 0x02, 0x00,
        // Reserved1, UserAccountControl, SubAuthStatus, LastSuccessfulILogon, LastFailedILogon,
        // FailedILogonCount and Reserved3.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // SidCount, ExtraSids, ResourceGroupDomainSid, ResourceGroupCount and ResourceGroupIds.
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        // FullName's buffer: the maximum count 1, the offset 0, the actual count 1, then U+D800 and padding.
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0xd8, 0x00, 0x00,
        // LogonDomainName's buffer, the same with U+DC00.
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0xdc, 0x00, 0x00,
        // LogonDomainId, S-1-5-21-1-2-3: the count 4, revision 1, four sub-authorities, the authority 5,
        // then 21, 1, 2 and 3.
        0x04, 0x00, 0x00, 0x00,
        0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00,
    ];
    let decoded = Pac::decode(&bytes).unwrap();
    assert_eq!(
        decoded.sids().unwrap(),
        [
            token("S-1-5-21-1-2-3-1001", 0, Origin::User),
            token("S-1-5-21-1-2-3-513", 0, Origin::PrimaryGroup),
        ]
    );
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
/// S-1-5-21-10-20-30. The AlwaysFilter SIDs and every SID of the member's own domain are dropped, and the
/// rest are kept: the NeverFilter SIDs, Enterprise Domain Controllers, the accounts of other domains and SIDs
/// that the table does not name.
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

/// [MS-PAC] 4.1.2.2: the SIDs that a member takes are those of the token that its boundary keeps, in their
/// order.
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
    let delegated = || delegation(Some("cifs/fs.example.com"), 0, None);
    let device_info = || {
        device(&Device {
            user_id: 1105,
            primary_group_id: 515,
            domain: Some(sid(5, &[21, 1, 2, 3])),
            ..Device::default()
        })
    };
    for (kind, buffer, what) in [
        (0xB, delegated(), "a second delegation information"),
        (0xE, device_info(), "a second device information"),
        (0xD, Vec::new(), "a second client claims information"),
        (0xF, Vec::new(), "a second device claims information"),
    ] {
        let twice = pac(&[(kind, buffer.clone()), (kind, buffer)]);
        assert_eq!(Pac::decode(&twice).unwrap_err().what(), what);
    }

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

/// [MS-PAC] 2.5 and [MS-DTYP] 2.3.3: a FILETIME counts intervals of 100 nanoseconds from 1601-01-01, which is
/// 11644473600 seconds before 1970-01-01, and 0x7FFFFFFFFFFFFFFF is a time that never comes.
#[test]
fn the_logon_times() {
    let base = Logon {
        user_id: 1001,
        primary_group_id: 513,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Logon::default()
    };
    let times = |logoff: u64, kick_off: u64| {
        let built = logon(&Logon {
            logoff,
            kick_off,
            ..base.clone()
        });
        Pac::decode(&pac(&[(1, built)])).unwrap().logon_times().unwrap()
    };
    assert_eq!(
        times(
            (1_767_225_600 + 11_644_473_600) * 10_000_000 + 1_234_567,
            0x7fff_ffff_ffff_ffff
        ),
        LogonTimes {
            logoff: Some(UNIX_EPOCH + Duration::new(1_767_225_600, 123_456_700)),
            kick_off: None,
        }
    );
    assert_eq!(
        times(0x7fff_ffff_ffff_ffff, 10_000_000),
        LogonTimes {
            logoff: None,
            kick_off: Some(UNIX_EPOCH - Duration::from_secs(11_644_473_599)),
        }
    );
    assert_eq!(Pac::decode(&pac(&[])).unwrap().logon_times(), None);
}

/// [MS-PAC] 2.9.
#[test]
fn the_delegation_information() {
    let target = Some("cifs/fs.example.com");
    let through = ["http/web.example.com", "host/app.example.com"];
    let decoded = Pac::decode(&pac(&[(0xB, delegation(target, 2, Some(&through)))])).unwrap();
    assert_eq!(
        decoded.delegation().unwrap(),
        &Delegation {
            proxy_target: "cifs/fs.example.com".into(),
            transited: vec!["http/web.example.com".into(), "host/app.example.com".into()],
        }
    );
    let direct = Pac::decode(&pac(&[(0xB, delegation(target, 0, None))])).unwrap();
    assert_eq!(direct.delegation().unwrap().transited, Vec::<String>::new());
    assert_eq!(Pac::decode(&pac(&[])).unwrap().delegation(), None);
    for (buffer, what) in [
        (
            delegation(None, 0, None),
            "a delegation information without its target",
        ),
        (
            delegation(target, 1, None),
            "a count of transited services whose pointer is null",
        ),
        (
            delegation(target, 3, Some(&through)),
            "an array whose count is not the structure's",
        ),
    ] {
        assert_eq!(Pac::decode(&pac(&[(0xB, buffer)])).unwrap_err().what(), what);
    }
}

/// [MS-PAC] 2.12 and 2.2.3.
#[test]
fn the_device_information() {
    let built = device(&Device {
        user_id: 1105,
        primary_group_id: 515,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        groups: Some(vec![(515, GROUP), (1200, GROUP)]),
        extra: Some(vec![(Some(sid(18, &[1])), GROUP)]),
        domain_groups: Some(vec![
            (
                Some(sid(5, &[21, 4, 5, 6])),
                vec![(1300, 0x2000_0000 | GROUP), (1301, 0x2000_0000 | GROUP)],
            ),
            (Some(sid(5, &[21, 7, 8, 9])), vec![(1400, 0x2000_0000 | GROUP)]),
        ]),
    });
    let decoded = Pac::decode(&pac(&[(0xE, built)])).unwrap();
    let all = [
        token("S-1-5-21-1-2-3-1105", 0, Origin::User),
        token("S-1-5-21-1-2-3-515", 0, Origin::PrimaryGroup),
        token("S-1-5-21-1-2-3-515", GROUP, Origin::Group),
        token("S-1-5-21-1-2-3-1200", GROUP, Origin::Group),
        token("S-1-18-1", GROUP, Origin::ExtraSid),
        token("S-1-5-21-4-5-6-1300", 0x2000_0000 | GROUP, Origin::DomainGroup),
        token("S-1-5-21-4-5-6-1301", 0x2000_0000 | GROUP, Origin::DomainGroup),
        token("S-1-5-21-7-8-9-1400", 0x2000_0000 | GROUP, Origin::DomainGroup),
    ];
    assert_eq!(decoded.device_sids().unwrap(), all);
    assert_eq!(decoded.sids(), None);
    let local = Sid::from_str("S-1-5-21-4-5-6").unwrap();
    let mut kept = all.to_vec();
    kept.remove(5);
    kept.remove(5);
    assert_eq!(decoded.member_device_sids(&local).unwrap(), kept);
    assert_eq!(Pac::decode(&pac(&[])).unwrap().member_device_sids(&local), None);
}

/// [MS-PAC] 2.12: a UserId of 0 makes the first extra SID the device.
#[test]
fn a_device_whose_user_id_is_zero() {
    let built = device(&Device {
        primary_group_id: 515,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        extra: Some(vec![
            (Some(sid(5, &[21, 9, 9, 9, 1105])), 0),
            (Some(sid(18, &[1])), GROUP),
        ]),
        ..Device::default()
    });
    let decoded = Pac::decode(&pac(&[(0xE, built)])).unwrap();
    assert_eq!(
        decoded.device_sids().unwrap(),
        [
            token("S-1-5-21-9-9-9-1105", 0, Origin::User),
            token("S-1-5-21-1-2-3-515", 0, Origin::PrimaryGroup),
            token("S-1-18-1", GROUP, Origin::ExtraSid),
        ]
    );
}

/// [MS-PAC] 2.12 and 2.2.3.
#[test]
fn device_information_that_breaks_a_rule_is_refused() {
    let base = Device {
        user_id: 1105,
        primary_group_id: 515,
        domain: Some(sid(5, &[21, 1, 2, 3])),
        ..Device::default()
    };
    for (built, what) in [
        (
            Device {
                domain_groups: Some(vec![(None, vec![(1300, GROUP)])]),
                ..base.clone()
            },
            "a domain group membership whose domain is null",
        ),
        (
            Device {
                user_id: 0,
                ..base.clone()
            },
            "a UserId of 0 without extra SIDs",
        ),
        (
            Device {
                domain: None,
                ..base.clone()
            },
            "a relative identifier without the SID of its domain",
        ),
    ] {
        assert_eq!(
            Pac::decode(&pac(&[(0xE, device(&built))])).unwrap_err().what(),
            what
        );
    }
}
