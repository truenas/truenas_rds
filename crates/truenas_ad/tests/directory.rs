// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Filter values, the searches for an account, a group and a trust, and what their entries say.

use std::str::FromStr;
use std::time::{Duration, UNIX_EPOCH};

use std::borrow::Cow;
use truenas_ad::{
    Account, DIRSYNC, DirSync, Error, ForestMember, Group, NOTIFICATION, Sid, Trust, control, current_time,
    dirsync, dirsync_flags, dns_name, escape, forest_domains, notification, token_groups,
};

use truenas_ldap::{Attribute, Control, Entry};

/// [MS-DTYP] 2.3.3.
const NEW_YEAR_2026: u64 = 1_767_225_600;
const UNIX_AFTER_1601: u64 = 11_644_473_600;
const TICK: Duration = Duration::from_nanos(100);
const TICKS_PER_SECOND: u64 = 10_000_000;

/// [MS-SAMR] 2.2.1.14.
const DOMAIN_GROUP_RID_USERS: u32 = 0x201;

/// RFC 4515 §3.
#[test]
fn filter_values() {
    assert_eq!(escape("alice"), "alice");
    assert_eq!(escape("a*b"), "a\\2ab");
    assert_eq!(escape("(x)"), "\\28x\\29");
    assert_eq!(escape("dom\\user"), "dom\\5cuser");
    assert_eq!(escape("nul\0"), "nul\\00");
    assert_eq!(escape("caf\u{e9}"), "caf\u{e9}");
}

fn account(control: u32, computed: u32, expires: Option<i64>, last_set: Option<i64>) -> Account {
    Account {
        dn: "CN=a,CN=Users,DC=ad,DC=test".into(),
        sam_account_name: "a".into(),
        sid: Sid::from_str("S-1-5-21-1-2-3-1104").unwrap(),
        user_account_control: control::NORMAL_ACCOUNT | control,
        computed_control: computed,
        expires,
        password_last_set: last_set,
        primary_group: DOMAIN_GROUP_RID_USERS,
        user_principal_name: None,
    }
}

/// [MS-ADTS] 2.2.16 and 3.1.1.4.5.17.
#[test]
fn what_an_account_says() {
    let usable = account(0, 0, None, Some(1));
    assert!(!usable.disabled());
    assert!(!usable.locked_out());
    assert!(!usable.password_expired());
    assert!(!usable.must_change_password());

    assert!(account(control::ACCOUNT_DISABLE, 0, None, Some(1)).disabled());
    assert!(!account(control::LOCKOUT, 0, None, Some(1)).locked_out());
    assert!(account(0, control::LOCKOUT, None, Some(1)).locked_out());
    let expired = account(0, control::PASSWORD_EXPIRED, None, Some(1));
    assert!(expired.password_expired());
    assert!(account(0, 0, None, Some(0)).must_change_password());
    assert!(account(0, 0, None, None).must_change_password());
}

/// [MS-ADTS] 3.1.1.4.5.17.
#[test]
fn some_accounts_need_no_new_password() {
    for exempt in [
        control::SMARTCARD_REQUIRED,
        control::DONT_EXPIRE_PASSWORD,
        control::INTERDOMAIN_TRUST_ACCOUNT,
        control::WORKSTATION_TRUST_ACCOUNT,
        control::SERVER_TRUST_ACCOUNT,
    ] {
        let account = account(exempt | control::NORMAL_ACCOUNT, 0, None, Some(0));
        assert!(!account.must_change_password(), "{exempt:#x}");
    }
    assert!(account(control::NORMAL_ACCOUNT, 0, None, Some(0)).must_change_password());
}

/// [MS-DTYP] 2.3.3.
#[test]
fn when_an_account_expires() {
    let new_year = (NEW_YEAR_2026 + UNIX_AFTER_1601) * TICKS_PER_SECOND;
    let expiring = account(0, 0, Some(new_year as i64), Some(1));
    let at = UNIX_EPOCH + Duration::from_secs(NEW_YEAR_2026);
    assert!(!expiring.expired(at - Duration::from_secs(1)));
    assert!(!expiring.expired(at));
    assert!(expiring.expired(at + TICK));
    assert!(!account(0, 0, None, Some(1)).expired(at));
    let early = account(0, 0, Some(1), Some(1));
    assert!(early.expired(UNIX_EPOCH - Duration::from_secs(1)));
}

/// [MS-DTYP] 2.4.2.2.
const SID: [u8; 28] = [
    1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 0x04, 0, 0,
];

fn entry(dn: &str, attributes: &[(&str, &[u8])]) -> Entry {
    Entry {
        dn: dn.into(),
        attributes: attributes
            .iter()
            .map(|(name, value)| Attribute {
                name: (*name).into(),
                values: vec![value.to_vec()],
            })
            .collect(),
    }
}

/// [MS-ADTS] 6.1.6.7.
#[test]
fn what_is_asked_for() {
    assert_eq!(
        Account::filter("a*b"),
        "(&(objectClass=user)(sAMAccountName=a\\2ab))"
    );
    assert_eq!(Group::filter("g"), "(&(objectClass=group)(sAMAccountName=g))");
    assert_eq!(Trust::container("DC=ad,DC=test"), "CN=System,DC=ad,DC=test");
    assert_eq!(Trust::FILTER, "(objectClass=trustedDomain)");
    assert!(Account::ATTRIBUTES.contains(&"msDS-User-Account-Control-Computed"));
    assert!(Account::ATTRIBUTES.contains(&"pwdLastSet"));
    assert!(Group::ATTRIBUTES.contains(&"groupType"));
    assert!(Trust::ATTRIBUTES.contains(&"securityIdentifier"));
}

/// [MS-ADTS] 3.1.1.2.2.2.
#[test]
fn an_account_from_its_entry() {
    let read = |expires: &[u8]| {
        Account::from_entry(entry(
            "CN=a,CN=Users,DC=ad,DC=test",
            &[
                ("sAMAccountName", b"a"),
                ("objectSid", &SID),
                ("userAccountControl", b"66048"),
                ("msDS-User-Account-Control-Computed", b"16"),
                ("accountExpires", expires),
                ("pwdLastSet", b"0"),
                ("primaryGroupID", b"513"),
                ("userPrincipalName", b"a@ad.test"),
            ],
        ))
        .unwrap()
    };
    let account = read(b"9223372036854775807");
    assert_eq!(account.dn, "CN=a,CN=Users,DC=ad,DC=test");
    assert_eq!(account.sam_account_name, "a");
    assert_eq!(account.sid, Sid::from_str("S-1-5-21-1-2-3-1104").unwrap());
    assert_eq!(
        account.user_account_control,
        control::NORMAL_ACCOUNT | control::DONT_EXPIRE_PASSWORD
    );
    assert!(account.locked_out());
    assert_eq!(account.expires, None);
    assert_eq!(account.password_last_set, Some(0));
    assert_eq!(account.primary_group, DOMAIN_GROUP_RID_USERS);
    assert_eq!(account.user_principal_name.as_deref(), Some("a@ad.test"));
    assert_eq!(read(b"0").expires, None);
    assert_eq!(read(b"134117280000000000").expires, Some(134_117_280_000_000_000));
}

#[test]
fn an_account_without_its_state() {
    let without = entry(
        "CN=a,CN=Users,DC=ad,DC=test",
        &[
            ("sAMAccountName", b"a"),
            ("objectSid", &SID),
            ("userAccountControl", b"512"),
            ("primaryGroupID", b"513"),
        ],
    );
    assert!(matches!(
        Account::from_entry(without),
        Err(Error::Missing("msDS-User-Account-Control-Computed"))
    ));
    let malformed = entry(
        "CN=a,CN=Users,DC=ad,DC=test",
        &[
            ("sAMAccountName", b"a"),
            ("objectSid", &SID),
            ("userAccountControl", b"0x200"),
        ],
    );
    assert!(matches!(Account::from_entry(malformed), Err(Error::Malformed(_))));
}

/// [MS-ADTS] 2.2.12.
#[test]
fn groups_and_trusts_from_their_entries() {
    let group = Group::from_entry(entry(
        "CN=g,CN=Users,DC=ad,DC=test",
        &[
            ("sAMAccountName", b"g"),
            ("objectSid", &SID),
            ("groupType", b"-2147483646"),
        ],
    ))
    .unwrap();
    assert_eq!(group.group_type.cast_unsigned(), 0x8000_0002);

    let trust = Trust::from_entry(&entry(
        "CN=other.test,CN=System,DC=ad,DC=test",
        &[
            ("trustPartner", b"other.test"),
            ("flatName", b"OTHER"),
            ("securityIdentifier", &SID),
            ("trustDirection", b"3"),
            ("trustType", b"2"),
            ("trustAttributes", b"8"),
        ],
    ))
    .unwrap();
    assert_eq!(
        (trust.dns_name.as_str(), trust.netbios_name.as_deref()),
        ("other.test", Some("OTHER"))
    );
    assert_eq!(trust.sid.as_ref().unwrap().rid(), Some(1104));
    assert_eq!((trust.direction, trust.kind, trust.attributes), (3, 2, 8));
    assert!(trust.trusts_us() && trust.is_forest());
    assert!(trust.forest.is_empty());
    let bare = Trust::from_entry(&entry(
        "CN=x,CN=System,DC=ad,DC=test",
        &[("trustPartner", b"x.test")],
    ))
    .unwrap();
    assert_eq!(
        (bare.direction, bare.kind, bare.attributes, bare.sid.as_ref()),
        (0, 0, 0, None)
    );
    assert!(!bare.trusts_us() && !bare.is_forest());
}

/// [MS-ADTS] 6.1.6.7.12 and [MS-ADTS] 6.1.6.7.9.
#[test]
fn which_trusts_let_us_in() {
    let trust = |direction: &[u8], attributes: &[u8]| {
        Trust::from_entry(&entry(
            "CN=t,CN=System,DC=ad,DC=test",
            &[
                ("trustPartner", b"t.test"),
                ("trustDirection", direction),
                ("trustAttributes", attributes),
            ],
        ))
        .unwrap()
    };
    let lets_in: Vec<bool> = [b"0", b"1", b"2", b"3"]
        .iter()
        .map(|direction| trust(*direction, b"0").trusts_us())
        .collect();
    assert_eq!(lets_in, [false, true, false, true]);
    assert!(trust(b"3", b"8").is_forest());
    assert!(!trust(b"3", b"32").is_forest());
}

/// [MS-DTYP] 2.4.2.2.
const DOMAIN_SID: [u8; 24] = [
    1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
];

/// [MS-ADTS] 6.1.6.9.3.1.
fn domain_record(flags: u8, sid: &[u8], dns_name: &[u8], netbios_name: &[u8]) -> Vec<u8> {
    let mut data = vec![sid.len() as u8, 0, 0, 0];
    data.extend_from_slice(sid);
    data.extend_from_slice(&[dns_name.len() as u8, 0, 0, 0]);
    data.extend_from_slice(dns_name);
    data.extend_from_slice(&[netbios_name.len() as u8, 0, 0, 0]);
    data.extend_from_slice(netbios_name);
    let mut record = vec![(4 + 8 + 1 + data.len()) as u8, 0, 0, 0, flags, 0, 0, 0];
    record.extend_from_slice(&[0; 8]);
    record.push(2);
    record.extend(data);
    record
}

/// [MS-ADTS] 6.1.6.9.3.1, a top-level name's record, of type 0, or an exclusion's, of type 1.
fn name_record(kind: u8, flags: u8, name: &[u8]) -> Vec<u8> {
    let mut record = vec![(4 + 8 + 1 + 4 + name.len()) as u8, 0, 0, 0, flags, 0, 0, 0];
    record.extend_from_slice(&[0; 8]);
    record.push(kind);
    record.extend_from_slice(&[name.len() as u8, 0, 0, 0]);
    record.extend_from_slice(name);
    record
}

/// [MS-ADTS] 6.1.6.9.3.2: an enabled top-level name of the forest holds a routed domain, and no disabled
/// top-level name, no enabled exclusion and no domain disabled for SIDs above it does. A disabled exclusion
/// excludes nothing, and a NetBIOS flag disables the NetBIOS name alone.
#[test]
fn which_domains_a_forest_routes() {
    let sid = |n: u8| {
        let mut sid = DOMAIN_SID;
        sid[12] = n;
        sid
    };
    let records = [
        name_record(0, 0, b"other.test"),
        name_record(0, 1, b"new.test"),
        name_record(0, 2, b"sub.other.test"),
        name_record(1, 0, b"out.other.test"),
        name_record(1, 2, b"kept.other.test"),
        domain_record(0, &sid(1), b"other.test", b"OTHER"),
        domain_record(0, &sid(2), b"a.new.test", b"NEW"),
        domain_record(0, &sid(3), b"y.sub.other.test", b"SUB"),
        domain_record(0, &sid(4), b"x.out.other.test", b"OUT"),
        domain_record(0, &sid(5), b"kept.other.test", b"KEPT"),
        domain_record(1, &sid(6), b"off.other.test", b"OFF"),
        domain_record(0, &sid(7), b"under.off.other.test", b"UNDER"),
        domain_record(8, &sid(8), b"named.other.test", b"NAMED"),
        domain_record(0, &sid(9), b"stray.test", b"STRAY"),
    ];
    let mut bytes = vec![1, 0, 0, 0, records.len() as u8, 0, 0, 0];
    for record in &records {
        bytes.extend_from_slice(record);
    }
    let verdicts: Vec<(String, bool, bool)> = forest_domains(&bytes)
        .unwrap()
        .iter()
        .map(|domain| {
            (
                domain.netbios_name.clone(),
                domain.enabled(),
                domain.netbios_enabled(),
            )
        })
        .collect();
    let want = [
        ("OTHER", true, true),
        ("NEW", false, false),
        ("SUB", false, false),
        ("OUT", false, false),
        ("KEPT", true, true),
        ("OFF", false, false),
        ("UNDER", false, false),
        ("NAMED", true, false),
        ("STRAY", false, false),
    ]
    .map(|(name, routed, netbios)| (name.to_owned(), routed, netbios));
    assert_eq!(verdicts, want);
}

/// [MS-ADTS] 6.1.6.9.3.
#[test]
fn a_forests_trust_information() {
    let mut bytes = vec![1, 0, 0, 0, 3, 0, 0, 0];
    // A top-level name: its length, its flags, its timestamp, the type and the name.
    bytes.extend_from_slice(&[27, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 10, 0, 0, 0]);
    bytes.extend_from_slice(b"other.test");
    bytes.extend(domain_record(0, &DOMAIN_SID, b"child.other.test", b"CHILD"));
    let mut gone = DOMAIN_SID;
    gone[12] = 4;
    bytes.extend(domain_record(2, &gone, b"gone.other.test", b"GONE"));
    let domains = forest_domains(&bytes).unwrap();
    assert_eq!(domains.len(), 2);
    assert_eq!(
        (domains[0].dns_name.as_str(), domains[0].netbios_name.as_str()),
        ("child.other.test", "CHILD")
    );
    assert_eq!(domains[0].sid, Sid::from_str("S-1-5-21-1-2-3").unwrap());
    assert!(domains[0].enabled());
    assert_eq!(domains[1].sid, Sid::from_str("S-1-5-21-4-2-3").unwrap());
    assert_eq!(domains[1].flags, 2);
    assert!(!domains[1].enabled());
}

#[test]
fn forest_trust_information_refused() {
    let malformed = |bytes: &[u8], why: &str| match forest_domains(bytes) {
        Err(Error::Malformed(refused)) => assert_eq!(refused, why),
        other => panic!("{why}: {other:?}"),
    };
    malformed(
        &[2, 0, 0, 0, 0, 0, 0, 0],
        "a forest's trust information of another version",
    );
    malformed(
        &[1, 0, 0, 0, 1, 0, 0, 0],
        "a forest's trust information cut short",
    );
    malformed(
        &[1, 0, 0, 0, 0, 0, 0, 0, 9],
        "a forest's trust information with bytes to spare",
    );
    let mut spare = domain_record(0, &DOMAIN_SID, b"a.test", b"A");
    spare[0] += 1;
    spare.push(0);
    malformed(
        &[&[1, 0, 0, 0, 1, 0, 0, 0][..], &spare].concat(),
        "a forest's domain record with bytes to spare",
    );
    let mut spare_name = name_record(0, 0, b"a.test");
    spare_name[0] += 1;
    spare_name.push(0);
    malformed(
        &[&[1, 0, 0, 0, 1, 0, 0, 0][..], &spare_name].concat(),
        "a forest's name record with bytes to spare",
    );
    let not_utf8 = domain_record(0, &DOMAIN_SID, &[0xff], b"A");
    malformed(
        &[&[1, 0, 0, 0, 1, 0, 0, 0][..], &not_utf8].concat(),
        "a forest's domain name that is not UTF-8",
    );
    let short_sid = domain_record(0, &DOMAIN_SID[..23], b"a.test", b"A");
    malformed(
        &[&[1, 0, 0, 0, 1, 0, 0, 0][..], &short_sid].concat(),
        "a SID whose length is not that of its sub-authorities",
    );
}

#[test]
fn a_forest_trusts_domains() {
    let mut info = vec![1, 0, 0, 0, 1, 0, 0, 0];
    info.extend(domain_record(0, &DOMAIN_SID, b"other.test", b"OTHER"));
    let trust = Trust::from_entry(&entry(
        "CN=other.test,CN=System,DC=ad,DC=test",
        &[
            ("trustPartner", b"other.test"),
            ("msDS-TrustForestTrustInfo", &info),
        ],
    ))
    .unwrap();
    assert_eq!(trust.forest.len(), 1);
    assert_eq!(trust.forest[0].netbios_name, "OTHER");
    let broken = Trust::from_entry(&entry(
        "CN=other.test,CN=System,DC=ad,DC=test",
        &[
            ("trustPartner", b"other.test"),
            ("msDS-TrustForestTrustInfo", &[2, 0, 0, 0]),
        ],
    ));
    assert!(matches!(broken, Err(Error::Malformed(_))), "{broken:?}");
}

#[test]
fn the_forests_domains() {
    assert_eq!(
        ForestMember::container("CN=Configuration,DC=ad,DC=test"),
        "CN=Partitions,CN=Configuration,DC=ad,DC=test"
    );
    assert_eq!(
        ForestMember::FILTER,
        "(&(objectClass=crossRef)(systemFlags:1.2.840.113556.1.4.803:=3))"
    );
    let member = ForestMember::from_entry(&entry(
        "CN=CHILD,CN=Partitions,CN=Configuration,DC=ad,DC=test",
        &[("dnsRoot", b"child.ad.test"), ("nETBIOSName", b"CHILD")],
    ))
    .unwrap();
    assert_eq!(
        (member.dns_name.as_str(), member.netbios_name.as_str()),
        ("child.ad.test", "CHILD")
    );
    let nameless = ForestMember::from_entry(&entry(
        "CN=X,CN=Partitions,CN=Configuration,DC=ad,DC=test",
        &[("dnsRoot", b"x.ad.test")],
    ));
    assert!(
        matches!(nameless, Err(Error::Missing("nETBIOSName"))),
        "{nameless:?}"
    );
}

/// [MS-ADTS] 3.1.1.4.5.19.
#[test]
fn token_groups_from_an_entry() {
    let mut with = entry("CN=a,CN=Users,DC=ad,DC=test", &[("tokenGroups", &SID)]);
    with.attributes[0].values.push(SID.to_vec());
    assert_eq!(token_groups(&with).unwrap().len(), 2);
    let without = entry("CN=a,CN=Users,DC=ad,DC=test", &[]);
    assert!(matches!(
        token_groups(&without),
        Err(Error::Missing("tokenGroups"))
    ));
}

/// [MS-ADTS] 3.1.1.3.4.1.3 and X.690 §8.3: the DirSyncRequestValue, its flags a 32-bit signed INTEGER.
#[test]
fn the_dirsync_request() {
    let first = dirsync(
        dirsync_flags::OBJECT_SECURITY | dirsync_flags::INCREMENTAL_VALUES,
        0x10_0000,
        b"",
    );
    assert_eq!((first.oid.as_ref(), first.critical), (DIRSYNC, true));
    #[rustfmt::skip]
    let want: &[u8] = &[
        // A SEQUENCE of 13 bytes: Flags 0x80000001, MaxBytes 0x100000 and an empty Cookie.
        0x30, 0x0d, 0x02, 0x04, 0x80, 0x00, 0x00, 0x01, 0x02, 0x03, 0x10, 0x00, 0x00, 0x04, 0x00,
    ];
    assert_eq!(first.value.as_deref(), Some(want));
    let next = dirsync(dirsync_flags::ANCESTORS_FIRST_ORDER, 0, b"ck");
    #[rustfmt::skip]
    let want: &[u8] = &[
        // Flags 0x800, MaxBytes 0 and the Cookie `ck`.
        0x30, 0x0b, 0x02, 0x02, 0x08, 0x00, 0x02, 0x01, 0x00, 0x04, 0x02, b'c', b'k',
    ];
    assert_eq!(next.value.as_deref(), Some(want));
}

/// [MS-ADTS] 3.1.1.3.4.1.3: the DirSyncResponseValue among a done's controls.
#[test]
fn the_dirsync_response() {
    let control = |value: &[u8]| Control {
        oid: Cow::Borrowed(DIRSYNC),
        critical: false,
        value: Some(Cow::Owned(value.to_vec())),
    };
    // MoreResults 1, the unused 0 and CookieServer `abc`.
    let more = [
        0x30, 0x0b, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x04, 0x03, b'a', b'b', b'c',
    ];
    assert_eq!(
        DirSync::from_controls(&[control(&more)]).unwrap(),
        DirSync {
            more: true,
            cookie: b"abc".to_vec(),
        }
    );
    let last = [0x30, 0x08, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00];
    assert_eq!(
        DirSync::from_controls(&[control(&last)]).unwrap(),
        DirSync {
            more: false,
            cookie: Vec::new(),
        }
    );
    assert!(matches!(DirSync::from_controls(&[]), Err(Error::Missing(_))));
    let longer = [
        0x30, 0x0a, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00, 0x05, 0x00,
    ];
    assert!(matches!(
        DirSync::from_controls(&[control(&longer)]),
        Err(Error::Malformed(_))
    ));
}

/// [MS-ADTS] 3.1.1.3.4.1.9: the change notification control is critical and carries no value.
#[test]
fn the_notification_control() {
    let control = notification();
    assert_eq!(
        (control.oid.as_ref(), control.critical, control.value),
        (NOTIFICATION, true, None)
    );
}

/// [MS-ADTS] 3.1.1.3.2.2 and RFC 4517 §3.3.13: a DC's `currentTime` is a Generalized Time in UTC.
#[test]
fn the_current_time_of_a_dc() {
    for (text, seconds) in [
        ("19700101000000.0Z", 0),
        ("20000101000000.0Z", 946_684_800),
        ("20240229120000.0Z", 1_709_208_000),
        ("20380119031407Z", 2_147_483_647),
        ("20380119031407,5Z", 2_147_483_647),
        ("20161231235960.0Z", 1_483_228_800),
        ("20170101000000.0Z", 1_483_228_800),
    ] {
        assert_eq!(current_time(text).unwrap(), seconds, "{text}");
    }
    for bad in [
        "20000101000000.0",
        "20000101000000.0+0100",
        "20000101000000-",
        "200001010000000",
        "20001301000000.0Z",
        "20230229000000.0Z",
        "20000431000000.0Z",
        "2000010100000Z",
        "20000101240000.0Z",
        "20000101006000.0Z",
        "20161231235961.0Z",
        "20000101000000.Z",
        "2000010100000x.0Z",
    ] {
        assert!(matches!(current_time(bad), Err(Error::Malformed(_))), "{bad}");
    }
}

/// [MS-ADTS] 3.1.1.1.5: a domain's naming context is its DNS name's labels, each as `DC=`.
#[test]
fn the_dns_name_of_a_naming_context() {
    assert_eq!(dns_name("DC=ad,DC=example").as_deref(), Some("ad.example"));
    assert_eq!(
        dns_name("dc=Child,dc=AD,dc=Example").as_deref(),
        Some("child.ad.example")
    );
    for not_a_domain in [
        "",
        "OU=x,DC=example",
        "DC=a+DC=b,DC=example",
        "DC=,DC=example",
        "DC=#0400",
    ] {
        assert_eq!(dns_name(not_a_domain), None, "{not_a_domain:?}");
    }
}

/// RFC 4514 §3, which lets a reader take forms other than the ones it writes: a naming context in which a
/// server escaped a character that needs no escape names the domain of its labels.
#[test]
fn a_naming_context_as_a_server_escapes_it() {
    assert_eq!(
        dns_name("DC=ad\\-east,DC=example").as_deref(),
        Some("ad-east.example")
    );
}
