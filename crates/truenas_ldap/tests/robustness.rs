// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every decoder over a hostile corpus.

use std::borrow::Cow;
use std::collections::VecDeque;
use truenas_ldap::extended::{PagedResults, password_modify_result};
use truenas_ldap::message::*;
use truenas_ldap::sasl::{ContextFlags, GssContext, GssInitiator, GssMechanism, Protection, Step, Unwrapped};
use truenas_ldap::{Connection, Dn, Filter};
use truenas_testkit::{tlv, xorshift};

const SEED: u32 = 0x2545_f491;
const ROUNDS: usize = 3000;
const CHANGES: usize = 4;
const VALUES: [u8; 12] = [
    0x00, 0x01, 0x04, 0x30, 0x7f, 0x80, 0x81, 0x84, 0x85, 0xa0, 0xa3, 0xff,
];

fn b(s: &str) -> Cow<'_, str> {
    Cow::Borrowed(s)
}

fn v(s: &[u8]) -> Cow<'_, [u8]> {
    Cow::Borrowed(s)
}

fn seeds() -> Vec<Vec<u8>> {
    let filter =
        Filter::parse("(&(objectClass=user)(|(cn=a*b*c)(!(sn~=x)))(uid>=1)(uid<=9)(mail=*)(cn:dn:1.2.3:=v))")
            .unwrap()
            .into_owned();
    let ops = vec![
        Op::BindRequest(BindRequest {
            version: 3,
            name: b(""),
            auth: Authentication::Sasl {
                mechanism: b("GSSAPI"),
                credentials: Some(v(&[1, 2, 3])),
            },
        }),
        Op::BindResponse(BindResponse {
            result: LdapResult::new(ResultCode(14)),
            server_sasl_creds: Some(v(&[9])),
        }),
        Op::SearchRequest(SearchRequest {
            base: b("dc=example,dc=com"),
            scope: Scope::Subtree,
            deref: DerefAliases::Always,
            size_limit: 10,
            time_limit: 5,
            types_only: false,
            filter,
            attributes: vec![b("cn"), b("member")],
        }),
        Op::SearchResultEntry(SearchResultEntry {
            dn: b("cn=x,dc=example"),
            attributes: vec![
                PartialAttribute {
                    name: b("cn"),
                    values: vec![v(b"x")],
                },
                PartialAttribute {
                    name: b("member"),
                    values: vec![v(b"cn=a"), v(b"cn=b")],
                },
                PartialAttribute {
                    name: b("empty"),
                    values: vec![],
                },
            ],
        }),
        Op::SearchResultDone(LdapResult {
            code: ResultCode::REFERRAL,
            matched_dn: b("dc=example"),
            diagnostic: b("see"),
            referral: vec![b("ldap://a/"), b("ldap://b/")],
        }),
        Op::SearchResultReference(vec![b("ldap://c/")]),
        Op::ModifyRequest(ModifyRequest {
            dn: b("cn=x"),
            changes: vec![Change {
                operation: ModifyOperation::Add,
                modification: PartialAttribute {
                    name: b("mail"),
                    values: vec![v(b"m")],
                },
            }],
        }),
        Op::AddRequest(AddRequest {
            dn: b("cn=y"),
            attributes: vec![PartialAttribute {
                name: b("objectClass"),
                values: vec![v(b"top")],
            }],
        }),
        Op::ModifyDnRequest(ModifyDnRequest {
            dn: b("cn=x"),
            new_rdn: b("cn=z"),
            delete_old_rdn: true,
            new_superior: Some(b("o=q")),
        }),
        Op::CompareRequest(CompareRequest {
            dn: b("cn=x"),
            attribute: b("cn"),
            value: v(b"x"),
        }),
        Op::ExtendedResponse(ExtendedResponse {
            result: LdapResult::new(ResultCode::SUCCESS),
            name: Some(b("1.2.3")),
            value: Some(v(&[0x30, 0x03, 0x80, 0x01, 0x41])),
        }),
        Op::IntermediateResponse(IntermediateResponse {
            name: Some(b("1.2.4")),
            value: None,
        }),
        Op::AbandonRequest(7),
        Op::DelRequest(b("cn=x")),
        Op::UnbindRequest,
    ];
    let controls = vec![
        PagedResults {
            size: 100,
            cookie: v(&[1, 2]),
        }
        .control(true),
        Control {
            oid: b("1.2.5"),
            critical: false,
            value: None,
        },
    ];
    ops.into_iter()
        .enumerate()
        .map(|(i, op)| {
            let controls = if i % 3 == 0 { controls.clone() } else { vec![] };
            Message {
                id: 1 + i as i32,
                op,
                controls,
            }
            .encode()
        })
        .collect()
}

#[test]
fn messages_decode_or_fail() {
    let mut decoded = 0usize;
    let mut tries = 0usize;
    let mut check = |bytes: &[u8]| {
        tries += 1;
        if let Ok(message) = Message::decode(bytes) {
            decoded += 1;
            let _ = message.encode();
            let _ = message.into_owned();
        }
    };
    let seeds = seeds();
    for seed in &seeds {
        assert!(Message::decode(seed).is_ok(), "a seed that does not decode");
        for end in 0..seed.len() {
            check(&seed[..end]);
        }
        for at in 0..seed.len() {
            for value in VALUES {
                let mut bytes = seed.clone();
                bytes[at] = value;
                check(&bytes);
            }
        }
    }
    let mut state = SEED;
    for round in 0..ROUNDS {
        let mut bytes = seeds[round % seeds.len()].clone();
        for _ in 0..CHANGES {
            let random = xorshift(&mut state);
            let at = random as usize % bytes.len();
            bytes[at] = random.to_be_bytes()[0];
        }
        check(&bytes);
    }
    assert!(
        decoded > tries / 20,
        "only {decoded} of {tries} decoded, so the corpus barely reaches past the header"
    );
}

#[test]
fn strings_parse_or_fail() {
    let filter_alphabet = b"()&|!=*\\:~<>; a1.2fF0dn";
    let dn_alphabet = b"=,+\\#\"; <>a1.2fF0 ";
    let mut state = SEED;
    let mut parsed = (0usize, 0usize);
    for round in 0..ROUNDS * 4 {
        let len = 1 + xorshift(&mut state) as usize % 24;
        let pick = |state: &mut u32, alphabet: &[u8]| alphabet[xorshift(state) as usize % alphabet.len()];
        let mut filter: Vec<u8> = (0..len).map(|_| pick(&mut state, filter_alphabet)).collect();
        if round % 2 == 0 {
            filter.insert(0, b'(');
            filter.push(b')');
        }
        let filter = String::from_utf8(filter).unwrap();
        if let Ok(f) = Filter::parse(&filter) {
            parsed.0 += 1;
            assert_eq!(
                Filter::parse(&f.to_string()).unwrap(),
                f,
                "{filter} does not read back"
            );
        }
        let dn: Vec<u8> = (0..len).map(|_| pick(&mut state, dn_alphabet)).collect();
        let dn = String::from_utf8(dn).unwrap();
        if let Ok(d) = Dn::parse(&dn) {
            parsed.1 += 1;
            assert_eq!(Dn::parse(&d.to_string()).unwrap(), d, "{dn} does not read back");
        }
    }
    assert!(parsed.0 > 0 && parsed.1 > 0, "nothing parsed: {parsed:?}");
}

/// RFC 2696 §2 and RFC 3062 §2.2: a cookie and a generated password are OCTET STRINGs, so a value whose
/// cookie or password, of three bytes each, holds a changed byte still decodes, whatever the byte.
#[test]
fn values_decode_or_fail() {
    let paged = PagedResults {
        size: 5,
        cookie: v(&[1, 2, 3]),
    }
    .control(false)
    .value
    .unwrap()
    .into_owned();
    let generated = vec![0x30, 0x05, 0x80, 0x03, b'x', b'y', b'z'];
    let modify = |g: &[u8]| {
        let resp = ExtendedResponse {
            result: LdapResult::new(ResultCode::SUCCESS),
            name: None,
            value: Some(v(g)),
        };
        password_modify_result(&resp).is_ok()
    };
    let mut decoded = (0usize, 0usize);
    for value in VALUES {
        for at in 0..paged.len() {
            let mut a = paged.clone();
            a[at] = value;
            decoded.0 += usize::from(PagedResults::decode(&a).is_ok());
        }
        for at in 0..generated.len() {
            let mut g = generated.clone();
            g[at] = value;
            decoded.1 += usize::from(modify(&g));
        }
    }
    let mut state = SEED;
    for round in 0..ROUNDS {
        let mut a = paged.clone();
        let mut g = generated.clone();
        for _ in 0..1 + round % CHANGES {
            let random = xorshift(&mut state);
            let (at_a, at_g) = (random as usize % a.len(), random as usize % g.len());
            a[at_a] = random.to_be_bytes()[1];
            g[at_g] = random.to_be_bytes()[2];
        }
        let _ = PagedResults::decode(&a[..round % (a.len() + 1)]);
        decoded.0 += usize::from(PagedResults::decode(&a).is_ok());
        decoded.1 += usize::from(modify(&g));
    }
    let floor = 3 * VALUES.len();
    assert!(
        decoded.0 >= floor && decoded.1 >= floor,
        "fewer than {floor} decoded: {decoded:?}"
    );
}

type Decodes = fn(&[u8]) -> bool;

/// RFC 2891 §1.2, RFC 4533 §2.3 to §2.5, RFC 4512 §4.1, draft-ietf-ldapext-ldapv3-vlv-09 §6.2,
/// draft-masarati-ldap-deref-00 §2.3 and [MS-ADTS] 3.1.1.3.1.1.1: each seed is a value that decodes, and the
/// counts hold each decoder to some changed seed that still does.
#[test]
fn controls_and_descriptions_decode_or_fail() {
    use truenas_ldap::controls::{DerefRes, SortResult, SyncDone, SyncInfo, SyncState, VlvResponse};
    use truenas_ldap::schema::{
        AttributeTypeDescription, MatchingRuleDescription, ObjectClassDescription, SyntaxDescription,
    };
    use truenas_ldap::syntax::Syntax;

    let uid = tlv(0x30, &[tlv(0x04, b"uid"), tlv(0x31, &tlv(0x04, b"a"))].concat());
    let res = [tlv(0x04, b"member"), tlv(0x04, b"uid=a,dc=b"), tlv(0xa0, &uid)].concat();
    let uuids = tlv(0x31, &tlv(0x04, &[7; 16]));
    let controls: [(Vec<u8>, Decodes); 7] = [
        (tlv(0x30, &[tlv(0x0a, &[16]), tlv(0x80, b"cn")].concat()), |v| {
            SortResult::decode(v).is_ok()
        }),
        (
            tlv(
                0x30,
                &[
                    tlv(0x02, &[1]),
                    tlv(0x02, &[100]),
                    tlv(0x0a, &[0]),
                    tlv(0x04, b"c"),
                ]
                .concat(),
            ),
            |v| VlvResponse::decode(v).is_ok(),
        ),
        (tlv(0x30, &tlv(0x30, &res)), |v| DerefRes::decode(v).is_ok()),
        (
            tlv(
                0x30,
                &[tlv(0x0a, &[1]), tlv(0x04, &[7; 16]), tlv(0x04, b"c")].concat(),
            ),
            |v| SyncState::decode(v).is_ok(),
        ),
        (tlv(0x30, &[tlv(0x04, b"c"), tlv(0x01, &[0xff])].concat()), |v| {
            SyncDone::decode(v).is_ok()
        }),
        (tlv(0xa2, &[tlv(0x04, b"c"), tlv(0x01, &[0])].concat()), |v| {
            SyncInfo::decode(v).is_ok()
        }),
        (
            tlv(0xa3, &[tlv(0x04, b"c"), tlv(0x01, &[0xff]), uuids].concat()),
            |v| SyncInfo::decode(v).is_ok(),
        ),
    ];
    let descriptions: [(&[u8], Decodes); 5] = [
        (
            b"( 1.3.6.1.4.1.32473.1 NAME ( 'first' 'second' ) DESC 'it\\27s' OBSOLETE SUP name EQUALITY e \
              ORDERING o SUBSTR s SYNTAX 1.2.3{64} SINGLE-VALUE COLLECTIVE NO-USER-MODIFICATION \
              USAGE dSAOperation X-O ( 'a' 'b' ) )",
            |v| AttributeTypeDescription::decode(v).is_ok(),
        ),
        (
            b"( 1.2.840.113556.1.2.91 NAME 'repsFrom' SYNTAX 'OctetString' NO-USER-MODIFICATION )",
            |v| AttributeTypeDescription::decode(v).is_ok(),
        ),
        (
            b"( 2.5.6.6 NAME 'person' DESC 'p' SUP ( top $ 2.5.6.0 ) STRUCTURAL MUST ( sn $ cn ) \
              MAY description X-A 'b' )",
            |v| ObjectClassDescription::decode(v).is_ok(),
        ),
        (
            b"( 2.5.13.2 NAME 'caseIgnoreMatch' DESC 'd' OBSOLETE SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            |v| MatchingRuleDescription::decode(v).is_ok(),
        ),
        (
            b"( 1.3.6.1.4.1.1466.115.121.1.3 DESC 'Attribute Type Description' X-NOT-HUMAN-READABLE 'TRUE' )",
            |v| SyntaxDescription::decode(v).is_ok(),
        ),
    ];
    let alphabet = b"()'$\\{}Xx- a1.0\xff";
    let mut state = SEED;
    let mut decoded = [0usize; 12];
    let seeds = controls.len() + descriptions.len();
    for round in 0..ROUNDS * 4 {
        let at = round % seeds;
        let (seed, decodes) = match controls.get(at) {
            Some((seed, decodes)) => (seed.as_slice(), *decodes),
            None => descriptions[at - controls.len()],
        };
        assert!(decodes(seed), "seed {at}");
        let mut value = seed.to_vec();
        for _ in 0..1 + round / seeds % CHANGES {
            let random = xorshift(&mut state) as usize;
            value[random % seed.len()] = match at < controls.len() {
                true => (random >> 8) as u8,
                false => alphabet[(random >> 8) % alphabet.len()],
            };
        }
        if decodes(&value) {
            decoded[at] += 1;
        }
        let _ = decodes(&value[..round % (value.len() + 1)]);
    }
    assert!(
        decoded.iter().all(|&count| count > 0),
        "a decoder took no changed seed: {decoded:?}"
    );
}

/// RFC 2849 and [`Writer::write`]: each seed is a file that reads. A changed seed reads or fails without a
/// panic, and every record that reads is written and read back as itself, which the count holds to some
/// changed seed.
#[test]
fn ldif_reads_or_fails() {
    use truenas_ldap::ldif::{Reader, Writer};

    let seeds: [&[u8]; 3] = [
        b"version: 1\ndn: cn=a, dc=example\nobjectclass: top\ncn: a\ncn:: w6k=\ndescr\n iption:\n\n\
          dn:: Y249w6k=\nmail: a@example.com\n",
        b"version: 1\ndn: cn=a\ncontrol: 1.2.3 true:: MAUCAQMEAA==\nchangetype: modify\n\
          add: cn\ncn: b\n-\ndelete: sn\n-\n\n\
          # a comment\ndn: cn=b\nchangetype: modrdn\nnewrdn: cn=c\ndeleteoldrdn: 1\n\
          newsuperior: dc=example\n",
        b"dn: cn=a\r\nchangetype: add\r\ncn: a\r\n\r\ndn: cn=b\r\nchangetype: delete\r\n",
    ];
    let alphabet = b": \n-#<\r\0=a1;.x";
    let mut state = SEED;
    let mut kept = 0usize;
    for round in 0..ROUNDS * 2 {
        let seed = seeds[round % seeds.len()];
        assert!(
            Reader::new(seed).all(|record| record.is_ok()),
            "seed {}",
            round % seeds.len()
        );
        let mut file = seed.to_vec();
        for _ in 0..1 + round / seeds.len() % CHANGES {
            let random = xorshift(&mut state) as usize;
            file[random % seed.len()] = alphabet[(random >> 8) % alphabet.len()];
        }
        let _ = Reader::new(&file[..round % (file.len() + 1)]).count();
        let records: Vec<_> = Reader::new(&file).collect();
        if records.iter().all(Result::is_ok) && !records.is_empty() {
            kept += 1;
        }
        for record in records.into_iter().flatten() {
            let mut writer = Writer::new();
            writer
                .write(&record)
                .unwrap_or_else(|err| panic!("{record:?}: {err}"));
            let text = writer.take();
            let again: Vec<_> = Reader::new(&text).collect::<Result<_, _>>().unwrap();
            assert_eq!(again, [record], "{}", String::from_utf8_lossy(&text));
        }
    }
    assert!(kept > 0, "no changed file read");
}

struct Script(VecDeque<Step>);

impl GssInitiator for Script {
    fn step(&mut self, _: &[u8]) -> truenas_ldap::Result<Step> {
        self.0
            .pop_front()
            .ok_or(truenas_ldap::Error::State("no more steps"))
    }

    fn flags(&self) -> ContextFlags {
        ContextFlags::INTEG | ContextFlags::MUTUAL
    }

    fn into_context(self: Box<Self>) -> truenas_ldap::Result<Box<dyn GssContext>> {
        Ok(Box::new(Marked))
    }
}

struct Marked;

impl GssContext for Marked {
    fn wrap(&mut self, confidential: bool, message: &[u8]) -> truenas_ldap::Result<(Vec<u8>, bool)> {
        let mut token = vec![u8::from(confidential)];
        token.extend_from_slice(message);
        Ok((token, confidential))
    }

    fn unwrap(&mut self, token: &[u8]) -> truenas_ldap::Result<Unwrapped> {
        let (&sealed, message) = token
            .split_first()
            .ok_or(truenas_ldap::Error::Malformed("an empty token"))?;
        Ok(Unwrapped {
            message: message.to_vec(),
            confidential: sealed == 1,
            qop: 0,
        })
    }

    fn wrap_size_limit(&self, _: bool, token: u32) -> truenas_ldap::Result<u32> {
        Ok(token - 1)
    }
}

fn layered() -> Connection {
    let mut conn = Connection::new(false);
    let script = Box::new(Script(VecDeque::from([Step::Complete { token: vec![0xa0] }])));
    conn.bind_gss(GssMechanism::Spnego, script, Protection::Integrity, "")
        .unwrap();
    conn.transmit().unwrap();
    conn.receive(&[
        0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
    ])
    .unwrap();
    assert!(conn.layer().is_some());
    conn
}

fn search(conn: &mut Connection) {
    let request = SearchRequest {
        base: b(""),
        scope: Scope::Base,
        deref: DerefAliases::Never,
        size_limit: 0,
        time_limit: 0,
        types_only: false,
        filter: Filter::present("objectClass"),
        attributes: vec![],
    };
    conn.search(&request, &[]).unwrap();
    while conn.transmit().is_some() {}
}

#[test]
fn sessions_take_or_refuse_frames() {
    let mut accepted = 0usize;
    let seeds = seeds();
    let mut state = SEED;
    for round in 0..ROUNDS {
        let mut frame = seeds[round % seeds.len()].clone();
        let long = if frame[1] & 0x80 != 0 {
            usize::from(frame[1] & 0x7f)
        } else {
            0
        };
        frame[2 + long + 2] = 0x01;
        for _ in 0..round % (CHANGES + 1) {
            let random = xorshift(&mut state);
            let at = random as usize % frame.len();
            frame[at] = random.to_be_bytes()[3];
        }
        let mut plain = Connection::new(false);
        search(&mut plain);
        match plain.receive(&frame) {
            Ok(()) => accepted += 1,
            Err(_) => assert!(plain.is_closed()),
        }
        let mut wrapped = layered();
        search(&mut wrapped);
        let mut token = vec![0];
        let cut = xorshift(&mut state) as usize % (frame.len() + 1);
        token.extend_from_slice(&frame[..cut]);
        if wrapped.receive(&token).is_err() {
            assert!(wrapped.is_closed());
        }
        while plain.poll_event().is_some() {}
        while wrapped.poll_event().is_some() {}
    }
    assert!(
        accepted > 0,
        "no frame was taken, so the corpus never reaches the session"
    );
}
