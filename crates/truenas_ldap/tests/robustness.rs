// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every decoder over a hostile corpus.

use std::borrow::Cow;
use std::collections::VecDeque;
use truenas_ldap::extended::{PagedResults, password_modify_result};
use truenas_ldap::message::*;
use truenas_ldap::sasl::{ContextFlags, GssContext, GssInitiator, GssMechanism, Protection, Step, Unwrapped};
use truenas_ldap::{Connection, Dn, Filter};

const SEED: u32 = 0x2545_f491;
const ROUNDS: usize = 3000;
const CHANGES: usize = 4;

fn xorshift(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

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
            for value in [
                0x00, 0x01, 0x04, 0x30, 0x7f, 0x80, 0x81, 0x84, 0x85, 0xa0, 0xa3, 0xff,
            ] {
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
        let _ = PagedResults::decode(&a);
        let resp = ExtendedResponse {
            result: LdapResult::new(ResultCode::SUCCESS),
            name: None,
            value: Some(v(&g)),
        };
        let _ = password_modify_result(&resp);
    }
}

struct Script(VecDeque<Step>);

impl GssInitiator for Script {
    fn step(&mut self, _: &[u8]) -> truenas_ldap::Result<Step> {
        self.0
            .pop_front()
            .ok_or(truenas_ldap::Error::State("no more steps"))
    }

    fn flags(&self) -> ContextFlags {
        ContextFlags::INTEG | ContextFlags::CONF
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
