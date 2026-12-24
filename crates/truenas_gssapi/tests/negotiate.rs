// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Initiators and acceptors that complete over Kerberos and SPNEGO with tickets of a throwaway KDC.

#![allow(unsafe_code)]

use std::os::raw::c_int;
use std::time::Duration;
use truenas_gssapi::{
    Acceptor, AcceptorCred, Context, ContextFlags, Initiator, InitiatorCred, Name, Oid, OwningAcceptor,
    RoutineError, Step, Supplementary,
};
use truenas_testkit::kdc::{Realm, Tools};

const CHILD: &str = "TRUENAS_GSSAPI_KDC_CHILD";
const REQUIRE: &str = "TRUENAS_GSSAPI_REQUIRE_KDC";
const HOST: &str = "nas.example.test";
const NO_PAC: &str = "nopac.example.test";
const STALE: &str = "stale.example.test";
const USER_PW: &str = "the user password";

#[test]
fn negotiate_end_to_end() {
    if let Some(done) = std::env::var_os(CHILD) {
        child();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let Some(tools) = Tools::find() else {
        return truenas_testkit::skip!(REQUIRE, "the MIT KDC tools are not installed");
    };
    let dir = tempfile::tempdir().unwrap();
    let realm = Realm::build(&tools, dir.path(), None);
    let svc_keytab = realm.dir.join("svc.keytab");
    for query in [
        format!("addprinc -pw \"{USER_PW}\" user"),
        format!("addprinc -randkey HTTP/{HOST}"),
        format!("ktadd -k {} HTTP/{HOST}", svc_keytab.display()),
        format!("addprinc -randkey +no_auth_data_required HTTP/{NO_PAC}"),
        format!("ktadd -k {} HTTP/{NO_PAC}", svc_keytab.display()),
        format!("addprinc -randkey HTTP/{STALE}"),
        format!(
            "ktadd -k {} HTTP/{STALE}",
            realm.dir.join("stale.keytab").display()
        ),
        format!("cpw -randkey HTTP/{STALE}"),
    ] {
        realm.kadmin(&query);
    }
    let _kdc = realm.start_kdc();

    let stale = realm.dir.join("stale.keytab");
    let done = realm.run_child(
        "negotiate_end_to_end",
        CHILD,
        &[
            ("TRUENAS_GSSAPI_TEST_KT", svc_keytab.as_os_str()),
            ("TRUENAS_GSSAPI_TEST_STALE_KT", stale.as_os_str()),
        ],
    );
    assert!(done.exists(), "the child ran no test");
}

fn child() {
    let kt = std::env::var("TRUENAS_GSSAPI_TEST_KT").unwrap();

    truenas_krb5::kinit_password("user", USER_PW, None).expect("client kinit");

    truenas_testkit::check!("kerberos", || {
        let mut krb5 = run_exchange(&kt, RawInitiator::new(&Oid::krb5()));
        messages_both_ways(&mut krb5);
        krb5.initiator.release();
    });
    truenas_testkit::check!("spnego", || {
        let mut spnego = run_exchange(&kt, RawInitiator::new(&Oid::spnego()));
        messages_both_ways(&mut spnego);
        spnego.initiator.release();
    });

    truenas_testkit::check!("owning_acceptor", || {
        let mut initiator = RawInitiator::new(&Oid::krb5());
        let first = initiator.start();
        let keytab = format!("FILE:{kt}");
        let (context, owed) = std::thread::spawn(move || {
            let cred = AcceptorCred::from_keytab(&keytab, None).expect("acquire");
            let mut acceptor = OwningAcceptor::new(cred);
            assert!(!acceptor.is_established());
            let Step::Complete { token } = acceptor.step(&first).expect("accept") else {
                panic!("Kerberos asked for a second leg");
            };
            assert!(acceptor.is_established());
            assert!(acceptor.source_name().is_some());
            (acceptor.into_context().expect("established"), token)
        })
        .join()
        .expect("the accepting thread");
        assert!(initiator.step(&owed).is_empty());
        assert!(initiator.is_complete());
        let display = context.source_name().unwrap().display().unwrap();
        assert!(display.contains("user@EXAMPLE.TEST"), "{display}");
        let mut owning = Exchange {
            context,
            initiator,
            legs: 0,
        };
        messages_both_ways(&mut owning);
        owning.initiator.release();
    });

    truenas_testkit::check!("mechanism_list", || {
        const IAKERB: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x02, 0x05];
        const KRB5: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
        let mut multi = run_exchange(&kt, RawInitiator::with_neg_mechs(&[IAKERB, KRB5]));
        assert!(multi.legs <= 1, "{} acceptor legs", multi.legs);
        multi.initiator.release();
    });

    truenas_testkit::check!("absent_name", || {
        let missing = Name::import("HTTP@absent.example.test", &Oid::nt_hostbased_service()).unwrap();
        assert!(AcceptorCred::from_keytab(&format!("FILE:{kt}"), Some(&missing)).is_err());
    });

    truenas_testkit::check!("initiators", || initiator_exchanges(&kt));
    truenas_testkit::check!("steps_past_the_end", || steps_past_the_end(&kt));
    truenas_testkit::check!("claimed_protection", || claimed_protection(&kt));
    truenas_testkit::check!("pac", || pac_of_the_ticket(&kt));
    truenas_testkit::check!("impersonation", || impersonation(&kt));
    truenas_testkit::check!("service_name", || service_name(&kt));
    let stale = std::env::var("TRUENAS_GSSAPI_TEST_STALE_KT").unwrap();
    truenas_testkit::check!("error_token", || error_token(&stale));
}

/// RFC 4121 §4.1.1.1, whose flags in the checksum of the initial token tell the acceptor what protection the
/// initiator claims, and `InitiatorCred::claim_only_requested_protection`, under which it claims
/// confidentiality and integrity only where the initiator asks for them.
fn claimed_protection(keytab: &str) {
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    let base = ContextFlags::MUTUAL | ContextFlags::REPLAY | ContextFlags::SEQUENCE;
    let protection = ContextFlags::CONF | ContextFlags::INTEG;
    for mech in [Oid::spnego(), Oid::krb5()] {
        for asked in [base, base | ContextFlags::INTEG] {
            let mut tickets = InitiatorCred::acquire().unwrap();
            tickets.claim_only_requested_protection().unwrap();
            let mut initiator = Initiator::new(service(), &mech)
                .with_credential(tickets)
                .with_flags(asked);
            let mut acceptor = Acceptor::new(&cred);
            exchange(&mut initiator, &mut acceptor).expect("exchange");
            assert_eq!(acceptor.flags() & protection, asked & protection, "{mech}");
            assert_eq!(initiator.flags() & protection, asked & protection, "{mech}");
        }
    }
}

/// RFC 2743 §2.2.1 and §2.2.2: each side takes the tokens of its exchange and no other. An empty token after
/// the initiator's first step and a step of either side once its context is established are refused, and the
/// contexts that the exchange established still verify and carry messages.
fn steps_past_the_end(keytab: &str) {
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    for mech in [Oid::spnego(), Oid::krb5()] {
        let mut initiator = Initiator::new(service(), &mech);
        let Step::Continue { token: first } = initiator.step(&[]).unwrap() else {
            panic!("{mech}: an initiator that asked for mutual authentication completed in one leg");
        };
        let err = initiator.step(&[]).unwrap_err();
        assert_eq!(
            err.routine(),
            Some(RoutineError::DEFECTIVE_TOKEN),
            "{mech}: {err}"
        );
        let mut acceptor = Acceptor::new(&cred);
        let mut token = first.clone();
        while !token.is_empty() && !acceptor.is_established() {
            let (Step::Continue { token: reply } | Step::Complete { token: reply }) =
                acceptor.step(&token).expect("accept");
            token = Vec::new();
            if !reply.is_empty() && !initiator.is_established() {
                let (Step::Continue { token: next } | Step::Complete { token: next }) =
                    initiator.step(&reply).expect("initiate");
                token = next;
            }
        }
        assert!(initiator.is_established() && acceptor.is_established(), "{mech}");
        for late in [&first[..], b"a token past the end of the exchange"] {
            let err = initiator.step(late).unwrap_err();
            assert_eq!(
                err.routine(),
                Some(RoutineError::DEFECTIVE_TOKEN),
                "{mech}: {err}"
            );
            let err = acceptor.step(late).unwrap_err();
            assert_eq!(
                err.routine(),
                Some(RoutineError::DEFECTIVE_TOKEN),
                "{mech}: {err}"
            );
        }
        assert!(initiator.is_established() && acceptor.is_established(), "{mech}");
        let pac = acceptor.source_pac().unwrap().expect("the PAC of the ticket");
        assert_eq!(
            truenas_pac::Pac::decode(&pac).unwrap().client().unwrap().name,
            "user"
        );
        let mut ours = initiator.into_context().unwrap();
        let mut theirs = acceptor.into_context().unwrap();
        let (sealed, _) = ours.wrap(true, MESSAGE).unwrap();
        assert_eq!(theirs.unwrap(&sealed).unwrap().message, MESSAGE, "{mech}");
        let (sealed, _) = theirs.wrap(true, MESSAGE).unwrap();
        assert_eq!(ours.unwrap(&sealed).unwrap().message, MESSAGE, "{mech}");
    }
}

/// RFC 4121 §4.1: an acceptor whose key table holds only an earlier key of its principal refuses the AP-REQ
/// and owes the initiator a KRB-ERROR.
fn error_token(stale: &str) {
    const KRB5: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
    let cred = AcceptorCred::from_keytab(&format!("FILE:{stale}"), None).expect("acquire acceptor cred");
    let name = Name::import(format!("HTTP@{STALE}"), &Oid::nt_hostbased_service()).unwrap();
    let mut initiator = Initiator::new(name, &Oid::krb5());
    let Step::Continue { token } = initiator.step(&[]).unwrap() else {
        panic!("a Kerberos initiator that asked for mutual authentication completed in one leg");
    };
    let mut acceptor = Acceptor::new(&cred);
    let error = acceptor.step(&token).unwrap_err();
    let owed = error.token();
    // RFC 2743 §3.1, the GSS-API framing around the mechanism's OID, then TOK_ID 03 00 and the KRB-ERROR's
    // [APPLICATION 30].
    assert_eq!(owed.first(), Some(&0x60), "{owed:02x?}");
    let at = owed
        .windows(KRB5.len())
        .position(|window| window == KRB5)
        .expect("the mechanism's OID")
        + KRB5.len();
    assert_eq!(owed[at..at + 3], [0x03, 0x00, 0x7e], "{owed:02x?}");
    assert!(!acceptor.is_established());
}

/// [MS-SFU] 1.3.1 and 3.2.5.1.2, the service's ticket to itself in the user's name, which names the user and
/// carries the user's PAC.
fn impersonation(keytab: &str) {
    let principal = format!("HTTP/{HOST}");
    let _service = truenas_krb5::kinit_keytab(
        &principal,
        Some(&format!("FILE:{keytab}")),
        Some("MEMORY:impersonator"),
    )
    .expect("the service's own ticket");
    let own = InitiatorCred::from_ccache("MEMORY:impersonator").unwrap();
    let user = Name::import("user@EXAMPLE.TEST", &Oid::nt_krb5_principal()).unwrap();
    let acting = own.impersonate(&user).unwrap();
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    let mut initiator = Initiator::new(service(), &Oid::krb5()).with_credential(acting);
    let mut acceptor = Acceptor::new(&cred);
    exchange(&mut initiator, &mut acceptor).expect("exchange");
    let display = acceptor.source_name().unwrap().display().unwrap();
    assert_eq!(display, "user@EXAMPLE.TEST");
    let pac = acceptor.source_pac().unwrap().expect("a PAC in the ticket");
    assert_eq!(
        truenas_pac::Pac::decode(&pac).unwrap().client().unwrap().name,
        "user"
    );
}

fn pac_of_the_ticket(keytab: &str) {
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    for host in [HOST, NO_PAC] {
        let target = Name::import(format!("HTTP@{host}"), &Oid::nt_hostbased_service()).unwrap();
        let mut initiator = Initiator::new(target, &Oid::krb5());
        let mut acceptor = Acceptor::new(&cred);
        exchange(&mut initiator, &mut acceptor).expect("exchange");
        let pac = acceptor.source_pac().unwrap();
        if host == NO_PAC {
            assert_eq!(pac, None);
            continue;
        }
        let decoded = truenas_pac::Pac::decode(&pac.expect("a PAC in the ticket")).unwrap();
        assert_eq!(decoded.client().unwrap().name, "user");
        assert_eq!(decoded.sids(), None);
        let name = acceptor.source_name().unwrap();
        let info = name.attribute("urn:mspac:client-info").unwrap();
        assert_eq!(info.len(), 1);
        assert!(info[0].authenticated && info[0].complete);
        assert!(name.attribute("urn:mspac:logon-info").unwrap().is_empty());
        let context = acceptor.into_context().unwrap();
        let again = context.source_pac().unwrap().expect("the context's PAC");
        assert_eq!(truenas_pac::Pac::decode(&again).unwrap(), decoded);
    }
}

const MESSAGE: &[u8] = b"a search request under a security layer";

fn service() -> Name {
    Name::import(format!("HTTP@{HOST}"), &Oid::nt_hostbased_service()).unwrap()
}

fn exchange(initiator: &mut Initiator, acceptor: &mut Acceptor<'_>) -> truenas_gssapi::Result<()> {
    let mut token = Vec::new();
    loop {
        if !initiator.is_established() {
            let (Step::Continue { token: next } | Step::Complete { token: next }) = initiator.step(&token)?;
            token = next;
            if token.is_empty() {
                return Ok(());
            }
        }
        if acceptor.is_established() {
            return Ok(());
        }
        let (Step::Continue { token: next } | Step::Complete { token: next }) = acceptor.step(&token)?;
        token = next;
        if token.is_empty() {
            return Ok(());
        }
    }
}

/// [MS-KILE] 3.1.5.11, an application names the SPN of its service. The host keeps the form it was given, in
/// lower case, under the realm that krb5.conf's `domain_realm` maps it to or the referral realm, and the
/// ticket that the initiator gets is for that principal.
fn service_name(keytab: &str) {
    let name = Name::service("HTTP", &HOST.to_ascii_uppercase()).unwrap();
    assert_eq!(name.display().unwrap(), format!("HTTP/{HOST}@EXAMPLE.TEST"));
    let unmapped = Name::service("HTTP", "nas.elsewhere.invalid").unwrap();
    assert_eq!(unmapped.display().unwrap(), "HTTP/nas.elsewhere.invalid@");
    for (service, host) in [
        ("", HOST),
        ("HTTP", ""),
        ("HTTP", "a/b"),
        ("HTTP", "a@b"),
        ("HT\\TP", HOST),
    ] {
        let refused = Name::service(service, host).unwrap_err();
        assert_eq!(
            refused.routine(),
            Some(RoutineError::BAD_NAME),
            "{service} {host}"
        );
    }
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    let mut initiator = Initiator::new(name, &Oid::krb5());
    let mut acceptor = Acceptor::new(&cred);
    exchange(&mut initiator, &mut acceptor).expect("exchange");
    assert!(initiator.is_established() && acceptor.is_established());
}

fn initiator_exchanges(keytab: &str) {
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    for mech in [Oid::krb5(), Oid::spnego()] {
        let mut initiator = Initiator::new(service(), &mech);
        let mut acceptor = Acceptor::new(&cred);
        exchange(&mut initiator, &mut acceptor).expect("exchange");
        assert!(initiator.is_established() && acceptor.is_established());
        assert_eq!(initiator.mechanism(), Some(&Oid::krb5()), "{mech}");
        for flags in [initiator.flags(), acceptor.flags()] {
            assert!(flags.contains(Initiator::DEFAULT_FLAGS), "{mech}: {flags:?}");
        }
        let display = acceptor.source_name().unwrap().display().unwrap();
        assert!(display.contains("user@EXAMPLE.TEST"), "{display}");
        let mut ours = initiator.into_context().unwrap();
        assert!(ours.source_name().is_none());
        let mut theirs = acceptor.into_context().unwrap();

        for confidential in [true, false] {
            let (token, sealed) = ours.wrap(confidential, MESSAGE).unwrap();
            assert_eq!(sealed, confidential);
            assert_eq!(token.windows(MESSAGE.len()).any(|w| w == MESSAGE), !confidential);
            let opened = theirs.unwrap(&token).unwrap();
            assert_eq!(
                (&opened.message[..], opened.confidential),
                (MESSAGE, confidential)
            );
            let (token, _) = theirs.wrap(confidential, MESSAGE).unwrap();
            let opened = ours.unwrap(&token).unwrap();
            assert_eq!(
                (&opened.message[..], opened.confidential),
                (MESSAGE, confidential)
            );
        }
        let mic = ours.get_mic(MESSAGE).unwrap();
        assert_eq!(theirs.verify_mic(MESSAGE, &mic).unwrap(), 0);

        let limit = ours.wrap_size_limit(true, 1024).unwrap();
        assert!(limit > 0 && limit < 1024, "{limit}");
        let (token, _) = ours.wrap(true, &vec![0x5a; limit as usize]).unwrap();
        assert!(token.len() <= 1024, "{} bytes for {limit}", token.len());
        assert_eq!(theirs.unwrap(&token).unwrap().message.len(), limit as usize);

        replays(&mut ours, &mut theirs);
    }

    let ccache = std::env::var("KRB5CCNAME").unwrap();
    let mut tickets = InitiatorCred::from_ccache(&ccache).expect("the test's cache");
    tickets.set_negotiable(&[Oid::krb5()]).unwrap();
    let mut initiator = Initiator::new(service(), &Oid::spnego()).with_credential(tickets);
    let mut acceptor = Acceptor::new(&cred);
    exchange(&mut initiator, &mut acceptor).expect("SPNEGO of Kerberos alone");
    assert_eq!(initiator.mechanism(), Some(&Oid::krb5()));

    let bound = b"tls-server-end-point:\x01\x02\x03";
    let mut initiator = Initiator::new(service(), &Oid::krb5()).with_channel_bindings(bound);
    let mut acceptor = Acceptor::new(&cred);
    acceptor.set_channel_bindings(bound);
    exchange(&mut initiator, &mut acceptor).expect("matching bindings");
    assert!(acceptor.is_established());
    assert!(acceptor.flags().contains(ContextFlags::CHANNEL_BOUND));
    let mut initiator = Initiator::new(service(), &Oid::krb5());
    let mut acceptor = Acceptor::new(&cred);
    acceptor.set_channel_bindings(bound);
    let err = exchange(&mut initiator, &mut acceptor).unwrap_err();
    assert_eq!(err.routine(), Some(RoutineError::BAD_BINDINGS), "{err}");
    assert!(!acceptor.is_established() && acceptor.source_name().is_none());
    let mut initiator = Initiator::new(service(), &Oid::krb5()).with_channel_bindings(bound);
    let mut acceptor = Acceptor::new(&cred);
    acceptor.set_channel_bindings(b"tls-server-end-point:\x09");
    let err = exchange(&mut initiator, &mut acceptor).unwrap_err();
    assert_eq!(err.routine(), Some(RoutineError::BAD_BINDINGS), "{err}");
}

/// RFC 2743 §1.2.3, under which a token taken twice, one after a gap and one older than a token already taken
/// are refused, and `Context::unwrap_in_place`, which burns a token that it refuses.
fn replays(ours: &mut Context, theirs: &mut Context) {
    let first = ours.wrap(true, MESSAGE).unwrap().0;
    let second = ours.wrap(true, MESSAGE).unwrap().0;
    let third = ours.wrap(true, MESSAGE).unwrap().0;
    assert_eq!(theirs.unwrap(&first).unwrap().message, MESSAGE);
    let err = theirs.unwrap(&first).unwrap_err();
    assert_eq!(err.supplementary(), Supplementary::DUPLICATE_TOKEN, "{err}");
    let mut replayed = first.clone();
    let err = theirs.unwrap_in_place(&mut replayed).unwrap_err();
    assert_eq!(err.supplementary(), Supplementary::DUPLICATE_TOKEN, "{err}");
    assert_eq!(replayed, vec![0; first.len()], "a refused token kept its bytes");
    let err = theirs.unwrap(&third).unwrap_err();
    assert_eq!(err.supplementary(), Supplementary::GAP_TOKEN, "{err}");
    let err = theirs.unwrap(&second).unwrap_err();
    assert_eq!(err.supplementary(), Supplementary::UNSEQ_TOKEN, "{err}");
    let mic = ours.get_mic(MESSAGE).unwrap();
    assert_eq!(theirs.verify_mic(MESSAGE, &mic).unwrap(), 0);
    let err = theirs.verify_mic(MESSAGE, &mic).unwrap_err();
    assert_eq!(err.supplementary(), Supplementary::DUPLICATE_TOKEN, "{err}");
}

struct Exchange {
    context: Context,
    initiator: RawInitiator,
    legs: usize,
}

fn run_exchange(keytab: &str, mut initiator: RawInitiator) -> Exchange {
    let cred = AcceptorCred::from_keytab(&format!("FILE:{keytab}"), None).expect("acquire acceptor cred");
    let early = Acceptor::new(&cred).into_context().unwrap_err();
    assert_eq!(early.routine(), Some(RoutineError::NO_CONTEXT));
    let mut acceptor = Acceptor::new(&cred);

    let mut token = initiator.start();
    let mut acceptor_continues = 0usize;
    loop {
        match acceptor.step(&token).expect("accept step") {
            Step::Continue { token: challenge } => {
                acceptor_continues += 1;
                assert!(!acceptor.is_established());
                assert!(!challenge.is_empty());
                token = initiator.step(&challenge);
            }
            Step::Complete { token: final_token } => {
                if !initiator.is_complete() {
                    assert!(
                        !final_token.is_empty(),
                        "mutual auth requested but no final token to \
                         complete the initiator"
                    );
                    let leftover = initiator.step(&final_token);
                    assert!(
                        leftover.is_empty(),
                        "initiator still owed a token after completion"
                    );
                }
                break;
            }
        }
    }

    assert!(acceptor.is_established());
    assert!(
        initiator.is_complete(),
        "initiator never reached mutual-auth completion"
    );
    assert_eq!(acceptor.mechanism(), Some(&Oid::krb5()));

    let who = acceptor.source_name().expect("source name");
    let display = who.display().unwrap();
    assert!(display.contains("user@EXAMPLE.TEST"), "{display}");

    let local = who.localname(Some(&Oid::krb5())).expect("localname");
    assert_eq!(local, "user");

    let context = acceptor.into_context().expect("established");
    drop(cred);
    let display = context.source_name().unwrap().display().unwrap();
    assert!(display.contains("user@EXAMPLE.TEST"), "{display}");
    assert_eq!(context.mechanism(), Some(&Oid::krb5()));
    assert!(
        context
            .flags()
            .contains(ContextFlags::MUTUAL | ContextFlags::INTEG | ContextFlags::CONF),
        "{:?}",
        context.flags()
    );
    Exchange {
        context,
        initiator,
        legs: acceptor_continues,
    }
}

fn messages_both_ways(exchange: &mut Exchange) {
    let context = &mut exchange.context;
    let initiator = &mut exchange.initiator;

    let left = context.lifetime().unwrap().expect("a ticket runs out");
    assert!(
        left > Duration::ZERO && left <= Duration::from_secs(24 * 3600 + 5 * 60),
        "{left:?}"
    );

    let message = b"an RPC header through its credential";
    let mic = context.get_mic(message).unwrap();
    assert!(!mic.is_empty());
    assert_eq!(initiator.verify_mic(message, &mic), 0, "our MIC refused");
    let theirs = initiator.get_mic(message);
    assert_eq!(context.verify_mic(message, &theirs).unwrap(), 0);
    let err = context.verify_mic(b"other bytes", &theirs).unwrap_err();
    assert_eq!(err.routine(), Some(RoutineError::BAD_SIG), "{err}");
    let mut damaged = theirs.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let err = context.verify_mic(message, &damaged).unwrap_err();
    assert_eq!(err.routine(), Some(RoutineError::BAD_SIG), "{err}");

    let (token, sealed) = context.wrap(true, message).unwrap();
    assert!(sealed);
    assert!(!token.windows(message.len()).any(|w| w == message));
    let (opened, confidential) = initiator.unwrap(&token);
    assert_eq!(opened, message);
    assert!(confidential);
    let theirs = initiator.wrap(true, message);
    let opened = context.unwrap(&theirs).unwrap();
    assert_eq!(opened.message, message);
    assert!(opened.confidential);
    assert_eq!(opened.qop, 0);

    let (token, sealed) = context.wrap(false, message).unwrap();
    assert!(!sealed);
    assert!(token.windows(message.len()).any(|w| w == message));
    let (opened, confidential) = initiator.unwrap(&token);
    assert_eq!(opened, message);
    assert!(!confidential);
    let opened = context.unwrap(&initiator.wrap(false, message)).unwrap();
    assert_eq!(opened.message, message);
    assert!(!opened.confidential);
    unwrapped_token_stays(context, initiator);

    let err = context.unwrap(b"this is not a wrap token").unwrap_err();
    assert!(
        matches!(
            err.routine(),
            Some(RoutineError::DEFECTIVE_TOKEN | RoutineError::BAD_SIG)
        ),
        "{err}"
    );
    let mut damaged = initiator.wrap(true, message);
    *damaged.last_mut().unwrap() ^= 1;
    let err = context.unwrap(&damaged).unwrap_err();
    assert_eq!(err.routine(), Some(RoutineError::BAD_SIG), "{err}");

    let so_far = b"a reply so far";
    let mut reply = so_far.to_vec();
    context.get_mic_into(message, &mut reply).unwrap();
    let appended = &reply[so_far.len()..];
    assert_eq!(appended.len(), context.get_mic(message).unwrap().len());
    assert_eq!(initiator.verify_mic(message, appended), 0, "MIC refused");

    let mut reply = so_far.to_vec();
    reply.extend_from_slice(message);
    let signed = so_far.len()..reply.len();
    context.get_mic_within(&mut reply, signed.clone()).unwrap();
    let (body, appended) = reply.split_at(signed.end);
    assert_eq!(initiator.verify_mic(&body[signed], appended), 0, "MIC refused");

    for confidential in [true, false] {
        let lengths = context.wrap_lengths(confidential, message.len()).unwrap();
        let whole = context.wrap(confidential, message).unwrap().0.len();
        assert_eq!(lengths.token_len(message.len()), whole, "{lengths:?}");
        let mut token = vec![0; whole];
        token[lengths.header..lengths.header + message.len()].copy_from_slice(message);
        let sealed = context.wrap_in_place(confidential, lengths, &mut token).unwrap();
        assert_eq!(sealed, confidential);
        assert_eq!(token.windows(message.len()).any(|w| w == message), !confidential);
        let (opened, sealed) = initiator.unwrap(&token);
        assert_eq!(opened, message);
        assert_eq!(sealed, confidential);

        let mut theirs = initiator.wrap(confidential, message);
        let opened = context.unwrap_in_place(&mut theirs).unwrap();
        assert_eq!(&theirs[opened.message.clone()], message);
        assert_eq!(opened.confidential, confidential);
        assert_eq!(opened.qop, 0);
    }

    let lengths = context.wrap_lengths(true, 4).unwrap();
    let mut short = vec![0; lengths.token_len(0) - 1];
    let err = context.wrap_in_place(true, lengths, &mut short).unwrap_err();
    assert_eq!(err.routine(), None, "{err}");
    let mut damaged = initiator.wrap(true, message);
    *damaged.last_mut().unwrap() ^= 1;
    let err = context.unwrap_in_place(&mut damaged).unwrap_err();
    assert_eq!(err.routine(), Some(RoutineError::BAD_SIG), "{err}");
}

/// RFC 4121 §4.2.4, whose checksum of a token without confidentiality covers its header with EC and RRC set
/// to zero, and `Context::unwrap`, which leaves the token that it opens as it was.
fn unwrapped_token_stays(context: &mut Context, initiator: &RawInitiator) {
    let token = initiator.wrap(false, MESSAGE);
    let held = token.clone();
    let opened = context.unwrap(std::hint::black_box(&token)).unwrap();
    assert_eq!(opened.message, MESSAGE);
    assert_eq!(
        std::hint::black_box(&token),
        &held,
        "the token changed as it was opened"
    );
}

mod gss {
    #![allow(non_camel_case_types)]
    use std::os::raw::c_void;
    pub type OM_uint32 = u32;
    pub enum name {}
    pub enum cred {}
    pub enum ctx {}
    #[repr(C)]
    pub struct buffer {
        pub length: usize,
        pub value: *mut c_void,
    }
    #[repr(C)]
    pub struct oid {
        pub length: OM_uint32,
        pub elements: *mut c_void,
    }
    #[repr(C)]
    pub struct oid_set {
        pub count: usize,
        pub elements: *mut oid,
    }
    pub const GSS_C_MUTUAL_FLAG: OM_uint32 = 2;
    pub const GSS_S_CONTINUE_NEEDED: OM_uint32 = 1;
    pub const GSS_C_INITIATE: c_int = 1;
    use std::os::raw::c_int;
    unsafe extern "C" {
        pub fn gss_import_name(
            minor: *mut OM_uint32,
            input: *mut buffer,
            name_type: *mut oid,
            output: *mut *mut name,
        ) -> OM_uint32;
        pub fn gss_init_sec_context(
            minor: *mut OM_uint32,
            claimant_cred: *mut cred,
            context: *mut *mut ctx,
            target_name: *mut name,
            mech_type: *mut oid,
            req_flags: OM_uint32,
            time_req: OM_uint32,
            input_chan_bindings: *mut c_void,
            input_token: *mut buffer,
            actual_mech: *mut *mut oid,
            output_token: *mut buffer,
            ret_flags: *mut OM_uint32,
            time_rec: *mut OM_uint32,
        ) -> OM_uint32;
        pub fn gss_release_buffer(minor: *mut OM_uint32, buffer: *mut buffer) -> OM_uint32;
        pub fn gss_release_name(minor: *mut OM_uint32, name: *mut *mut name) -> OM_uint32;
        pub fn gss_delete_sec_context(
            minor: *mut OM_uint32,
            context: *mut *mut ctx,
            output: *mut buffer,
        ) -> OM_uint32;
        pub fn gss_acquire_cred(
            minor: *mut OM_uint32,
            desired_name: *mut name,
            time_req: OM_uint32,
            desired_mechs: *mut oid_set,
            cred_usage: c_int,
            output_cred: *mut *mut cred,
            actual_mechs: *mut *mut oid_set,
            time_rec: *mut OM_uint32,
        ) -> OM_uint32;
        pub fn gss_release_cred(minor: *mut OM_uint32, cred: *mut *mut cred) -> OM_uint32;
        pub fn gss_create_empty_oid_set(minor: *mut OM_uint32, set: *mut *mut oid_set) -> OM_uint32;
        pub fn gss_add_oid_set_member(
            minor: *mut OM_uint32,
            member: *mut oid,
            set: *mut *mut oid_set,
        ) -> OM_uint32;
        pub fn gss_release_oid_set(minor: *mut OM_uint32, set: *mut *mut oid_set) -> OM_uint32;
        pub fn gss_set_neg_mechs(minor: *mut OM_uint32, cred: *mut cred, mech_set: *mut oid_set)
        -> OM_uint32;
        pub fn gss_get_mic(
            minor: *mut OM_uint32,
            context: *mut ctx,
            qop_req: OM_uint32,
            message: *mut buffer,
            token: *mut buffer,
        ) -> OM_uint32;
        pub fn gss_verify_mic(
            minor: *mut OM_uint32,
            context: *mut ctx,
            message: *mut buffer,
            token: *mut buffer,
            qop_state: *mut OM_uint32,
        ) -> OM_uint32;
        pub fn gss_wrap(
            minor: *mut OM_uint32,
            context: *mut ctx,
            conf_req: c_int,
            qop_req: OM_uint32,
            input: *mut buffer,
            conf_state: *mut c_int,
            output: *mut buffer,
        ) -> OM_uint32;
        pub fn gss_unwrap(
            minor: *mut OM_uint32,
            context: *mut ctx,
            input: *mut buffer,
            output: *mut buffer,
            conf_state: *mut c_int,
            qop_state: *mut OM_uint32,
        ) -> OM_uint32;
    }
}

fn borrowed(bytes: &[u8]) -> gss::buffer {
    gss::buffer {
        length: bytes.len(),
        value: bytes.as_ptr().cast_mut().cast(),
    }
}

fn take(mut out: gss::buffer) -> Vec<u8> {
    let bytes = if out.value.is_null() {
        Vec::new()
    } else {
        // SAFETY: filled by the library call with `length` bytes.
        unsafe { std::slice::from_raw_parts(out.value.cast::<u8>(), out.length) }.to_vec()
    };
    // SAFETY: releasing the output the library allocated, once.
    unsafe {
        let mut minor = 0;
        gss::gss_release_buffer(&mut minor, &mut out);
    }
    bytes
}

struct RawInitiator {
    context: *mut gss::ctx,
    target: *mut gss::name,
    mech: gss::oid,
    mech_elements: Vec<u8>,
    cred: *mut gss::cred,
    complete: bool,
}

impl RawInitiator {
    fn with_neg_mechs(neg_mechs: &[&[u8]]) -> RawInitiator {
        let mut initiator = RawInitiator::new(&Oid::spnego());
        // SAFETY: every out handle is owned and released in `release`. The
        // oid descriptors borrow the caller's octet tables for the duration
        // of the set-building calls.
        unsafe {
            let mut minor = 0;
            let major = gss::gss_acquire_cred(
                &mut minor,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                gss::GSS_C_INITIATE,
                &mut initiator.cred,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            assert_eq!(major, 0, "acquire initiator cred failed: {major:#x}");

            let mut set: *mut gss::oid_set = std::ptr::null_mut();
            assert_eq!(gss::gss_create_empty_oid_set(&mut minor, &mut set), 0);
            for octets in neg_mechs {
                let mut desc = gss::oid {
                    length: octets.len() as u32,
                    elements: octets.as_ptr().cast_mut().cast(),
                };
                assert_eq!(gss::gss_add_oid_set_member(&mut minor, &mut desc, &mut set), 0);
            }
            let major = gss::gss_set_neg_mechs(&mut minor, initiator.cred, set);
            assert_eq!(major, 0, "set_neg_mechs failed: {major:#x}");
            gss::gss_release_oid_set(&mut minor, &mut set);
        }
        initiator
    }

    fn new(mech: &Oid) -> RawInitiator {
        let hostbased = Oid::nt_hostbased_service();
        let mut nt = gss::oid {
            length: hostbased.elements().len() as u32,
            elements: hostbased.elements().as_ptr().cast_mut().cast(),
        };
        let text = format!("HTTP@{HOST}");
        let mut buf = gss::buffer {
            length: text.len(),
            value: text.as_ptr().cast_mut().cast(),
        };
        let mut target: *mut gss::name = std::ptr::null_mut();
        let mut minor = 0;
        // SAFETY: the descriptors borrow `text` and the OID's octets for the
        // call, and `release` releases the out name.
        let major = unsafe { gss::gss_import_name(&mut minor, &mut buf, &mut nt, &mut target) };
        assert_eq!(major, 0, "initiator import_name failed");
        RawInitiator {
            context: std::ptr::null_mut(),
            target,
            mech: gss::oid {
                length: 0,
                elements: std::ptr::null_mut(),
            },
            mech_elements: mech.elements().to_vec(),
            cred: std::ptr::null_mut(),
            complete: false,
        }
    }

    fn start(&mut self) -> Vec<u8> {
        self.advance(&[])
    }

    fn step(&mut self, token: &[u8]) -> Vec<u8> {
        self.advance(token)
    }

    fn is_complete(&self) -> bool {
        self.complete
    }

    fn advance(&mut self, input: &[u8]) -> Vec<u8> {
        self.mech = gss::oid {
            length: self.mech_elements.len() as u32,
            elements: self.mech_elements.as_ptr().cast_mut().cast(),
        };
        let mut in_buf = gss::buffer {
            length: input.len(),
            value: input.as_ptr().cast_mut().cast(),
        };
        let mut out = gss::buffer {
            length: 0,
            value: std::ptr::null_mut(),
        };
        let mut minor = 0;
        // SAFETY: the context is null on the first call and owned after it. The
        // input borrows the caller's token for the call, and the output is
        // released below once it is copied.
        let major = unsafe {
            gss::gss_init_sec_context(
                &mut minor,
                self.cred,
                &mut self.context,
                self.target,
                &mut self.mech,
                gss::GSS_C_MUTUAL_FLAG,
                0,
                std::ptr::null_mut(),
                &mut in_buf,
                std::ptr::null_mut(),
                &mut out,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert!(
            major == 0 || major & gss::GSS_S_CONTINUE_NEEDED != 0,
            "initiator init_sec_context failed: {major:#x}/{minor}"
        );
        self.complete = major & gss::GSS_S_CONTINUE_NEEDED == 0;
        let token = if out.value.is_null() {
            Vec::new()
        } else {
            // SAFETY: filled by the call above with `length` bytes.
            unsafe { std::slice::from_raw_parts(out.value.cast::<u8>(), out.length) }.to_vec()
        };
        // SAFETY: releasing the output the call allocated.
        unsafe {
            let mut m = 0;
            gss::gss_release_buffer(&mut m, &mut out);
        }
        token
    }

    fn get_mic(&self, message: &[u8]) -> Vec<u8> {
        let mut input = borrowed(message);
        let mut out = gss::buffer {
            length: 0,
            value: std::ptr::null_mut(),
        };
        let mut minor = 0;
        // SAFETY: established context, an input borrowing `message`, and
        // an output released by `take`.
        let major = unsafe { gss::gss_get_mic(&mut minor, self.context, 0, &mut input, &mut out) };
        assert_eq!(major, 0, "initiator get_mic failed: {major:#x}/{minor}");
        take(out)
    }

    fn verify_mic(&self, message: &[u8], mic: &[u8]) -> u32 {
        let mut input = borrowed(message);
        let mut token = borrowed(mic);
        let mut qop = 0;
        // SAFETY: established context and two inputs borrowed for the
        // call.
        unsafe {
            let mut minor = 0;
            gss::gss_verify_mic(&mut minor, self.context, &mut input, &mut token, &mut qop)
        }
    }

    fn wrap(&self, confidential: bool, message: &[u8]) -> Vec<u8> {
        let mut input = borrowed(message);
        let mut out = gss::buffer {
            length: 0,
            value: std::ptr::null_mut(),
        };
        let mut sealed = 0;
        let mut minor = 0;
        // SAFETY: established context, an input borrowing `message`, an
        // out-parameter, and an output released by `take`.
        let major = unsafe {
            gss::gss_wrap(
                &mut minor,
                self.context,
                c_int::from(confidential),
                0,
                &mut input,
                &mut sealed,
                &mut out,
            )
        };
        assert_eq!(major, 0, "initiator wrap failed: {major:#x}/{minor}");
        assert_eq!(sealed != 0, confidential);
        take(out)
    }

    fn unwrap(&self, token: &[u8]) -> (Vec<u8>, bool) {
        let mut input = borrowed(token);
        let mut out = gss::buffer {
            length: 0,
            value: std::ptr::null_mut(),
        };
        let mut sealed = 0;
        let mut qop = 0;
        let mut minor = 0;
        // SAFETY: established context, an input borrowing `token`, two
        // out-parameters, and an output released by `take`.
        let major = unsafe {
            gss::gss_unwrap(
                &mut minor,
                self.context,
                &mut input,
                &mut out,
                &mut sealed,
                &mut qop,
            )
        };
        assert_eq!(major, 0, "initiator unwrap failed: {major:#x}/{minor}");
        (take(out), sealed != 0)
    }

    fn release(&mut self) {
        // SAFETY: owned name and context, each released exactly once.
        unsafe {
            let mut minor = 0;
            if !self.target.is_null() {
                gss::gss_release_name(&mut minor, &mut self.target);
            }
            if !self.context.is_null() {
                gss::gss_delete_sec_context(&mut minor, &mut self.context, std::ptr::null_mut());
            }
            if !self.cred.is_null() {
                gss::gss_release_cred(&mut minor, &mut self.cred);
            }
        }
    }
}
