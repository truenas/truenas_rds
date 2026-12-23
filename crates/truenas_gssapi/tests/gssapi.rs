// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Names, OIDs, and the acceptor against inputs no KDC is needed for.

use std::io::Read;
use std::process::Command;
use truenas_gssapi::{
    Acceptor, AcceptorCred, Context, Initiator, InitiatorCred, Name, Oid, OwningAcceptor, RoutineError,
};
use truenas_krb5::{EncType, KeySpec, Keytab};

const MARKER: &str = "TRUENAS_GSSAPI_HERMETIC";

fn hermetic(test: &str, body: fn()) {
    if std::env::var_os(MARKER).is_some() {
        body();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("krb5.conf");
    std::fs::write(
        &conf,
        "[libdefaults]\n\
         \x20   default_realm = EXAMPLE.TEST\n\
         \x20   dns_lookup_realm = false\n\
         \x20   dns_lookup_kdc = false\n\
         [realms]\n\
         \x20   EXAMPLE.TEST = {\n\
         \x20       kdc = 127.0.0.1:88\n\
         \x20   }\n\
         [domain_realm]\n\
         \x20   .example.test = EXAMPLE.TEST\n",
    )
    .unwrap();
    let empty_kt = dir.path().join("empty.keytab");
    std::fs::write(&empty_kt, [0x05, 0x02]).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--test-threads=1", "--nocapture", "--exact", test])
        .env(MARKER, "1")
        .env("KRB5_CONFIG", &conf)
        .env("TRUENAS_GSSAPI_EMPTY_KT", &empty_kt)
        .env_remove("KRB5_KTNAME")
        .status()
        .unwrap();
    assert!(status.success(), "hermetic child for `{test}` failed");
}

#[test]
fn name_imports_displays_and_compares() {
    hermetic("name_imports_displays_and_compares", || {
        let a = Name::import("HTTP@nas.example.test", &Oid::nt_hostbased_service()).unwrap();
        let shown = a.display().unwrap();
        assert!(shown.contains("HTTP"), "{shown}");
        assert!(shown.contains("nas.example.test"), "{shown}");

        let b = Name::import("HTTP@nas.example.test", &Oid::nt_hostbased_service()).unwrap();
        assert!(a.matches(&b).unwrap());

        let c = Name::import("HTTP@other.example.test", &Oid::nt_hostbased_service()).unwrap();
        assert!(!a.matches(&c).unwrap());
    });
}

#[test]
fn krb5_principal_canonicalizes_and_exports() {
    hermetic("krb5_principal_canonicalizes_and_exports", || {
        let name = Name::import("user@EXAMPLE.TEST", &Oid::nt_krb5_principal()).unwrap();
        let mn = name.canonicalize(&Oid::krb5()).unwrap();
        let exported = mn.export().unwrap();
        // RFC 2743 §3.2.
        assert_eq!(&exported[..2], &[0x04, 0x01]);
        let krb5_der = {
            let arc = Oid::krb5();
            let mut v = vec![0x06, arc.elements().len() as u8];
            v.extend_from_slice(arc.elements());
            v
        };
        assert!(
            exported.windows(krb5_der.len()).any(|w| w == krb5_der),
            "exported name does not carry the krb5 mechanism OID"
        );

        let reimported = Name::import(&exported, &Oid::nt_export_name()).unwrap();
        assert!(mn.matches(&reimported).unwrap());
    });
}

/// RFC 6680 §7.8, an exported name in the composite form, which carries the name's attributes with their
/// authenticated flags.
#[test]
fn a_composite_export_name_is_refused() {
    hermetic("a_composite_export_name_is_refused", || {
        let name = Name::import("user@EXAMPLE.TEST", &Oid::nt_krb5_principal()).unwrap();
        let mut composite = name.canonicalize(&Oid::krb5()).unwrap().export().unwrap();
        // TOK_ID 04 02.
        composite[1] = 0x02;
        // The length of the attributes, then a count of none.
        composite.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0]);
        let err = Name::import(&composite, &Oid::nt_export_name()).unwrap_err();
        assert_eq!(err.routine(), Some(RoutineError::BAD_NAME), "{err}");
    });
}

#[test]
fn localname_maps_the_default_realm_and_refuses_a_foreign_one() {
    hermetic(
        "localname_maps_the_default_realm_and_refuses_a_foreign_one",
        || {
            let local = Name::import("someuser@EXAMPLE.TEST", &Oid::nt_krb5_principal()).unwrap();
            assert_eq!(local.localname(Some(&Oid::krb5())).unwrap(), "someuser");

            let foreign = Name::import("someuser@FOREIGN.REALM", &Oid::nt_krb5_principal()).unwrap();
            assert!(foreign.localname(Some(&Oid::krb5())).is_err());
        },
    );
}

#[test]
fn localname_refuses_a_name_that_is_not_utf8() {
    hermetic("localname_refuses_a_name_that_is_not_utf8", || {
        let name = Name::import(b"al\xe9x@EXAMPLE.TEST", &Oid::nt_krb5_principal()).unwrap();
        let err = name.localname(Some(&Oid::krb5())).unwrap_err();
        assert_eq!(err.routine(), Some(RoutineError::FAILURE), "{err}");
    });
}

#[test]
fn acquire_from_empty_keytab_has_no_key() {
    hermetic("acquire_from_empty_keytab_has_no_key", || {
        let kt = std::env::var("TRUENAS_GSSAPI_EMPTY_KT").unwrap();
        let name = Name::import("HTTP@nas.example.test", &Oid::nt_hostbased_service()).unwrap();
        let err = AcceptorCred::from_keytab(&format!("FILE:{kt}"), Some(&name)).unwrap_err();
        assert!(
            matches!(err.routine(), Some(RoutineError::NO_CRED | RoutineError::FAILURE)),
            "unexpected routine error: {:?} ({err})",
            err.routine()
        );
    });
}

#[test]
fn acceptor_rejects_a_garbage_token() {
    hermetic("acceptor_rejects_a_garbage_token", || {
        let mut key = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut key)
            .unwrap();
        let table = Keytab::from_bytes(&[]).unwrap();
        table
            .add_entry(
                "HTTP/nas.example.test@EXAMPLE.TEST",
                EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
                1,
                KeySpec::Key(&key),
            )
            .unwrap();
        let name = Name::import("HTTP@nas.example.test", &Oid::nt_hostbased_service()).unwrap();
        let cred = AcceptorCred::from_keytab(&table.name().unwrap(), Some(&name)).unwrap();
        let mut acceptor = Acceptor::new(&cred);
        let err = acceptor.step(b"this is not a GSS token").unwrap_err();
        assert!(!acceptor.is_established());
        assert!(
            matches!(
                err.routine(),
                Some(RoutineError::DEFECTIVE_TOKEN | RoutineError::FAILURE)
            ),
            "unexpected routine error: {:?} ({err})",
            err.routine()
        );
    });
}

#[test]
fn interior_nul_in_keytab_name_is_a_calling_error() {
    hermetic("interior_nul_in_keytab_name_is_a_calling_error", || {
        let err = AcceptorCred::from_keytab("FILE:/etc/kr\0b5.keytab", None).unwrap_err();
        assert!(err.to_string().contains("interior NUL"), "{err}");
        assert_eq!(err.routine(), None);
        assert_ne!(err.major() & (0o377 << 24), 0);
    });
}

#[test]
fn initiator_cred_from_an_absent_cache_has_no_tickets() {
    hermetic("initiator_cred_from_an_absent_cache_has_no_tickets", || {
        let dir = tempfile::tempdir().unwrap();
        let absent = format!("FILE:{}", dir.path().join("absent").display());
        let err = InitiatorCred::from_ccache(&absent).unwrap_err();
        assert_eq!(err.routine(), Some(RoutineError::NO_CRED), "{err}");
    });
}

#[test]
fn interior_nul_in_ccache_name_is_a_calling_error() {
    hermetic("interior_nul_in_ccache_name_is_a_calling_error", || {
        let err = InitiatorCred::from_ccache("FILE:/tmp/c\0c").unwrap_err();
        assert!(err.to_string().contains("interior NUL"), "{err}");
        assert_eq!(err.routine(), None);
        assert_ne!(err.major() & (0o377 << 24), 0);
    });
}

#[test]
fn initiator_gives_no_context_before_it_completes() {
    hermetic("initiator_gives_no_context_before_it_completes", || {
        let target = Name::import("ldap@dc1.example.test", &Oid::nt_hostbased_service()).unwrap();
        let initiator = Initiator::new(target, &Oid::krb5());
        assert!(!initiator.is_established());
        assert_eq!(initiator.mechanism(), None);
        let err = initiator.into_context().unwrap_err();
        assert_eq!(err.routine(), Some(RoutineError::NO_CONTEXT), "{err}");
        use truenas_gssapi::ContextFlags as F;
        assert_eq!(
            Initiator::DEFAULT_FLAGS,
            F::MUTUAL | F::REPLAY | F::SEQUENCE | F::CONF | F::INTEG
        );
    });
}

#[test]
fn handles_are_send() {
    fn is_send<T: Send>() {}
    is_send::<AcceptorCred>();
    is_send::<InitiatorCred>();
    is_send::<Initiator>();
    is_send::<Name>();
    is_send::<Context>();
    is_send::<OwningAcceptor>();
}
