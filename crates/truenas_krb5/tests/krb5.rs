// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! RFC 3961 Appendix A.4 and RFC 8009 Appendix A and RFC 3962.

use std::process::Command;
use std::time::{Duration, Instant};
use truenas_krb5::{
    Ccache, EncType, ErrCode, InitOptions, KeySpec, Keytab, Principal, PrincipalType, kinit_password_with,
    string_to_key,
};

const MARKER: &str = "TRUENAS_KRB5_HERMETIC";

fn hermetic(test: &str, body: fn()) {
    hermetic_with(test, "", body);
}

fn hermetic_with(test: &str, libdefaults: &str, body: fn()) {
    if let Some(done) = std::env::var_os(MARKER) {
        body();
        std::fs::write(done, b"").unwrap();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("krb5.conf");
    std::fs::write(
        &conf,
        format!(
            "[libdefaults]\n\
             \x20   default_realm = EXAMPLE.TEST\n\
             \x20   dns_lookup_realm = false\n\
             \x20   dns_lookup_kdc = false\n\
             {libdefaults}"
        ),
    )
    .unwrap();
    let done = dir.path().join("done");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--test-threads=1", "--nocapture", "--exact", test])
        .env(MARKER, &done)
        .env("KRB5_CONFIG", &conf)
        .env("KRB5CCNAME", format!("FILE:{}", dir.path().join("cc").display()))
        .env_remove("KRB5_KTNAME")
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("hermetic child for `{test}` was running after a minute");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "hermetic child for `{test}` failed");
    assert!(done.exists(), "hermetic child for `{test}` ran no test");
}

#[test]
fn parse_splits_realm_components_and_type() {
    hermetic("parse_splits_realm_components_and_type", || {
        let p = Principal::parse("HTTP/nas.example.test@EXAMPLE.TEST").unwrap();
        assert_eq!(p.realm, "EXAMPLE.TEST");
        assert_eq!(p.components, ["HTTP", "nas.example.test"]);
        assert_eq!(p.principal_type(), Some(PrincipalType::KRB5_NT_PRINCIPAL));
        assert_eq!(p.unparse().unwrap(), "HTTP/nas.example.test@EXAMPLE.TEST");
    });
}

#[test]
fn parse_applies_the_default_realm() {
    hermetic("parse_applies_the_default_realm", || {
        let p = Principal::parse("user").unwrap();
        assert_eq!(p.realm, "EXAMPLE.TEST");
        assert_eq!(p.components, ["user"]);
    });
}

#[test]
fn parse_refuses_a_malformed_name() {
    hermetic("parse_refuses_a_malformed_name", || {
        let err = Principal::parse("a@b@c").unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_PARSE_MALFORMED));
    });
}

#[test]
fn interior_nul_is_refused_as_einval() {
    hermetic("interior_nul_is_refused_as_einval", || {
        let err = Principal::parse("us\0er@EXAMPLE.TEST").unwrap_err();
        assert_eq!(err.code(), libc::EINVAL);
        assert_eq!(err.kind(), None);
        assert!(err.to_string().contains("interior NUL"));
    });
}

#[test]
fn quoting_round_trips() {
    hermetic("quoting_round_trips", || {
        let odd = Principal {
            realm: "EXAMPLE.TEST".into(),
            components: vec!["we/ird@name\\x".into()],
            name_type: PrincipalType::KRB5_NT_PRINCIPAL.raw(),
        };
        let text = odd.unparse().unwrap();
        assert_eq!(Principal::parse(&text).unwrap(), odd);

        let p = Principal::parse("a\\/b@EXAMPLE.TEST").unwrap();
        assert_eq!(p.components, ["a/b"]);
    });
}

#[test]
fn string_to_key_matches_rfc3961() {
    hermetic("string_to_key_matches_rfc3961", || {
        // RFC 3961 Appendix A.4.
        const DES3: [u8; 24] = [
            0x85, 0x0b, 0xb5, 0x13, 0x58, 0x54, 0x8c, 0xd0, 0x5e, 0x86, 0x76, 0x8c, 0x31, 0x3e, 0x3b, 0xfe,
            0xf7, 0x51, 0x19, 0x37, 0xdc, 0xf7, 0x2c, 0x3e,
        ];

        let kt = Keytab::from_bytes(&[]).unwrap();
        kt.add_entry(
            "raeburn@ATHENA.MIT.EDU",
            EncType::ENCTYPE_DES3_CBC_SHA1,
            1,
            KeySpec::Password("password"),
        )
        .unwrap();
        let entry = kt.entries().unwrap().next().unwrap().unwrap();
        assert_eq!(entry.key.contents, DES3);
        assert!(entry.key.deprecated());
    });
}

/// RFC 8009 Appendix A.
#[test]
fn string_to_key_matches_rfc8009() {
    hermetic("string_to_key_matches_rfc8009", || {
        let mut salt = vec![
            0x10, 0xdf, 0x9d, 0xd7, 0x83, 0xe5, 0xbc, 0x8a, 0xce, 0xa1, 0x73, 0x0e, 0x74, 0x35, 0x5f, 0x61,
        ];
        salt.extend_from_slice(b"ATHENA.MIT.EDUraeburn");
        const AES128: [u8; 16] = [
            0x08, 0x9b, 0xca, 0x48, 0xb1, 0x05, 0xea, 0x6e, 0xa7, 0x7c, 0xa5, 0xd2, 0xf3, 0x9d, 0xc5, 0xe7,
        ];
        const AES256: [u8; 32] = [
            0x45, 0xbd, 0x80, 0x6d, 0xbf, 0x6a, 0x83, 0x3a, 0x9c, 0xff, 0xc1, 0xc9, 0x45, 0x89, 0xa2, 0x22,
            0x36, 0x7a, 0x79, 0xbc, 0x21, 0xc4, 0x13, 0x71, 0x89, 0x06, 0xe9, 0xf5, 0x78, 0xa7, 0x84, 0x67,
        ];
        for (enctype, expected) in [
            (EncType::ENCTYPE_AES128_CTS_HMAC_SHA256_128, &AES128[..]),
            (EncType::ENCTYPE_AES256_CTS_HMAC_SHA384_192, &AES256[..]),
        ] {
            for iterations in [Some(32768), None] {
                let key = string_to_key(enctype, "password", &salt, iterations).unwrap();
                assert_eq!(key.enctype, enctype.raw());
                assert_eq!(key.contents, expected, "{enctype} {iterations:?}");
            }
            let kt = Keytab::from_bytes(&[]).unwrap();
            let spec = KeySpec::Salted {
                password: "password",
                salt: &salt,
                iterations: None,
            };
            kt.add_entry("someone@EXAMPLE.TEST", enctype, 1, spec).unwrap();
            let entry = kt.entries().unwrap().next().unwrap().unwrap();
            assert_eq!(entry.key.contents, expected);
        }
    });
}

/// RFC 3962 Appendix B.
#[test]
fn a_count_the_library_refuses() {
    hermetic("a_count_the_library_refuses", || {
        for (enctype, iterations) in [
            (EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96, 1200),
            (EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96, 1),
            (EncType::ENCTYPE_ARCFOUR_HMAC, 4096),
        ] {
            let err =
                string_to_key(enctype, "password", b"ATHENA.MIT.EDUraeburn", Some(iterations)).unwrap_err();
            assert_eq!(
                err.kind(),
                Some(ErrCode::KRB5_ERR_BAD_S2K_PARAMS),
                "{enctype}: {err}"
            );
        }
        let key = string_to_key(
            EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
            "password",
            b"ATHENA.MIT.EDUraeburn",
            Some(4096),
        )
        .unwrap();
        assert_eq!(key.contents.len(), 16);

        let kt = Keytab::from_bytes(&[]).unwrap();
        let spec = KeySpec::Salted {
            password: "password",
            salt: b"ATHENA.MIT.EDUraeburn",
            iterations: Some(1200),
        };
        let err = kt
            .add_entry(
                "raeburn@ATHENA.MIT.EDU",
                EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
                1,
                spec,
            )
            .unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_ERR_BAD_S2K_PARAMS), "{err}");
    });
}

#[test]
fn a_count_reaches_the_derivation() {
    hermetic("a_count_reaches_the_derivation", || {
        let enctype = EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96;
        let salt = b"ATHENA.MIT.EDUraeburn";
        let derive = |iterations| {
            string_to_key(enctype, "password", salt, iterations)
                .unwrap()
                .contents
                .clone()
        };
        assert_eq!(derive(Some(4096)), derive(None));
        assert_ne!(derive(Some(8192)), derive(None));

        let kt = Keytab::from_bytes(&[]).unwrap();
        for (vno, iterations) in [(1, None), (2, Some(8192))] {
            let spec = KeySpec::Salted {
                password: "password",
                salt,
                iterations,
            };
            kt.add_entry("raeburn@ATHENA.MIT.EDU", enctype, vno, spec)
                .unwrap();
        }
        let keys: Vec<Vec<u8>> = kt
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().key.contents.clone())
            .collect();
        assert_eq!(keys, [derive(None), derive(Some(8192))]);
    });
}

/// RFC 4757 §3 and RFC 1320 Appendix A.5.
#[test]
fn rc4_is_unsalted() {
    hermetic("rc4_is_unsalted", || {
        const MD4_OF_NOTHING: [u8; 16] = [
            0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0,
        ];
        for salt in [&b""[..], b"EXAMPLE.TESTuser"] {
            let key = string_to_key(EncType::ENCTYPE_ARCFOUR_HMAC, "", salt, None).unwrap();
            assert_eq!(key.contents, MD4_OF_NOTHING);
        }
    });
}

/// RFC 4120 §4.
#[test]
fn the_default_salt_written_out() {
    hermetic("the_default_salt_written_out", || {
        let principal = "HTTP/nas.example.test@EXAMPLE.TEST";
        let kt = Keytab::from_bytes(&[]).unwrap();
        let enctype = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
        kt.add_entry(principal, enctype, 1, KeySpec::Password("hunter2"))
            .unwrap();
        let spec = KeySpec::Salted {
            password: "hunter2",
            salt: b"EXAMPLE.TESTHTTPnas.example.test",
            iterations: Some(4096),
        };
        kt.add_entry(principal, enctype, 2, spec).unwrap();
        let keys: Vec<Vec<u8>> = kt
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().key.contents.clone())
            .collect();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], keys[1]);
        let direct = string_to_key(enctype, "hunter2", b"EXAMPLE.TESTHTTPnas.example.test", None).unwrap();
        assert_eq!(direct.contents, keys[0]);
    });
}

#[test]
fn lifetimes_the_library_cannot_take() {
    hermetic("lifetimes_the_library_cannot_take", || {
        for lifetime in [
            Duration::ZERO,
            Duration::from_millis(999),
            Duration::from_secs(1 << 31),
        ] {
            let options = InitOptions {
                lifetime: Some(lifetime),
                ..InitOptions::default()
            };
            let err = kinit_password_with("user", "pw", Some("MEMORY:x"), &options).unwrap_err();
            assert_eq!(err.code(), libc::EINVAL, "{lifetime:?}: {err}");
        }
    });
}

#[test]
fn aes_string_to_key_is_salted_and_deterministic() {
    hermetic("aes_string_to_key_is_salted_and_deterministic", || {
        let derive = |principal: &str, password: &str| {
            let kt = Keytab::from_bytes(&[]).unwrap();
            kt.add_entry(
                principal,
                EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
                1,
                KeySpec::Password(password),
            )
            .unwrap();
            kt.entries()
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .key
                .contents
                .clone()
        };
        let a = derive("user@EXAMPLE.TEST", "hunter2");
        assert_eq!(a.len(), 32);
        assert_eq!(a, derive("user@EXAMPLE.TEST", "hunter2"));
        assert_ne!(a, derive("other@EXAMPLE.TEST", "hunter2"));
        assert_ne!(a, derive("user@EXAMPLE.TEST", "hunter3"));
    });
}

#[test]
fn keytab_round_trips_through_bytes() {
    hermetic("keytab_round_trips_through_bytes", || {
        let kt = Keytab::from_bytes(&[]).unwrap();
        assert_eq!(kt.as_bytes().unwrap(), [0x05, 0x02]);

        kt.add_entry(
            "HTTP/nas.example.test@EXAMPLE.TEST",
            EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
            3,
            KeySpec::Key(&[0xa5; 32]),
        )
        .unwrap();
        kt.add_entry(
            "user@EXAMPLE.TEST",
            EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
            7,
            KeySpec::Password("hunter2"),
        )
        .unwrap();

        let bytes = kt.as_bytes().unwrap();
        assert_eq!(&bytes[..2], [0x05, 0x02]);

        let copy = Keytab::from_bytes(&bytes).unwrap();
        let a: Vec<_> = kt.entries().unwrap().collect::<Result<_, _>>().unwrap();
        let b: Vec<_> = copy.entries().unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(b.len(), 2);
        for (x, y) in a.iter().zip(&b) {
            assert_eq!(x.principal, y.principal);
            assert_eq!(x.vno, y.vno);
            assert_eq!(x.key, y.key);
            assert!(y.timestamp > 0);
        }
        assert_eq!(a[0].vno, 3);
        assert_eq!(a[0].key.contents, [0xa5; 32]);
        assert!(!a[0].key.deprecated());
    });
}

#[test]
fn remove_entry_honors_filters() {
    hermetic("remove_entry_honors_filters", || {
        let kt = Keytab::from_bytes(&[]).unwrap();
        let p1 = "svc/one@EXAMPLE.TEST";
        let p2 = "svc/two@EXAMPLE.TEST";
        let aes256 = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
        let aes128 = EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96;
        kt.add_entry(p1, aes256, 1, KeySpec::Key(&[1; 32])).unwrap();
        kt.add_entry(p1, aes256, 2, KeySpec::Key(&[2; 32])).unwrap();
        kt.add_entry(p2, aes128, 1, KeySpec::Key(&[3; 16])).unwrap();

        assert_eq!(kt.remove_entry(p1, None, Some(2)).unwrap(), 1);
        assert_eq!(kt.remove_entry(p1, Some(aes128), None).unwrap(), 0);
        assert_eq!(kt.remove_entry("ghost@EXAMPLE.TEST", None, None).unwrap(), 0);
        assert_eq!(kt.remove_entry(p1, None, None).unwrap(), 1);

        let left: Vec<_> = kt.entries().unwrap().collect::<Result<_, _>>().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].principal.components, ["svc", "two"]);
    });
}

#[test]
fn missing_keytab_file_is_an_error_naming_the_path() {
    hermetic("missing_keytab_file_is_an_error_naming_the_path", || {
        let kt = Keytab::open("FILE:/nonexistent/truenas_krb5.keytab").unwrap();
        let err = kt.entries().unwrap_err();
        assert!(
            err.to_string().contains("/nonexistent/truenas_krb5.keytab"),
            "{err}"
        );
    });
}

#[test]
fn missing_ccache_reports_fcc_nofile() {
    hermetic("missing_ccache_reports_fcc_nofile", || {
        let cc = Ccache::open("FILE:/nonexistent/truenas_krb5.cc").unwrap();
        assert_eq!(cc.cc_type(), "FILE");
        let err = cc.credentials().unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_FCC_NOFILE));
        assert_eq!(err.code(), -1765328189);
    });
}

#[test]
fn s4u2self_needs_a_cache_that_exists() {
    hermetic("s4u2self_needs_a_cache_that_exists", || {
        let cc = Ccache::open("FILE:/nonexistent/truenas_krb5.cc").unwrap();
        let err = cc.s4u2self("user@EXAMPLE.TEST").unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_FCC_NOFILE));
        let err = cc.s4u2self("user@EXAMPLE.TEST@AGAIN").unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_PARSE_MALFORMED));
    });
}

#[test]
fn keytab_name_and_type() {
    hermetic("keytab_name_and_type", || {
        let kt = Keytab::from_bytes(&[0x05, 0x02]).unwrap();
        assert_eq!(kt.kt_type(), "FILE");
        assert!(
            kt.name().unwrap().starts_with("FILE:/proc/self/fd/"),
            "{:?}",
            kt.name()
        );
    });
}

#[test]
fn memory_key_tables_are_refused() {
    hermetic_with(
        "memory_key_tables_are_refused",
        "    default_keytab_name = MEMORY:default\n",
        || {
            let err = Keytab::open("MEMORY:x").unwrap_err();
            assert_eq!(err.kind(), Some(ErrCode::KRB5_KT_UNKNOWN_TYPE), "{err}");
            let err = Keytab::system_default().unwrap_err();
            assert_eq!(err.kind(), Some(ErrCode::KRB5_KT_UNKNOWN_TYPE), "{err}");
        },
    );
}

#[test]
fn entries_iterator_is_fused_after_end() {
    hermetic("entries_iterator_is_fused_after_end", || {
        let kt = Keytab::from_bytes(&[]).unwrap();
        let mut entries = kt.entries().unwrap();
        assert!(entries.next().is_none());
        assert!(entries.next().is_none());
    });
}

#[test]
fn keyspec_debug_redacts() {
    let shown = format!("{:?}", KeySpec::Password("hunter2"));
    assert!(!shown.contains("hunter2"), "{shown}");
    let shown = format!("{:?}", KeySpec::Key(&[0xa5; 32]));
    assert!(!shown.contains("a5"), "{shown}");
    assert!(shown.contains("32 bytes"), "{shown}");
    let salted = KeySpec::Salted {
        password: "hunter2",
        salt: b"EXAMPLE.TESThostnas.example.test",
        iterations: None,
    };
    let shown = format!("{salted:?}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("EXAMPLE.TESThostnas.example.test"), "{shown}");
}

#[test]
fn ccache_iteration_skips_config_entries() {
    hermetic("ccache_iteration_skips_config_entries", || {
        let dir = tempfile::tempdir().unwrap();
        let name = format!("FILE:{}", dir.path().join("cc").display());
        raw::write_config_only(&name, "user@EXAMPLE.TEST");

        let cc = Ccache::open(&name).unwrap();
        let creds: Vec<_> = cc.credentials().unwrap().collect::<Result<_, _>>().unwrap();
        assert!(creds.is_empty(), "config entry leaked as a credential");
    });
}

#[test]
fn handles_are_send() {
    fn is_send<T: Send>() {}
    is_send::<Keytab>();
    is_send::<Ccache>();
    is_send::<Principal>();
}

mod raw {
    #![allow(unsafe_code)]
    use std::ffi::{CString, c_char, c_int, c_uint, c_void};

    #[repr(C)]
    struct KData {
        magic: c_int,
        length: c_uint,
        data: *mut c_char,
    }

    unsafe extern "C" {
        fn krb5_init_context(ctx: *mut *mut c_void) -> c_int;
        fn krb5_free_context(ctx: *mut c_void);
        fn krb5_parse_name(ctx: *mut c_void, name: *const c_char, princ: *mut *mut c_void) -> c_int;
        fn krb5_free_principal(ctx: *mut c_void, princ: *mut c_void);
        fn krb5_cc_resolve(ctx: *mut c_void, name: *const c_char, cache: *mut *mut c_void) -> c_int;
        fn krb5_cc_initialize(ctx: *mut c_void, cache: *mut c_void, princ: *mut c_void) -> c_int;
        fn krb5_cc_set_config(
            ctx: *mut c_void,
            cache: *mut c_void,
            princ: *mut c_void,
            key: *const c_char,
            data: *mut KData,
        ) -> c_int;
        fn krb5_cc_close(ctx: *mut c_void, cache: *mut c_void) -> c_int;
    }

    pub fn write_config_only(ccname: &str, client: &str) {
        let cname = CString::new(client).unwrap();
        let ccn = CString::new(ccname).unwrap();
        let key = CString::new("pa_type").unwrap();
        let mut value = *b"2";
        // SAFETY: every handle is made and freed on the one context, and the
        // configuration value outlives the call.
        unsafe {
            let mut ctx: *mut c_void = std::ptr::null_mut();
            assert_eq!(krb5_init_context(&mut ctx), 0);
            let mut princ: *mut c_void = std::ptr::null_mut();
            assert_eq!(krb5_parse_name(ctx, cname.as_ptr(), &mut princ), 0);
            let mut cc: *mut c_void = std::ptr::null_mut();
            assert_eq!(krb5_cc_resolve(ctx, ccn.as_ptr(), &mut cc), 0);
            assert_eq!(krb5_cc_initialize(ctx, cc, princ), 0);
            let mut data = KData {
                magic: 0,
                length: value.len() as c_uint,
                data: value.as_mut_ptr().cast(),
            };
            assert_eq!(krb5_cc_set_config(ctx, cc, princ, key.as_ptr(), &mut data), 0);
            krb5_cc_close(ctx, cc);
            krb5_free_principal(ctx, princ);
            krb5_free_context(ctx);
        }
    }
}

#[test]
fn rotation_keeps_the_previous_version() {
    hermetic("rotation_keeps_the_previous_version", || {
        let dir = tempfile::tempdir().unwrap();
        let kt = Keytab::open(&format!("FILE:{}", dir.path().join("rotated.keytab").display())).unwrap();
        let salt = b"EXAMPLE.TESThostnas1.example.test";
        let principals = ["NAS1$@EXAMPLE.TEST", "host/nas1.example.test@EXAMPLE.TEST"];
        let enctypes = [
            EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96,
            EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96,
        ];
        let salted = |password: &'static str| KeySpec::Salted {
            password,
            salt,
            iterations: None,
        };
        kt.rotate(&principals, &enctypes, 2, salted("two")).unwrap();
        kt.add_entry("other@EXAMPLE.TEST", enctypes[0], 1, KeySpec::Password("x"))
            .unwrap();
        kt.rotate(&principals, &enctypes, 3, salted("three")).unwrap();
        kt.rotate(&principals, &enctypes, 4, salted("four")).unwrap();
        kt.rotate(&principals, &enctypes, 4, salted("four again"))
            .unwrap();
        let mut held: Vec<(String, u32, i32, Vec<u8>)> = kt
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let name = format!(
                    "{}@{}",
                    entry.principal.components.join("/"),
                    entry.principal.realm
                );
                (name, entry.vno, entry.key.enctype, entry.key.contents.clone())
            })
            .collect();
        held.sort();
        let key = |enctype: EncType, password: &str| {
            string_to_key(enctype, password, salt, None)
                .unwrap()
                .contents
                .clone()
        };
        let mut expected = vec![(
            "other@EXAMPLE.TEST".to_owned(),
            1,
            enctypes[0].raw(),
            held.iter()
                .find(|row| row.0 == "other@EXAMPLE.TEST")
                .unwrap()
                .3
                .clone(),
        )];
        for principal in principals {
            for (vno, password) in [(3, "three"), (4, "four again")] {
                for enctype in enctypes {
                    expected.push((principal.to_owned(), vno, enctype.raw(), key(enctype, password)));
                }
            }
        }
        expected.sort();
        assert_eq!(held, expected);
    });
}
