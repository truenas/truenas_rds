// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! RFC 3961 Appendix A.4 and RFC 8009 Appendix A and RFC 3962.

mod raw;

use std::os::unix::fs::FileExt;
use std::process::Command;
use std::time::{Duration, Instant};
use truenas_krb5::{
    Armor, Ccache, EncType, ErrCode, InitOptions, KeySpec, Keytab, PasswordError, Principal, PrincipalType,
    change_password_with, etype_info, kinit_password, kinit_password_with, string_to_key,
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

/// RFC 6806 §5: an enterprise name is one component of the type NT-ENTERPRISE, and its realm follows a
/// second `@`.
#[test]
fn an_enterprise_name_is_one_component() {
    hermetic("an_enterprise_name_is_one_component", || {
        let upn = Principal::parse_enterprise("alice@contoso.example").unwrap();
        assert_eq!(upn.realm, "EXAMPLE.TEST");
        assert_eq!(upn.components, ["alice@contoso.example"]);
        assert_eq!(upn.name_type, 10);
        assert_eq!(upn.unparse().unwrap(), "alice\\@contoso.example@EXAMPLE.TEST");
        let routed = Principal::parse_enterprise("alice@contoso.example@AD.EXAMPLE.TEST").unwrap();
        assert_eq!(routed.realm, "AD.EXAMPLE.TEST");
        assert_eq!(routed.components, ["alice@contoso.example"]);
        let plain = Principal::parse("alice@contoso.example").unwrap();
        assert_eq!(plain.realm, "contoso.example");
        assert_eq!(plain.components, ["alice"]);
    });
}

/// RFC 6806 §5: an enterprise name is asked of its own realm's KDC, and not of a realm named after its
/// suffix.
#[test]
fn an_enterprise_name_is_asked_in_its_realm() {
    hermetic("an_enterprise_name_is_asked_in_its_realm", || {
        let options = InitOptions {
            kdc: Some("127.0.0.1:1".into()),
            enterprise: true,
            ..InitOptions::default()
        };
        let err = kinit_password_with("alice@contoso.example", "pw", Some("MEMORY:x"), &options).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_KDC_UNREACH), "{err}");
        let err = etype_info("alice@contoso.example", &options).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_KDC_UNREACH), "{err}");
        let err = change_password_with("alice@contoso.example", "pw", "new", &options).unwrap_err();
        assert!(
            matches!(&err, PasswordError::Krb5(err) if err.kind() == Some(ErrCode::KRB5_KDC_UNREACH)),
            "{err}"
        );
    });
}

/// RFC 6113 §5.4.1.1: armour that must be had is read before the KDC is asked, and armour that may be had
/// is not.
#[test]
fn armour_from_a_cache_that_is_not_there() {
    hermetic("armour_from_a_cache_that_is_not_there", || {
        let missing = "FILE:/nonexistent/truenas_krb5.armour".to_string();
        let demanded = InitOptions {
            armor: Some(Armor::Demand(missing.clone())),
            ..InitOptions::default()
        };
        let err = kinit_password_with("user", "pw", Some("MEMORY:x"), &demanded).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_FCC_NOFILE), "{err}");
        let err = etype_info("user", &demanded).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_FCC_NOFILE), "{err}");
        let err = change_password_with("user", "pw", "new", &demanded).unwrap_err();
        assert!(
            matches!(&err, PasswordError::Krb5(err) if err.kind() == Some(ErrCode::KRB5_FCC_NOFILE)),
            "{err}"
        );
        let tried = InitOptions {
            armor: Some(Armor::Try(missing)),
            ..InitOptions::default()
        };
        let err = kinit_password_with("user", "pw", Some("MEMORY:x"), &tried).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_REALM_UNKNOWN), "{err}");
    });
}

/// `kinit_keytab`, whose failure destroys a `MEMORY` cache that held no principal and keeps one that did, and
/// keeps a cache of any other type.
#[test]
fn a_failed_acquisition_leaves_no_memory_cache() {
    hermetic("a_failed_acquisition_leaves_no_memory_cache", || {
        raw::write_config_only("MEMORY:held", "user@EXAMPLE.TEST");
        let err = kinit_password("user", "pw", Some("MEMORY:held")).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_REALM_UNKNOWN), "{err}");
        let held = Ccache::open("MEMORY:held").unwrap().principal().unwrap();
        assert_eq!(held.components, ["user"]);
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        let err = kinit_password("user", "pw", Some(&format!("FILE:{}", empty.display()))).unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_REALM_UNKNOWN), "{err}");
        assert!(empty.exists(), "a file cache went with a failed call");
        if truenas_testkit::under_memcheck() {
            truenas_testkit::ignored!(
                "memory_caches",
                "memcheck replaces the allocator whose figures the step reads"
            );
            return;
        }
        let refuse = |round: usize| {
            for at in 0..1000 {
                let name = format!("MEMORY:refused-{round}-{at}");
                let err = kinit_password("user", "pw", Some(&name)).unwrap_err();
                assert_eq!(err.kind(), Some(ErrCode::KRB5_REALM_UNKNOWN), "{err}");
            }
        };
        refuse(0);
        let before = raw::heap_in_use();
        refuse(1);
        let grown = raw::heap_in_use().saturating_sub(before);
        assert!(grown < 64 * 1024, "{grown} bytes held after a thousand refusals");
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
            for options in [
                InitOptions {
                    lifetime: Some(lifetime),
                    ..InitOptions::default()
                },
                InitOptions {
                    renewable: Some(lifetime),
                    ..InitOptions::default()
                },
            ] {
                let err = kinit_password_with("user", "pw", Some("MEMORY:x"), &options).unwrap_err();
                assert_eq!(err.code(), libc::EINVAL, "{lifetime:?}: {err}");
            }
        }
    });
}

/// [MS-KKDCP] 2.1.
#[test]
fn kdcs_the_library_cannot_take() {
    hermetic("kdcs_the_library_cannot_take", || {
        let ca = Some(std::path::PathBuf::from("/etc/ssl/certs/ca.pem"));
        for (kdc, proxy_ca) in [
            (Some("https://127.0.0.1:1/Kdc Proxy"), None),
            (Some("https:///KdcProxy"), None),
            (Some("http://127.0.0.1:1/KdcProxy"), None),
            (Some("127.0.0.1:88"), ca.clone()),
            (None, ca.clone()),
            (
                Some("https://127.0.0.1:1/KdcProxy"),
                Some("relative/ca.pem".into()),
            ),
            (
                Some("https://127.0.0.1:1/KdcProxy"),
                Some("/etc/ssl/a\nb.pem".into()),
            ),
        ] {
            let options = InitOptions {
                kdc: kdc.map(str::to_owned),
                proxy_ca,
                ..InitOptions::default()
            };
            let err = kinit_password_with("user@EXAMPLE.TEST", "pw", Some("MEMORY:x"), &options).unwrap_err();
            assert_eq!(err.code(), libc::EINVAL, "{kdc:?}: {err}");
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

/// `Keytab::rotate`, which derives every key before it removes an entry, so a key that the library refuses
/// leaves the table as it was. RC4 takes no iteration count, RFC 4757 §3.
#[test]
fn a_refused_key_leaves_the_table_as_it_was() {
    hermetic("a_refused_key_leaves_the_table_as_it_was", || {
        let principal = "host/nas.example.test@EXAMPLE.TEST";
        let aes256 = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
        let aes128 = EncType::ENCTYPE_AES128_CTS_HMAC_SHA1_96;
        let kt = Keytab::from_bytes(&[]).unwrap();
        kt.add_entry(principal, aes256, 1, KeySpec::Key(&[0x11; 32]))
            .unwrap();
        kt.add_entry(principal, aes256, 2, KeySpec::Key(&[0x22; 32]))
            .unwrap();
        kt.add_entry(principal, aes128, 2, KeySpec::Key(&[0x33; 16]))
            .unwrap();
        let spec = KeySpec::Salted {
            password: "a new password",
            salt: b"EXAMPLE.TESThostnas.example.test",
            iterations: Some(4096),
        };
        let err = kt
            .rotate(&[principal], &[aes256, EncType::ENCTYPE_ARCFOUR_HMAC], 2, spec)
            .unwrap_err();
        assert_eq!(err.kind(), Some(ErrCode::KRB5_ERR_BAD_S2K_PARAMS), "{err}");
        let held: Vec<(u32, i32, Vec<u8>)> = kt
            .entries()
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.vno, entry.key.enctype, entry.key.contents.clone())
            })
            .collect();
        assert_eq!(
            held,
            [
                (1, aes256.raw(), vec![0x11; 32]),
                (2, aes256.raw(), vec![0x22; 32]),
                (2, aes128.raw(), vec![0x33; 16]),
            ]
        );
    });
}

/// `Keytab::rotate`, under which the entry of a principal that is not UTF-8 belongs to another principal and
/// stays.
#[test]
fn a_rotation_passes_over_a_principal_that_is_not_utf8() {
    hermetic("a_rotation_passes_over_a_principal_that_is_not_utf8", || {
        let mut table = vec![
            0x05, 0x02, // file format version
            0x00, 0x00, 0x00, 0x47, // entry size
            0x00, 0x01, // number of components
            0x00, 0x0c, b'E', b'X', b'A', b'M', b'P', b'L', b'E', b'.', b'T', b'E', b'S', b'T', // realm
            0x00, 0x04, b'c', b'a', b'f', 0xe9, // component
            0x00, 0x00, 0x00, 0x01, // name type
            0x00, 0x00, 0x00, 0x00, // timestamp
            0x01, // key version, eight bits
            0x00, 0x12, // enctype
            0x00, 0x20, // key length
        ];
        table.extend([0x44; 32]); // key
        table.extend([0x00, 0x00, 0x00, 0x01]); // key version, 32 bits
        let kt = Keytab::from_bytes(&table).unwrap();
        let principal = "host/nas.example.test@EXAMPLE.TEST";
        let aes256 = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
        kt.rotate(&[principal], &[aes256], 2, KeySpec::Key(&[0x55; 32]))
            .unwrap();
        let held: Vec<_> = kt.entries().unwrap().collect();
        assert_eq!(held.len(), 2, "{held:?}");
        assert_eq!(held[0].as_ref().unwrap_err().code(), libc::EINVAL);
        let rotated = held[1].as_ref().unwrap();
        assert_eq!(rotated.principal.components, ["host", "nas.example.test"]);
        assert_eq!((rotated.vno, &rotated.key.contents[..]), (2, &[0x55; 32][..]));
    });
}

/// `Keytab::from_bytes`, whose table is zeroed before its descriptor closes, since key bytes are scrubbed
/// before they are released.
#[test]
fn a_table_in_memory_is_zeroed_as_it_goes() {
    hermetic("a_table_in_memory_is_zeroed_as_it_goes", || {
        let kt = Keytab::from_bytes(&[]).unwrap();
        let aes256 = EncType::ENCTYPE_AES256_CTS_HMAC_SHA1_96;
        kt.add_entry(
            "host/nas.example.test@EXAMPLE.TEST",
            aes256,
            1,
            KeySpec::Key(&[0x5a; 32]),
        )
        .unwrap();
        let name = kt.name().unwrap();
        let held = std::fs::File::open(name.strip_prefix("FILE:").unwrap()).unwrap();
        let len = usize::try_from(held.metadata().unwrap().len()).unwrap();
        let mut before = vec![0; len];
        held.read_exact_at(&mut before, 0).unwrap();
        assert!(before.windows(32).any(|key| key == [0x5a; 32]), "{before:02x?}");
        drop(kt);
        let mut after = vec![0xff; len];
        held.read_exact_at(&mut after, 0).unwrap();
        assert_eq!(after, vec![0; len]);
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
