// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
#![allow(unsafe_code)]

use std::ffi::{CStr, CString};
use std::mem::MaybeUninit;
use std::os::raw::{c_char, c_uint};

use truenas_pac::Signed;

use crate::error::{Error, Result, RoutineError, check};
use crate::ffi;
use crate::name::{AttributeValue, Name};
use crate::util::cstring;

#[derive(Clone, Debug)]
pub(crate) enum Keytab {
    Default,
    Named(CString),
}

pub(crate) fn verified(
    context: ffi::gss_ctx_id_t,
    source: &Name,
    keytab: &Keytab,
) -> Result<Option<Vec<u8>>> {
    let Some(pac) = source.pac_attribute()? else {
        return Ok(None);
    };
    let mut authtime: ffi::krb5_timestamp = 0;
    let mut minor: ffi::OM_uint32 = 0;
    // SAFETY: the context is a live handle that the caller holds, and `authtime` is an out-parameter.
    let major = unsafe { ffi::gsskrb5_extract_authtime_from_sec_context(&mut minor, context, &mut authtime) };
    check(major, minor, None)?;
    let client = source.display()?;
    Ok(accepted(&pac, authtime, &client, keytab)?.then_some(pac.value))
}

pub(crate) fn accepted(
    pac: &AttributeValue,
    authtime: ffi::krb5_timestamp,
    client: &str,
    keytab: &Keytab,
) -> Result<bool> {
    Ok(pac.authenticated && pac.complete && verifies(&pac.value, authtime, client, keytab)?)
}

pub(crate) fn verifies(
    pac: &[u8],
    authtime: ffi::krb5_timestamp,
    client: &str,
    keytab: &Keytab,
) -> Result<bool> {
    let krb5 = Krb5::new()?;
    let Some(client) = krb5.principal(client)?.name()? else {
        return Ok(false);
    };
    let Ok(signed) = Signed::check(pac, &client, authtime.cast_unsigned()) else {
        return Ok(false);
    };
    let enctype = signed.signature_type().enctype();
    let table = krb5.keytab(keytab)?;
    let mut cursor: ffi::krb5_kt_cursor = std::ptr::null_mut();
    // SAFETY: the context and the key table are live, and the cursor is an out-parameter that the end call
    // below releases.
    let started = unsafe { ffi::krb5_kt_start_seq_get(krb5.raw, table.raw, &mut cursor) };
    krb5.check(started, "a walk of the key table")?;
    let found = krb5.walk(&table, &mut cursor, |key| {
        key.enctype == enctype && krb5.verifies(key, &signed)
    });
    // SAFETY: the cursor came from the start call above and is released once.
    unsafe { ffi::krb5_kt_end_seq_get(krb5.raw, table.raw, &mut cursor) };
    found
}

pub(crate) struct Krb5 {
    raw: ffi::krb5_context,
}

impl Krb5 {
    pub(crate) fn new() -> Result<Krb5> {
        let mut raw: ffi::krb5_context = std::ptr::null_mut();
        // SAFETY: `raw` is the out-parameter for a fresh context, which `Drop` frees.
        let code = unsafe { ffi::krb5_init_context(&mut raw) };
        if code != 0 {
            return Err(failure("a Kerberos context", code));
        }
        Ok(Krb5 { raw })
    }

    fn check(&self, code: ffi::krb5_error_code, what: &str) -> Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(failure(what, code))
        }
    }

    pub(crate) fn host_realm(&self, host: &str) -> Result<String> {
        let host = cstring(host, "a host")?;
        let mut realms: *mut *mut c_char = std::ptr::null_mut();
        // SAFETY: the host is NUL-terminated and lives through the call, and the list is an out-parameter
        // that is freed below with the paired call.
        let code = unsafe { ffi::krb5_get_host_realm(self.raw, host.as_ptr(), &mut realms) };
        self.check(code, "the realm of a host")?;
        // SAFETY: on success the list is non-null and NULL-terminated, and its first entry is a
        // NUL-terminated string that lives until the free below.
        let realm = unsafe {
            let first = *realms;
            if first.is_null() {
                String::new()
            } else {
                CStr::from_ptr(first).to_string_lossy().into_owned()
            }
        };
        // SAFETY: the list came from `krb5_get_host_realm` on this context and is freed once.
        unsafe { ffi::krb5_free_host_realm(self.raw, realms) };
        Ok(realm)
    }

    pub(crate) fn qualified(&self, host: &str) -> Result<String> {
        if host.contains(['.', ':']) {
            return Ok(host.to_owned());
        }
        let domain = match self.libdefault(c"qualify_shortname")? {
            Some(domain) => domain,
            None => primary_domain().unwrap_or_default(),
        };
        Ok(if domain.is_empty() {
            host.to_owned()
        } else {
            format!("{host}.{domain}").to_ascii_lowercase()
        })
    }

    fn libdefault(&self, relation: &CStr) -> Result<Option<String>> {
        let mut profile: ffi::profile_t = std::ptr::null_mut();
        // SAFETY: the context is live, and the profile is an out-parameter that is released below.
        let code = unsafe { ffi::krb5_get_profile(self.raw, &mut profile) };
        self.check(code, "the configuration")?;
        let mut value: *mut c_char = std::ptr::null_mut();
        // SAFETY: the profile is live, the names are NUL-terminated with the third and the default absent,
        // and the value is an out-parameter that is released below.
        let code = unsafe {
            ffi::profile_get_string(
                profile,
                c"libdefaults".as_ptr(),
                relation.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                &mut value,
            )
        };
        // SAFETY: the value is null or a NUL-terminated string that the library allocated, which is copied
        // before it is released, and the profile came from `krb5_get_profile` and is released once.
        let found = unsafe {
            let found = (!value.is_null()).then(|| CStr::from_ptr(value).to_string_lossy().into_owned());
            ffi::profile_release_string(value);
            ffi::profile_release(profile);
            found
        };
        if code != 0 {
            return Err(failure("the configuration", code as ffi::krb5_error_code));
        }
        Ok(found)
    }

    fn principal(&self, name: &str) -> Result<Principal<'_>> {
        let name = cstring(name, "a principal")?;
        let mut raw: ffi::krb5_principal = std::ptr::null_mut();
        // SAFETY: the name is NUL-terminated and lives through the call, and the principal is an
        // out-parameter that `Principal` frees.
        let code = unsafe { ffi::krb5_parse_name(self.raw, name.as_ptr(), &mut raw) };
        self.check(code, "the client's principal")?;
        Ok(Principal { krb5: self, raw })
    }

    fn keytab(&self, keytab: &Keytab) -> Result<Table<'_>> {
        let mut raw: ffi::krb5_keytab = std::ptr::null_mut();
        let code = match keytab {
            // SAFETY: the context is live, and the key table is an out-parameter that `Table` closes.
            Keytab::Default => unsafe { ffi::krb5_kt_default(self.raw, &mut raw) },
            // SAFETY: the context is live, the name is NUL-terminated and lives through the call, and the key
            // table is an out-parameter that `Table` closes.
            Keytab::Named(name) => unsafe { ffi::krb5_kt_resolve(self.raw, name.as_ptr(), &mut raw) },
        };
        self.check(code, "the key table")?;
        Ok(Table { krb5: self, raw })
    }

    fn walk(
        &self,
        table: &Table<'_>,
        cursor: &mut ffi::krb5_kt_cursor,
        mut each: impl FnMut(&ffi::krb5_keyblock) -> bool,
    ) -> Result<bool> {
        loop {
            let mut entry = MaybeUninit::<ffi::krb5_keytab_entry>::zeroed();
            // SAFETY: the key table and the cursor are live, and the entry is an out-parameter whose contents
            // are freed below.
            let code = unsafe { ffi::krb5_kt_next_entry(self.raw, table.raw, entry.as_mut_ptr(), cursor) };
            if code == ffi::KRB5_KT_END {
                return Ok(false);
            }
            self.check(code, "an entry of the key table")?;
            // SAFETY: the call above succeeded, so it filled the entry.
            let mut entry = unsafe { entry.assume_init() };
            let verified = each(&entry.key);
            // SAFETY: the entry's contents came from the call above and are freed once.
            unsafe { ffi::krb5_free_keytab_entry_contents(self.raw, &mut entry) };
            if verified {
                return Ok(true);
            }
        }
    }

    fn verifies(&self, key: &ffi::krb5_keyblock, signed: &Signed) -> bool {
        let (covered, signature) = (signed.covered(), signed.signature());
        let (Ok(covered_length), Ok(signature_length)) =
            (c_uint::try_from(covered.len()), c_uint::try_from(signature.len()))
        else {
            return false;
        };
        let data = ffi::krb5_data {
            magic: 0,
            length: covered_length,
            data: covered.as_ptr().cast::<c_char>().cast_mut(),
        };
        let checksum = ffi::krb5_checksum {
            magic: 0,
            checksum_type: signed.signature_type().checksum_type(),
            length: signature_length,
            contents: signature.as_ptr().cast_mut(),
        };
        let mut valid: ffi::krb5_boolean = 0;
        // SAFETY: the context and the key are live, the data and the checksum point into bytes that outlive
        // the call and that the library only reads, and `valid` is an out-parameter.
        let code = unsafe {
            ffi::krb5_c_verify_checksum(
                self.raw,
                key,
                ffi::KRB5_KEYUSAGE_APP_DATA_CKSUM,
                &data,
                &checksum,
                &mut valid,
            )
        };
        code == 0 && valid != 0
    }
}

impl Drop for Krb5 {
    fn drop(&mut self) {
        // SAFETY: the context came from `krb5_init_context` and is freed once, after the handles that borrow
        // it.
        unsafe { ffi::krb5_free_context(self.raw) };
    }
}

struct Principal<'a> {
    krb5: &'a Krb5,
    raw: ffi::krb5_principal,
}

impl Principal<'_> {
    fn name(&self) -> Result<Option<String>> {
        let mut raw: *mut c_char = std::ptr::null_mut();
        // SAFETY: the context and the principal are live, and the name is an out-parameter that is freed
        // below.
        let code = unsafe {
            ffi::krb5_unparse_name_flags(
                self.krb5.raw,
                self.raw,
                ffi::KRB5_PRINCIPAL_UNPARSE_NO_REALM | ffi::KRB5_PRINCIPAL_UNPARSE_DISPLAY,
                &mut raw,
            )
        };
        self.krb5.check(code, "the client's name")?;
        // SAFETY: the call above succeeded, so the name is a NUL-terminated string until it is freed below.
        let name = unsafe { CStr::from_ptr(raw) }.to_str().ok().map(str::to_owned);
        // SAFETY: the name came from the call above and is freed once.
        unsafe { ffi::krb5_free_unparsed_name(self.krb5.raw, raw) };
        Ok(name)
    }
}

impl Drop for Principal<'_> {
    fn drop(&mut self) {
        // SAFETY: the principal came from `krb5_parse_name` on this context and is freed once.
        unsafe { ffi::krb5_free_principal(self.krb5.raw, self.raw) };
    }
}

struct Table<'a> {
    krb5: &'a Krb5,
    raw: ffi::krb5_keytab,
}

impl Drop for Table<'_> {
    fn drop(&mut self) {
        // SAFETY: the key table was opened on this context and is closed once.
        unsafe { ffi::krb5_kt_close(self.krb5.raw, self.raw) };
    }
}

fn failure(what: &str, code: ffi::krb5_error_code) -> Error {
    Error::refused(RoutineError::FAILURE, &format!("{what}: Kerberos error {code}"))
}

fn primary_domain() -> Option<String> {
    let mut state = MaybeUninit::<ffi::res_state>::zeroed();
    // SAFETY: a zeroed state at least as large as the resolver's, which a success makes the resolver's to
    // release.
    if unsafe { ffi::res_ninit(state.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above filled the search list, whose first entry is null or a NUL-terminated
    // string that lives until the state is released, after the copy.
    unsafe {
        let first = (*state.as_ptr()).dnsrch[0];
        let domain = (!first.is_null()).then(|| CStr::from_ptr(first).to_string_lossy().into_owned());
        ffi::res_nclose(state.as_mut_ptr());
        domain
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::os::raw::c_uint;
    use std::path::Path;

    use super::{Keytab, Krb5, accepted, verifies};
    use crate::ffi;
    use crate::name::AttributeValue;

    enum PacStruct {}

    unsafe extern "C" {
        fn krb5_kt_add_entry(
            context: ffi::krb5_context,
            keytab: ffi::krb5_keytab,
            entry: *mut ffi::krb5_keytab_entry,
        ) -> ffi::krb5_error_code;
        fn krb5_pac_init(context: ffi::krb5_context, pac: *mut *mut PacStruct) -> ffi::krb5_error_code;
        fn krb5_pac_sign(
            context: ffi::krb5_context,
            pac: *mut PacStruct,
            authtime: ffi::krb5_timestamp,
            principal: ffi::krb5_principal,
            server: *const ffi::krb5_keyblock,
            privsvr: *const ffi::krb5_keyblock,
            data: *mut ffi::krb5_data,
        ) -> ffi::krb5_error_code;
        fn krb5_pac_free(context: ffi::krb5_context, pac: *mut PacStruct);
        fn krb5_free_data_contents(context: ffi::krb5_context, data: *mut ffi::krb5_data);
    }

    // RFC 4757 section 5, RFC 3962 section 7, RFC 8009 section 7 and RFC 6803 section 9.
    const RC4_HMAC: i32 = 23;
    const AES128_CTS_HMAC_SHA1_96: i32 = 17;
    const AES256_CTS_HMAC_SHA1_96: i32 = 18;
    const AES128_CTS_HMAC_SHA256_128: i32 = 19;
    const AES256_CTS_HMAC_SHA384_192: i32 = 20;
    const CAMELLIA128_CTS_CMAC: i32 = 25;
    const CAMELLIA256_CTS_CMAC: i32 = 26;
    const AUTHTIME: ffi::krb5_timestamp = 1_800_000_000;
    const CLIENT: &str = "user@EXAMPLE.TEST";
    const SERVICE: &str = "HTTP/nas.example.test@EXAMPLE.TEST";
    const SERVER_CHECKSUM: u32 = 6;

    struct Context(ffi::krb5_context);

    impl Context {
        fn new() -> Context {
            let mut raw = std::ptr::null_mut();
            // SAFETY: `raw` is the out-parameter for a fresh context, which `Drop` frees.
            assert_eq!(unsafe { ffi::krb5_init_context(&mut raw) }, 0);
            Context(raw)
        }

        fn principal(&self, name: &str) -> ffi::krb5_principal {
            let name = CString::new(name).unwrap();
            let mut raw = std::ptr::null_mut();
            // SAFETY: the name is NUL-terminated and lives through the call, and the caller frees the
            // principal.
            assert_eq!(
                unsafe { ffi::krb5_parse_name(self.0, name.as_ptr(), &mut raw) },
                0
            );
            raw
        }

        fn signed(&self, client: &str, server: &ffi::krb5_keyblock) -> Vec<u8> {
            let mut kdc = [0x33; 32];
            self.signed_by(client, server, &key(AES256_CTS_HMAC_SHA1_96, &mut kdc))
        }

        fn signed_by(
            &self,
            client: &str,
            server: &ffi::krb5_keyblock,
            privsvr: &ffi::krb5_keyblock,
        ) -> Vec<u8> {
            let principal = self.principal(client);
            let mut pac = std::ptr::null_mut();
            // SAFETY: the PAC is an out-parameter that is freed below.
            assert_eq!(unsafe { krb5_pac_init(self.0, &mut pac) }, 0);
            let mut data = ffi::krb5_data {
                magic: 0,
                length: 0,
                data: std::ptr::null_mut(),
            };
            // SAFETY: the PAC, the principal and both keys are live through the call, and the data is an
            // out-parameter whose contents are freed below.
            let signed =
                unsafe { krb5_pac_sign(self.0, pac, AUTHTIME, principal, server, privsvr, &mut data) };
            assert_eq!(signed, 0);
            // SAFETY: the call above filled the data with `length` bytes.
            let bytes =
                unsafe { std::slice::from_raw_parts(data.data.cast::<u8>(), data.length as usize) }.to_vec();
            // SAFETY: each of these came from the calls above and is freed once.
            unsafe {
                krb5_free_data_contents(self.0, &mut data);
                krb5_pac_free(self.0, pac);
                ffi::krb5_free_principal(self.0, principal);
            }
            bytes
        }

        fn keytab(&self, path: &Path, keys: &[&ffi::krb5_keyblock]) -> Keytab {
            let name = CString::new(format!("FILE:{}", path.display())).unwrap();
            let mut keytab = std::ptr::null_mut();
            // SAFETY: the name is NUL-terminated and lives through the call, and the key table is closed
            // below.
            assert_eq!(
                unsafe { ffi::krb5_kt_resolve(self.0, name.as_ptr(), &mut keytab) },
                0
            );
            let principal = self.principal(SERVICE);
            for (vno, key) in (1..).zip(keys) {
                let mut entry = ffi::krb5_keytab_entry {
                    magic: 0,
                    principal,
                    timestamp: 0,
                    vno,
                    key: ffi::krb5_keyblock {
                        magic: 0,
                        enctype: key.enctype,
                        length: key.length,
                        contents: key.contents,
                    },
                };
                // SAFETY: the entry borrows the principal and the key, which the call copies into the table.
                assert_eq!(unsafe { krb5_kt_add_entry(self.0, keytab, &mut entry) }, 0);
            }
            // SAFETY: each of these came from the calls above and is released once.
            unsafe {
                ffi::krb5_kt_close(self.0, keytab);
                ffi::krb5_free_principal(self.0, principal);
            }
            Keytab::Named(name)
        }
    }

    impl Drop for Context {
        fn drop(&mut self) {
            // SAFETY: the context came from `krb5_init_context` and is freed once.
            unsafe { ffi::krb5_free_context(self.0) };
        }
    }

    fn key(enctype: i32, bytes: &mut [u8]) -> ffi::krb5_keyblock {
        ffi::krb5_keyblock {
            magic: 0,
            enctype,
            length: bytes.len() as c_uint,
            contents: bytes.as_mut_ptr(),
        }
    }

    /// [MS-PAC] 2.3 and 2.4, the offset of the signature of the server checksum, whose
    /// PAC_SIGNATURE_DATA starts with the four bytes of its SignatureType, 2.8.
    fn server_signature_at(pac: &[u8]) -> usize {
        let u32_at = |at: usize| u32::from_le_bytes(pac[at..at + 4].try_into().unwrap());
        let buffers = u32_at(0) as usize;
        (0..buffers)
            .map(|at| 8 + 16 * at)
            .find(|&info| u32_at(info) == SERVER_CHECKSUM)
            .map(|info| u64::from_le_bytes(pac[info + 8..info + 16].try_into().unwrap()) as usize + 4)
            .unwrap()
    }

    /// [MS-PAC] 2.8.4 and 2.7, a PAC that verifies only under the key that signed it and only for the
    /// client and the time of authentication that it names.
    #[test]
    fn a_pac_verifies_under_a_key_of_the_key_table_alone() {
        let context = Context::new();
        let dir = tempfile::tempdir().unwrap();
        let (mut signing, mut unrelated) = ([0x11; 32], [0x22; 32]);
        let signer = key(AES256_CTS_HMAC_SHA1_96, &mut signing);
        let other = key(AES256_CTS_HMAC_SHA1_96, &mut unrelated);
        let pac = context.signed(CLIENT, &signer);
        let holding = context.keytab(&dir.path().join("holding"), &[&other, &signer]);
        let lacking = context.keytab(&dir.path().join("lacking"), &[&other]);
        assert!(verifies(&pac, AUTHTIME, CLIENT, &holding).unwrap());
        assert!(!verifies(&pac, AUTHTIME, CLIENT, &lacking).unwrap());
        assert!(!verifies(&pac, AUTHTIME + 1, CLIENT, &holding).unwrap());
        assert!(!verifies(&pac, AUTHTIME, "other@EXAMPLE.TEST", &holding).unwrap());
        let mut forged = pac.clone();
        forged[server_signature_at(&pac)] ^= 1;
        assert!(!verifies(&forged, AUTHTIME, CLIENT, &holding).unwrap());
    }

    /// [MS-PAC] 2.8 and 2.8.4, a signature of each type that verifies under a key of its own enctype and
    /// not under the same bytes as a key of another enctype.
    #[test]
    fn a_signature_verifies_under_a_key_of_its_own_enctype_alone() {
        let context = Context::new();
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            (RC4_HMAC, AES128_CTS_HMAC_SHA1_96, 16),
            (AES128_CTS_HMAC_SHA1_96, AES128_CTS_HMAC_SHA256_128, 16),
            (AES256_CTS_HMAC_SHA1_96, AES256_CTS_HMAC_SHA384_192, 32),
            (AES128_CTS_HMAC_SHA256_128, RC4_HMAC, 16),
            (AES256_CTS_HMAC_SHA384_192, AES256_CTS_HMAC_SHA1_96, 32),
            (CAMELLIA128_CTS_CMAC, AES128_CTS_HMAC_SHA1_96, 16),
            (CAMELLIA256_CTS_CMAC, AES256_CTS_HMAC_SHA1_96, 32),
        ];
        for (enctype, other, length) in cases {
            let (mut signing, mut same) = (vec![0x44; length], vec![0x44; length]);
            let signer = key(enctype, &mut signing);
            let pac = context.signed(CLIENT, &signer);
            let mismatched = key(other, &mut same);
            let own = context.keytab(&dir.path().join(format!("own-{enctype}")), &[&signer]);
            let another = context.keytab(&dir.path().join(format!("another-{enctype}")), &[&mismatched]);
            assert!(verifies(&pac, AUTHTIME, CLIENT, &own).unwrap(), "{enctype}");
            assert!(
                !verifies(&pac, AUTHTIME, CLIENT, &another).unwrap(),
                "{enctype} as {other}"
            );
        }
    }

    /// [MS-PAC] 2.8.5, a KDC signature under the KDC's own key, of cmac-camellia256 of RFC 6803 section 9,
    /// which does not change what the server signature verifies under.
    #[test]
    fn a_kdc_signature_of_another_type_leaves_the_server_signature_alone() {
        let context = Context::new();
        let dir = tempfile::tempdir().unwrap();
        let (mut signing, mut kdc) = ([0x66; 32], [0x77; 32]);
        let signer = key(AES256_CTS_HMAC_SHA1_96, &mut signing);
        let pac = context.signed_by(CLIENT, &signer, &key(CAMELLIA256_CTS_CMAC, &mut kdc));
        let table = context.keytab(&dir.path().join("camellia-kdc"), &[&signer]);
        assert!(verifies(&pac, AUTHTIME, CLIENT, &table).unwrap());
    }

    /// RFC 6680 §7.5 and [MS-PAC] 2.8.4, a PAC that only the library or only the crate accepts is refused.
    /// The library's mark is that it authenticated the whole attribute.
    #[test]
    fn the_library_and_the_crate_must_both_accept_a_pac() {
        let context = Context::new();
        let dir = tempfile::tempdir().unwrap();
        let mut signing = [0x88; 32];
        let signer = key(AES256_CTS_HMAC_SHA1_96, &mut signing);
        let pac = context.signed(CLIENT, &signer);
        let table = context.keytab(&dir.path().join("both"), &[&signer]);
        let marked = |value: &[u8], authenticated: bool, complete: bool| AttributeValue {
            value: value.to_vec(),
            authenticated,
            complete,
        };
        assert!(accepted(&marked(&pac, true, true), AUTHTIME, CLIENT, &table).unwrap());
        assert!(!accepted(&marked(&pac, false, true), AUTHTIME, CLIENT, &table).unwrap());
        assert!(!accepted(&marked(&pac, true, false), AUTHTIME, CLIENT, &table).unwrap());
        let mut forged = pac.clone();
        forged[server_signature_at(&pac)] ^= 1;
        assert!(!accepted(&marked(&forged, true, true), AUTHTIME, CLIENT, &table).unwrap());
    }

    /// [MS-KILE] 3.3.5.6.4.2, the client information names the ticket's client without its realm, and RFC
    /// 1964 section 2.1.1, a backslash in a name's string form escapes the `@` that would end a component and
    /// a backslash itself.
    #[test]
    fn the_client_is_its_name_without_its_realm_or_escapes() {
        let krb5 = Krb5::new().unwrap();
        let name = |text: &str| krb5.principal(text).unwrap().name().unwrap();
        assert_eq!(name("user@EXAMPLE.TEST").as_deref(), Some("user"));
        assert_eq!(
            name("host/nas.example.test@EXAMPLE.TEST").as_deref(),
            Some("host/nas.example.test")
        );
        assert_eq!(
            name("alice\\@corp.example@EXAMPLE.TEST").as_deref(),
            Some("alice@corp.example")
        );
        assert_eq!(name("a\\\\b@EXAMPLE.TEST").as_deref(), Some("a\\b"));

        let context = Context::new();
        let dir = tempfile::tempdir().unwrap();
        let mut signing = [0x55; 32];
        let signer = key(AES256_CTS_HMAC_SHA1_96, &mut signing);
        let host = "host/nas.example.test@EXAMPLE.TEST";
        let pac = context.signed(host, &signer);
        let table = context.keytab(&dir.path().join("host"), &[&signer]);
        assert!(verifies(&pac, AUTHTIME, host, &table).unwrap());
    }
}
