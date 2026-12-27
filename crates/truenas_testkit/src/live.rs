// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! What the live suites share, which run against real domains.

use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};
use openssl::x509::{X509Builder, X509NameBuilder};
use std::sync::OnceLock;

/// The tag of this run, eight decimal digits from OpenSSL's generator that the process makes once. A suite
/// names what it writes to a server with its prefix and the tag, so that runs at once against one server name
/// nothing alike, even where their processes have the same id. A computer's name of a prefix of four
/// characters, the tag and two characters more stays within the 15 characters of a NetBIOS name.
pub fn run_tag() -> &'static str {
    static TAG: OnceLock<String> = OnceLock::new();
    TAG.get_or_init(|| {
        let mut bytes = [0; 8];
        openssl::rand::rand_bytes(&mut bytes).expect("random bytes");
        format!("{:08}", u64::from_le_bytes(bytes) % 100_000_000)
    })
}

/// The variable that bounds how many seconds a live suite waits for a build or a refresh of the cache and for
/// an answer of winbindd, 120 unless set.
pub const BUILD_LIMIT: &str = "TRUENAS_DS_BUILD_LIMIT";

/// How long a live suite waits for a build or a refresh of the cache and for an answer of winbindd, from
/// [`BUILD_LIMIT`].
pub fn build_limit() -> std::time::Duration {
    let secs = match std::env::var(BUILD_LIMIT) {
        Ok(secs) => secs
            .parse()
            .unwrap_or_else(|_| panic!("{BUILD_LIMIT} is no number")),
        Err(_) => 120,
    };
    std::time::Duration::from_secs(secs)
}

/// The variable that bounds how many entries of a domain a live suite holds to a daemon, 5000 unless set,
/// with `0` for every entry.
pub const COMPARE_LIMIT: &str = "TRUENAS_DS_COMPARE_LIMIT";

/// The entries that a live suite holds to a daemon, as [`sample`] takes them under the limit of
/// [`COMPARE_LIMIT`] and with every entry whose name holds this run's tag.
pub fn compared<T>(entries: &[T], name: impl Fn(&T) -> &str) -> Vec<&T> {
    sample(entries, compare_limit(), |entry| name(entry).contains(run_tag()))
}

/// The `verify` of `[cache]` that has a build check as many users of a domain against its daemon as
/// [`compared`] takes entries, which is every user where [`COMPARE_LIMIT`] is 0.
pub fn verify_count() -> u32 {
    match compare_limit() {
        0 => u32::MAX,
        limit => u32::try_from(limit).unwrap_or(u32::MAX),
    }
}

fn compare_limit() -> usize {
    match std::env::var(COMPARE_LIMIT) {
        Ok(limit) => limit
            .parse()
            .unwrap_or_else(|_| panic!("{COMPARE_LIMIT} is no number")),
        Err(_) => 5000,
    }
}

/// All of `entries` where they are at most `limit` or `limit` is 0, and otherwise those that `ours` picks and
/// the rest at even steps, about `limit` of them.
pub fn sample<T>(entries: &[T], limit: usize, ours: impl Fn(&T) -> bool) -> Vec<&T> {
    if limit == 0 || entries.len() <= limit {
        return entries.iter().collect();
    }
    let step = entries.len().div_ceil(limit);
    entries
        .iter()
        .enumerate()
        .filter(|(at, entry)| at % step == 0 || ours(entry))
        .map(|(_, entry)| entry)
        .collect()
}

/// Whether `name` is `prefix` and then digits alone, which is the form of the names that a run gives with its
/// [`run_tag`] and that a sweep of an earlier run's leftovers may take.
pub fn is_run(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|run| !run.is_empty() && run.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The UTC time of `secs` seconds past the epoch as the fourteen digits `YYYYMMDDHHMMSS` that a
/// GeneralizedTime of RFC 4517 §3.3.13 begins with.
pub fn generalized_time(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rest = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// `count` random bytes from OpenSSL's generator, as lower-case hexadecimal.
pub fn random_hex(count: usize) -> String {
    let mut bytes = vec![0; count];
    openssl::rand::rand_bytes(&mut bytes).expect("random bytes");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A self-signed certificate of a new P-256 key for client authentication, whose subject is the common name
/// `name`, as DER. It is valid from now for a day.
pub fn client_certificate(name: &str) -> Vec<u8> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256");
    let key = PKey::from_ec_key(EcKey::generate(&group).expect("a key")).expect("a key");
    let mut subject = X509NameBuilder::new().expect("a name");
    subject.append_entry_by_text("CN", name).expect("a common name");
    let subject = subject.build();
    let mut builder = X509Builder::new().expect("a certificate");
    builder.set_version(2).expect("version 3");
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(7).expect("a serial")).expect("a serial");
    builder.set_serial_number(&serial).expect("a serial");
    builder.set_issuer_name(&subject).expect("an issuer");
    builder.set_subject_name(&subject).expect("a subject");
    builder.set_pubkey(&key).expect("a public key");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("a time"))
        .expect("a start");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("a time"))
        .expect("an end");
    let usage = KeyUsage::new().digital_signature().build().expect("a key usage");
    builder.append_extension(usage).expect("a key usage");
    let extended = ExtendedKeyUsage::new()
        .client_auth()
        .build()
        .expect("an extended key usage");
    builder.append_extension(extended).expect("an extended key usage");
    builder.sign(&key, MessageDigest::sha256()).expect("a signature");
    builder.build().to_der().expect("DER")
}

#[cfg(test)]
mod tests {
    use super::sample;

    #[test]
    fn a_sample_keeps_the_runs_own_and_even_steps() {
        let entries: Vec<u32> = (0..10).collect();
        assert_eq!(sample(&entries, 0, |_| false).len(), 10);
        assert_eq!(sample(&entries, 10, |_| false).len(), 10);
        assert_eq!(sample(&entries, 4, |entry| *entry == 7), [&0, &3, &6, &7, &9]);
    }
}
