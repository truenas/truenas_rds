// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Names that go into a query, an SRV name or a URI with nothing to escape.

/// Whether `label` is one label of 1 to 63 letters, digits, hyphens and underscores, RFC 1035 §2.3.4 and RFC
/// 2782.
pub fn is_plain_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Whether `name` has at most 253 characters and each of its labels is [plain](is_plain_label), RFC 1035
/// §2.3.4. A trailing dot is refused.
pub fn is_plain_name(name: &str) -> bool {
    name.len() <= 253 && name.split('.').all(is_plain_label)
}

/// Whether `name` is `domain` or a name under it, which ends with a dot and `domain` as RFC 1034 §3.1 has it.
/// Letters compare whatever their case, as RFC 1035 §2.3.3 has names compare.
pub fn is_in_domain(name: &str, domain: &str) -> bool {
    let (name, domain) = (name.as_bytes(), domain.as_bytes());
    name.eq_ignore_ascii_case(domain)
        || (name.len() > domain.len()
            && name[name.len() - domain.len() - 1] == b'.'
            && name[name.len() - domain.len()..].eq_ignore_ascii_case(domain))
}
