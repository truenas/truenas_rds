// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! Checks on names before they go into a DN, a filter or a principal. A
//! name that passes holds none of the characters those formats escape.

use crate::error::{Error, Result};

fn invalid(why: String) -> Error {
    Error::Invalid(why)
}

/// `name` in the form IPA keeps a host's name, which is lower case and has
/// no trailing dot. The name must have at least two labels of letters,
/// digits and hyphens. No label may begin or end with a hyphen.
pub fn host(name: &str) -> Result<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let good = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    match good {
        true => Ok(name),
        false => Err(invalid(format!("{name:?} is not a fully qualified host name"))),
    }
}

/// A realm must consist of upper-case letters, digits, dots and hyphens.
pub fn realm(realm: &str) -> Result<()> {
    let good = !realm.is_empty()
        && realm
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    match good {
        true => Ok(()),
        false => Err(invalid(format!("{realm:?} is not a realm"))),
    }
}

fn service(kind: &str) -> Result<()> {
    let good = !kind.is_empty()
        && kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    match good {
        true => Ok(()),
        false => Err(invalid(format!("{kind:?} is not a service"))),
    }
}

/// The service of a new service entry. `host` is refused because the host
/// entry holds that principal.
pub fn new_service(kind: &str) -> Result<()> {
    service(kind)?;
    match kind {
        "host" => Err(invalid("the host principal is the host entry's".into())),
        _ => Ok(()),
    }
}

/// `principal`, written `<service>/<host>` with or without `@<realm>`, in
/// the form IPA keeps it, with the host in lower case and `realm` appended.
/// A principal of another realm is refused.
pub fn principal(principal: &str, realm: &str) -> Result<String> {
    let (name, named) = match principal.rsplit_once('@') {
        Some((name, named)) => (name, Some(named)),
        None => (principal, None),
    };
    if named.is_some_and(|named| named != realm) {
        return Err(invalid(format!("{principal:?} is not of {realm}")));
    }
    let (kind, host_name) = name
        .split_once('/')
        .ok_or_else(|| invalid(format!("{principal:?} is not a host's or a service's")))?;
    service(kind)?;
    let host_name = host(host_name)?;
    Ok(format!("{kind}/{host_name}@{realm}"))
}

/// A NetBIOS name for a host's SMB account in upper case. It must have one
/// to fifteen letters, digits, hyphens, underscores and dots, and must not
/// be all digits.
pub fn netbios(name: &str) -> Result<String> {
    let name = name.to_ascii_uppercase();
    let good = (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.')
        && !name.bytes().all(|b| b.is_ascii_digit());
    match good {
        true => Ok(name),
        false => Err(invalid(format!("{name:?} is not a NetBIOS name"))),
    }
}
