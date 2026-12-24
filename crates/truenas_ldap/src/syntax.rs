// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The syntaxes of attribute values, and attributes that carry theirs in their type.
//!
//! A directory's schema gives each attribute a syntax, which says how the attribute's values are written in
//! LDAP. RFC 4517 §3.3 defines the common ones. A schema of its own, such as Active Directory's, adds others
//! by implementing [`Syntax`]. An [`AttributeType`] names an attribute and its syntax, so that its values in
//! an [`Entry`] decode as that syntax says. A table of them, which
//! [`attribute_types!`](crate::attribute_types) declares, is the declarative part of a schema.

use std::fmt;
use std::marker::PhantomData;

use crate::dn::Dn;
use crate::error::{Error, Result};
use crate::owned::Entry;

/// How the values of one syntax are written in LDAP.
pub trait Syntax {
    /// The syntax's OID, which a schema's definition of an attribute names.
    const OID: &'static str;
    /// A value of the syntax.
    type Value;
    /// One value as LDAP carries it.
    fn decode(value: &[u8]) -> Result<Self::Value>;
}

/// An attribute type, which is an attribute's name and the syntax `S` of its values (RFC 4512 §4.1.2).
pub struct AttributeType<S> {
    name: &'static str,
    syntax: PhantomData<fn() -> S>,
}

impl<S> AttributeType<S> {
    /// The attribute `name`, whose values have the syntax `S`.
    pub const fn new(name: &'static str) -> AttributeType<S> {
        AttributeType {
            name,
            syntax: PhantomData,
        }
    }

    /// The attribute's name.
    pub const fn name(&self) -> &'static str {
        self.name
    }
}

impl<S: Syntax> AttributeType<S> {
    /// The first value of the attribute in `entry`, or `None` where the entry has no value of it.
    pub fn first(&self, entry: &Entry) -> Result<Option<S::Value>> {
        entry
            .get(self.name)
            .and_then(|attribute| attribute.values.first())
            .map(|value| S::decode(value))
            .transpose()
    }

    /// Every value of the attribute in `entry`, which is none where the entry does not have it.
    pub fn values(&self, entry: &Entry) -> Result<Vec<S::Value>> {
        entry.get(self.name).map_or(Ok(Vec::new()), |attribute| {
            attribute.values.iter().map(|value| S::decode(value)).collect()
        })
    }
}

impl<S> Clone for AttributeType<S> {
    fn clone(&self) -> AttributeType<S> {
        *self
    }
}

impl<S> Copy for AttributeType<S> {}

impl<S> fmt::Debug for AttributeType<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AttributeType").field(&self.name).finish()
    }
}

/// Directory String (RFC 4517 §3.3.6): UTF-8 text of at least one character.
#[derive(Clone, Copy, Debug)]
pub struct DirectoryString;

impl Syntax for DirectoryString {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.15";
    type Value = String;

    fn decode(value: &[u8]) -> Result<String> {
        match std::str::from_utf8(value) {
            Ok(text) if !text.is_empty() => Ok(text.to_owned()),
            _ => Err(Error::Malformed("a Directory String that is empty or not UTF-8")),
        }
    }
}

/// IA5 String (RFC 4517 §3.3.15): characters of IA5, which are those of ASCII, and possibly none.
#[derive(Clone, Copy, Debug)]
pub struct Ia5String;

impl Syntax for Ia5String {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.26";
    type Value = String;

    fn decode(value: &[u8]) -> Result<String> {
        if !value.is_ascii() {
            return Err(Error::Malformed("an IA5 String with a byte past ASCII"));
        }
        Ok(String::from_utf8_lossy(value).into_owned())
    }
}

/// INTEGER (RFC 4517 §3.3.16): a decimal number with no leading zero, whose negative takes a hyphen. Its
/// value must fit in 64 bits.
#[derive(Clone, Copy, Debug)]
pub struct Integer;

impl Syntax for Integer {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.27";
    type Value = i64;

    fn decode(value: &[u8]) -> Result<i64> {
        decimal(value, "an INTEGER not written as RFC 4517 §3.3.16 has it")
    }
}

/// A number written as the INTEGER of RFC 4517 §3.3.16 writes it, which must fit in 64 bits. `what` names
/// what is refused.
pub fn decimal(value: &[u8], what: &'static str) -> Result<i64> {
    let digits = value.strip_prefix(b"-").unwrap_or(value);
    let written = match digits {
        [b'0'] => digits.len() == value.len(),
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if !written {
        return Err(Error::Malformed(what));
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(Error::Malformed("a number past 64 bits"))
}

/// Generalized Time (RFC 4517 §3.3.13), kept as its text once the text is a time of that form.
#[derive(Clone, Copy, Debug)]
pub struct GeneralizedTime;

impl Syntax for GeneralizedTime {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.24";
    type Value = String;

    fn decode(value: &[u8]) -> Result<String> {
        if !generalized_time(value) {
            return Err(Error::Malformed(
                "a Generalized Time not written as RFC 4517 §3.3.13 has it",
            ));
        }
        Ok(String::from_utf8_lossy(value).into_owned())
    }
}

fn generalized_time(value: &[u8]) -> bool {
    let two = |at: usize| -> Option<u8> {
        match value.get(at..at + 2)? {
            [tens @ b'0'..=b'9', units @ b'0'..=b'9'] => Some((tens - b'0') * 10 + (units - b'0')),
            _ => None,
        }
    };
    let (Some(_century), Some(_year), Some(month), Some(day), Some(hour)) =
        (two(0), two(2), two(4), two(6), two(8))
    else {
        return false;
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 {
        return false;
    }
    let mut at = 10;
    if let Some(minute) = two(at) {
        if minute > 59 {
            return false;
        }
        at += 2;
        if let Some(second) = two(at) {
            if second > 60 {
                return false;
            }
            at += 2;
        }
    }
    if let Some(b'.' | b',') = value.get(at) {
        let digits = value[at + 1..].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return false;
        }
        at += 1 + digits;
    }
    match &value[at..] {
        b"Z" => true,
        [b'+' | b'-', rest @ ..] => {
            let zone = |at: usize| match rest.get(at..at + 2) {
                Some([tens @ b'0'..=b'9', units @ b'0'..=b'9']) => Some((tens - b'0') * 10 + (units - b'0')),
                _ => None,
            };
            match rest.len() {
                2 => zone(0).is_some_and(|hour| hour <= 23),
                4 => zone(0).is_some_and(|hour| hour <= 23) && zone(2).is_some_and(|minute| minute <= 59),
                _ => false,
            }
        }
        _ => false,
    }
}

/// The time of `value` in seconds since the Unix epoch, where `value` is a Generalized Time of RFC 4517
/// §3.3.13 in UTC with its minutes and seconds, and `None` otherwise. Such a time is `YYYYMMDDHHMMSS`, a
/// fraction of a second or none, and `Z`. The fraction is passed over. A time with an offset from UTC is
/// `None`. The leap second that §3.3.13 writes as second 60 is the first second of the next minute, since
/// Unix time counts no leap seconds.
pub fn unix_time(value: &[u8]) -> Option<i64> {
    if value.len() < 15 || value.last() != Some(&b'Z') || !value[..14].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let fraction_ok = match &value[14..value.len() - 1] {
        [] => true,
        [b'.' | b',', digits @ ..] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    let number = |at: usize, len: usize| {
        value[at..at + len]
            .iter()
            .fold(0_i64, |number, digit| number * 10 + i64::from(digit - b'0'))
    };
    let (year, month, day) = (number(0, 4), number(4, 2), number(6, 2));
    let (hour, minute, second) = (number(8, 2), number(10, 2), number(12, 2));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if !fraction_ok || !(1..=days_in_month).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some(days * 86_400 + hour * 3600 + minute * 60 + second)
}

/// DN (RFC 4517 §3.3.9): a DN in the string form of RFC 4514, kept as its text. A value is read as
/// [`Dn::parse_received`] reads a DN that a server sent.
#[derive(Clone, Copy, Debug)]
pub struct DistinguishedName;

impl Syntax for DistinguishedName {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.12";
    type Value = String;

    fn decode(value: &[u8]) -> Result<String> {
        let text = std::str::from_utf8(value).map_err(|_| Error::Malformed("a DN that is not UTF-8"))?;
        Dn::parse_received(text)?;
        Ok(text.to_owned())
    }
}

/// OID (RFC 4517 §3.3.26): a numeric OID or a short name, as RFC 4512 §1.4 writes them.
#[derive(Clone, Copy, Debug)]
pub struct Oid;

impl Syntax for Oid {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.38";
    type Value = String;

    fn decode(value: &[u8]) -> Result<String> {
        match std::str::from_utf8(value) {
            Ok(text) if crate::filter::oid(text) => Ok(text.to_owned()),
            _ => Err(Error::Malformed("an OID not written as RFC 4512 §1.4 has it")),
        }
    }
}

/// Octet String (RFC 4517 §3.3.25): bytes.
#[derive(Clone, Copy, Debug)]
pub struct OctetString;

impl Syntax for OctetString {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.40";
    type Value = Vec<u8>;

    fn decode(value: &[u8]) -> Result<Vec<u8>> {
        Ok(value.to_vec())
    }
}

/// A table of attribute types. Each row is a documented constant, its syntax and the attribute's name, and
/// `ATTRIBUTES` lists every row's name with its syntax's OID.
///
/// ```
/// truenas_ldap::attribute_types! {
///     /// The account's numeric user id.
///     UID_NUMBER: truenas_ldap::syntax::Integer = "uidNumber";
/// }
/// assert_eq!(UID_NUMBER.name(), "uidNumber");
/// assert_eq!(ATTRIBUTES, [("uidNumber", "1.3.6.1.4.1.1466.115.121.1.27")]);
/// ```
#[macro_export]
macro_rules! attribute_types {
    ($($(#[$doc:meta])* $constant:ident: $syntax:ty = $name:literal;)*) => {
        $(
            $(#[$doc])*
            pub const $constant: $crate::syntax::AttributeType<$syntax> =
                $crate::syntax::AttributeType::new($name);
        )*

        /// Every attribute type of the table, by its name, with its syntax's OID.
        pub const ATTRIBUTES: &[(&str, &str)] = &[$(($name, <$syntax as $crate::syntax::Syntax>::OID)),*];
    };
}
