// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! Distinguished names in the string form of RFC 4514.
//!
//! [`Dn::parse`] reads the grammar of §3 and nothing looser, so RDNs are separated by commas and the values
//! of a multi-valued RDN by plus signs, with no spaces around either, and an attribute type is a name or a
//! numeric OID. A value is a string, with escapes as a backslash and a special character or two hexadecimal
//! digits, or `#` and the hexadecimal digits of its BER encoding. [`Dn::parse_received`] reads a DN that a
//! server sent, in which a backslash may also stand before a character that needs no escape, since §3 lets a
//! reader take forms other than its own. [`Dn`] writes itself back as §2 says. [`escape`] writes one value,
//! for a DN put together from a caller's input.
//!
//! Comparing two DNs needs the matching rules of their attribute types, which only the server holds, so a
//! [`Dn`] compares as written.

use crate::error::{Error, Result};
use crate::filter::oid;
use crate::message::{Bytes, Str, owned, owned_bytes};
use std::borrow::Cow;
use std::fmt;

/// A distinguished name as its RDNs, the entry's own first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dn<'a> {
    /// The relative distinguished names.
    pub rdns: Vec<Rdn<'a>>,
}

/// A relative distinguished name, of one or more attribute values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rdn<'a> {
    /// The attribute values, in the order written.
    pub values: Vec<AttributeValue<'a>>,
}

/// An `attributeTypeAndValue`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeValue<'a> {
    /// The attribute type, a name or a numeric OID.
    pub attribute: Str<'a>,
    /// The bytes of the value's string, or its BER encoding when `ber` is set.
    pub value: Bytes<'a>,
    /// Whether `value` is a BER encoding, written as `#` and hexadecimal digits.
    pub ber: bool,
}

impl<'a> Dn<'a> {
    /// The DN that `s` holds whole. The empty string is the DN with no RDNs.
    pub fn parse(s: &'a str) -> Result<Dn<'a>> {
        Dn::read(s, false)
    }

    /// The DN that `s` holds whole, read as [`Dn::parse`] reads it, except that a backslash before a byte
    /// other than NUL that is neither special nor a hexadecimal digit stands for that byte. It is for a DN
    /// that a server sent, which may escape a character that RFC 4514 leaves plain, such as `?`.
    pub fn parse_received(s: &'a str) -> Result<Dn<'a>> {
        Dn::read(s, true)
    }

    fn read(s: &'a str, received: bool) -> Result<Dn<'a>> {
        let mut rdns = Vec::new();
        if s.is_empty() {
            return Ok(Dn { rdns });
        }
        let bytes = s.as_bytes();
        let mut at = 0;
        let mut values = Vec::new();
        loop {
            let (value, end) = attribute_value(s, at, received)?;
            values.push(value);
            match bytes.get(end) {
                None => {
                    rdns.push(Rdn { values });
                    return Ok(Dn { rdns });
                }
                Some(b',') => rdns.push(Rdn {
                    values: std::mem::take(&mut values),
                }),
                Some(b'+') => {}
                Some(_) => {
                    return Err(Error::Syntax {
                        what: "a DN",
                        at: end,
                    });
                }
            }
            at = end + 1;
        }
    }

    /// The DN past the input it was parsed from.
    pub fn into_owned(self) -> Dn<'static> {
        Dn {
            rdns: self
                .rdns
                .into_iter()
                .map(|rdn| Rdn {
                    values: rdn
                        .values
                        .into_iter()
                        .map(|v| AttributeValue {
                            attribute: owned(v.attribute),
                            value: owned_bytes(v.value),
                            ber: v.ber,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}

fn attribute_value(s: &str, at: usize, received: bool) -> Result<(AttributeValue<'_>, usize)> {
    let bytes = s.as_bytes();
    let eq = s[at..]
        .find('=')
        .map(|i| at + i)
        .ok_or(Error::Syntax { what: "a DN", at })?;
    let attribute = &s[at..eq];
    if !oid(attribute) {
        return Err(Error::Syntax {
            what: "a DN's attribute type",
            at,
        });
    }
    let start = eq + 1;
    if bytes.get(start) == Some(&b'#') {
        let end = s[start..].find([',', '+']).map_or(s.len(), |i| start + i);
        let hex = &s[start + 1..end];
        if hex.is_empty() || !hex.len().is_multiple_of(2) {
            return Err(Error::Syntax {
                what: "a DN's BER value",
                at: start,
            });
        }
        let mut value = Vec::with_capacity(hex.len() / 2);
        for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
            value.push(hex_pair(pair).ok_or(Error::Syntax {
                what: "a DN's BER value",
                at: start + 1 + 2 * i,
            })?);
        }
        let value = AttributeValue {
            attribute: Cow::Borrowed(attribute),
            value: Cow::Owned(value),
            ber: true,
        };
        return Ok((value, end));
    }
    let mut value = Vec::new();
    let mut escaped = false;
    let mut i = start;
    let mut first_plain = None;
    let mut last_plain = None;
    while i < bytes.len() {
        match bytes[i] {
            b',' | b'+' => break,
            b'\\' => {
                escaped = true;
                let next = *bytes.get(i + 1).ok_or(Error::Syntax {
                    what: "a DN's escape",
                    at: i,
                })?;
                if b"\\\"+,;<> #=".contains(&next) || (received && next != 0 && !next.is_ascii_hexdigit()) {
                    value.push(next);
                    i += 2;
                } else {
                    let pair = bytes.get(i + 1..i + 3).and_then(hex_pair);
                    value.push(pair.ok_or(Error::Syntax {
                        what: "a DN's escape",
                        at: i,
                    })?);
                    i += 3;
                }
                last_plain = None;
            }
            b => {
                if b == 0 || b"\"+,;<>\\".contains(&b) {
                    return Err(Error::Syntax {
                        what: "a DN's value",
                        at: i,
                    });
                }
                if value.is_empty() && first_plain.is_none() && i == start {
                    first_plain = Some(i);
                }
                last_plain = Some(i);
                value.push(b);
                i += 1;
            }
        }
    }
    if first_plain.is_some_and(|f| matches!(bytes[f], b' ' | b'#')) {
        return Err(Error::Syntax {
            what: "a DN's value",
            at: start,
        });
    }
    if last_plain.is_some_and(|l| l + 1 == i && bytes[l] == b' ') {
        return Err(Error::Syntax {
            what: "a DN's value",
            at: i - 1,
        });
    }
    let value = if escaped {
        Cow::Owned(value)
    } else {
        Cow::Borrowed(&bytes[start..i])
    };
    Ok((
        AttributeValue {
            attribute: Cow::Borrowed(attribute),
            value,
            ber: false,
        },
        i,
    ))
}

fn hex_pair(pair: &[u8]) -> Option<u8> {
    let s = std::str::from_utf8(pair).ok()?;
    if s.len() != 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(s, 16).ok()
}

/// One attribute value in the string form of RFC 4514 §2.4. A backslash goes before `"`, `+`, `,`, `;`, `<`,
/// `>` and `\`, before a leading space or number sign and before a trailing space, and the control
/// characters, NUL among them, and every byte outside valid UTF-8 become a backslash and two hexadecimal
/// digits.
pub fn escape(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len());
    let last = value.len().saturating_sub(1);
    let mut offset = 0;
    for chunk in value.utf8_chunks() {
        for c in chunk.valid().chars() {
            let leading = offset == 0 && matches!(c, ' ' | '#');
            let trailing = offset == last && c == ' ';
            if leading || trailing || matches!(c, '"' | '+' | ',' | ';' | '<' | '>' | '\\') {
                out.push('\\');
                out.push(c);
            } else if c.is_ascii_control() {
                out.push_str(&format!("\\{:02X}", c as u32));
            } else {
                out.push(c);
            }
            offset += c.len_utf8();
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\{b:02X}"));
            offset += 1;
        }
    }
    out
}

impl fmt::Display for Dn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, rdn) in self.rdns.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{rdn}")?;
        }
        Ok(())
    }
}

impl fmt::Display for Rdn<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, value) in self.values.iter().enumerate() {
            if i > 0 {
                f.write_str("+")?;
            }
            write!(f, "{}=", value.attribute)?;
            if value.ber {
                f.write_str("#")?;
                value.value.iter().try_for_each(|b| write!(f, "{b:02X}"))?;
            } else {
                f.write_str(&escape(&value.value))?;
            }
        }
        Ok(())
    }
}
