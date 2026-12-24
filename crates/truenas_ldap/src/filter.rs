// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! Search filters in the BER form of RFC 4511 §4.5.1.7 and the string form of RFC 4515.
//!
//! [`Filter::parse`] reads the string form as RFC 4515 §3 defines it, with its parentheses. A value in it
//! escapes `*`, `(`, `)`, `\` and NUL as a backslash and two hexadecimal digits, and may escape any other
//! byte the same way. An attribute description is a name or a numeric OID with options (RFC 4512 §2.5).
//! [`escape`] writes a value in that form, for a filter put together from a caller's input. A filter built
//! from its variants needs no escaping, since its values travel as bytes.
//!
//! An `and` or an `or` holds at least one filter in either form. Nesting is limited to [`MAX_DEPTH`] in
//! either form, so a hostile filter cannot exhaust the stack.

use crate::ber::{Node, Reader, tag};
use crate::error::{Error, Result};
use crate::message::{Bytes, Str, owned, owned_bytes, skip_rest, str_node, utf8};
use std::borrow::Cow;
use std::fmt;

/// The deepest nesting of `and`, `or` and `not` that a filter may have.
pub const MAX_DEPTH: usize = 64;

/// A search filter (RFC 4511 §4.5.1.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Filter<'a> {
    /// `and`, which holds at least one filter.
    And(Vec<Filter<'a>>),
    /// `or`, which holds at least one filter.
    Or(Vec<Filter<'a>>),
    /// `not`, which is TRUE where the filter that it holds is FALSE.
    Not(Box<Filter<'a>>),
    /// `equalityMatch` of an attribute description and a value.
    Equality(Str<'a>, Bytes<'a>),
    /// `substrings`, which matches parts of a value in their order.
    Substrings(Substrings<'a>),
    /// `greaterOrEqual` of an attribute description and a value.
    GreaterOrEqual(Str<'a>, Bytes<'a>),
    /// `lessOrEqual` of an attribute description and a value.
    LessOrEqual(Str<'a>, Bytes<'a>),
    /// `present` of an attribute description.
    Present(Str<'a>),
    /// `approxMatch` of an attribute description and a value.
    Approx(Str<'a>, Bytes<'a>),
    /// `extensibleMatch`.
    Extensible(Extensible<'a>),
}

/// A `SubstringFilter` (§4.5.1.7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Substrings<'a> {
    /// The attribute description.
    pub attribute: Str<'a>,
    /// The `initial` substring.
    pub initial: Option<Bytes<'a>>,
    /// The `any` substrings, in order.
    pub any: Vec<Bytes<'a>>,
    /// The `final` substring.
    pub last: Option<Bytes<'a>>,
}

/// A `MatchingRuleAssertion` (§4.5.1.7.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extensible<'a> {
    /// The `matchingRule`.
    pub rule: Option<Str<'a>>,
    /// The `type`, an attribute description.
    pub attribute: Option<Str<'a>>,
    /// The `matchValue`.
    pub value: Bytes<'a>,
    /// The `dnAttributes`.
    pub dn_attributes: bool,
}

const AND: u8 = tag::context(0, true);
const OR: u8 = tag::context(1, true);
const NOT: u8 = tag::context(2, true);
const EQUALITY: u8 = tag::context(3, true);
const SUBSTRINGS: u8 = tag::context(4, true);
const GREATER_OR_EQUAL: u8 = tag::context(5, true);
const LESS_OR_EQUAL: u8 = tag::context(6, true);
const PRESENT: u8 = tag::context(7, false);
const APPROX: u8 = tag::context(8, true);
const EXTENSIBLE: u8 = tag::context(9, true);

const INITIAL: u8 = tag::context(0, false);
const ANY: u8 = tag::context(1, false);
const FINAL: u8 = tag::context(2, false);

const RULE: u8 = tag::context(1, false);
const TYPE: u8 = tag::context(2, false);
const MATCH_VALUE: u8 = tag::context(3, false);
const DN_ATTRIBUTES: u8 = tag::context(4, false);

impl<'a> Filter<'a> {
    /// An `equalityMatch` of `attribute` and `value`.
    pub fn equality(attribute: &'a str, value: &'a [u8]) -> Filter<'a> {
        Filter::Equality(Cow::Borrowed(attribute), Cow::Borrowed(value))
    }

    /// A `present` of `attribute`.
    pub fn present(attribute: &'a str) -> Filter<'a> {
        Filter::Present(Cow::Borrowed(attribute))
    }

    /// The filter as an encoding tree.
    pub fn node(&self) -> Node<'_> {
        match self {
            Filter::And(list) => Node::Constructed(AND, list.iter().map(Filter::node).collect()),
            Filter::Or(list) => Node::Constructed(OR, list.iter().map(Filter::node).collect()),
            Filter::Not(inner) => Node::Constructed(NOT, vec![inner.node()]),
            Filter::Equality(attr, value) => ava(EQUALITY, attr, value),
            Filter::Substrings(sub) => {
                let mut parts = Vec::new();
                if let Some(initial) = &sub.initial {
                    parts.push(Node::octets(INITIAL, initial));
                }
                parts.extend(sub.any.iter().map(|any| Node::octets(ANY, any)));
                if let Some(last) = &sub.last {
                    parts.push(Node::octets(FINAL, last));
                }
                Node::Constructed(
                    SUBSTRINGS,
                    vec![
                        str_node(tag::OCTET_STRING, &sub.attribute),
                        Node::Constructed(tag::SEQUENCE, parts),
                    ],
                )
            }
            Filter::GreaterOrEqual(attr, value) => ava(GREATER_OR_EQUAL, attr, value),
            Filter::LessOrEqual(attr, value) => ava(LESS_OR_EQUAL, attr, value),
            Filter::Present(attr) => str_node(PRESENT, attr),
            Filter::Approx(attr, value) => ava(APPROX, attr, value),
            Filter::Extensible(ext) => {
                let mut parts = Vec::new();
                if let Some(rule) = &ext.rule {
                    parts.push(str_node(RULE, rule));
                }
                if let Some(attr) = &ext.attribute {
                    parts.push(str_node(TYPE, attr));
                }
                parts.push(Node::octets(MATCH_VALUE, &ext.value));
                if ext.dn_attributes {
                    parts.push(Node::boolean(DN_ATTRIBUTES, true));
                }
                Node::Constructed(EXTENSIBLE, parts)
            }
        }
    }

    /// The next element of `r`, a filter.
    pub fn decode(r: &mut Reader<'a>) -> Result<Filter<'a>> {
        decode(r, 0)
    }

    /// The filter past the input it was decoded or parsed from.
    pub fn into_owned(self) -> Filter<'static> {
        match self {
            Filter::And(list) => Filter::And(list.into_iter().map(Filter::into_owned).collect()),
            Filter::Or(list) => Filter::Or(list.into_iter().map(Filter::into_owned).collect()),
            Filter::Not(inner) => Filter::Not(Box::new(inner.into_owned())),
            Filter::Equality(attr, value) => Filter::Equality(owned(attr), owned_bytes(value)),
            Filter::Substrings(sub) => Filter::Substrings(Substrings {
                attribute: owned(sub.attribute),
                initial: sub.initial.map(owned_bytes),
                any: sub.any.into_iter().map(owned_bytes).collect(),
                last: sub.last.map(owned_bytes),
            }),
            Filter::GreaterOrEqual(attr, value) => Filter::GreaterOrEqual(owned(attr), owned_bytes(value)),
            Filter::LessOrEqual(attr, value) => Filter::LessOrEqual(owned(attr), owned_bytes(value)),
            Filter::Present(attr) => Filter::Present(owned(attr)),
            Filter::Approx(attr, value) => Filter::Approx(owned(attr), owned_bytes(value)),
            Filter::Extensible(ext) => Filter::Extensible(Extensible {
                rule: ext.rule.map(owned),
                attribute: ext.attribute.map(owned),
                value: owned_bytes(ext.value),
                dn_attributes: ext.dn_attributes,
            }),
        }
    }

    /// A filter in the string form of RFC 4515 §3, which `s` must hold whole.
    pub fn parse(s: &'a str) -> Result<Filter<'a>> {
        let mut parser = Parser { s, at: 0 };
        let filter = parser.filter(0)?;
        if parser.at != s.len() {
            return Err(parser.error());
        }
        Ok(filter)
    }
}

fn ava<'a>(tag: u8, attr: &'a str, value: &'a [u8]) -> Node<'a> {
    Node::Constructed(
        tag,
        vec![
            str_node(tag::OCTET_STRING, attr),
            Node::octets(tag::OCTET_STRING, value),
        ],
    )
}

fn decode<'a>(r: &mut Reader<'a>, depth: usize) -> Result<Filter<'a>> {
    if depth > MAX_DEPTH {
        return Err(Error::Malformed("a filter nested too deep"));
    }
    let (filter_tag, contents) = r.element()?;
    let mut inner = Reader::new(contents);
    let filter = match filter_tag {
        AND | OR => {
            let mut list = Vec::new();
            while !inner.is_empty() {
                list.push(decode(&mut inner, depth + 1)?);
            }
            if list.is_empty() {
                return Err(Error::Malformed("an empty and or or filter"));
            }
            return Ok(if filter_tag == AND {
                Filter::And(list)
            } else {
                Filter::Or(list)
            });
        }
        NOT => {
            let filter = decode(&mut inner, depth + 1)?;
            inner.finish("bytes after the filter of a not")?;
            return Ok(Filter::Not(Box::new(filter)));
        }
        EQUALITY | GREATER_OR_EQUAL | LESS_OR_EQUAL | APPROX => {
            let attr = utf8(
                inner.expect(tag::OCTET_STRING, "a filter's attribute")?,
                "a filter's attribute",
            )?;
            let value = Cow::Borrowed(inner.expect(tag::OCTET_STRING, "a filter's value")?);
            match filter_tag {
                EQUALITY => Filter::Equality(attr, value),
                GREATER_OR_EQUAL => Filter::GreaterOrEqual(attr, value),
                LESS_OR_EQUAL => Filter::LessOrEqual(attr, value),
                _ => Filter::Approx(attr, value),
            }
        }
        SUBSTRINGS => {
            let attribute = utf8(
                inner.expect(tag::OCTET_STRING, "a substring filter's attribute")?,
                "a substring filter's attribute",
            )?;
            let mut list = inner.constructed(tag::SEQUENCE, "a list of substrings")?;
            let mut sub = Substrings {
                attribute,
                initial: None,
                any: Vec::new(),
                last: None,
            };
            let mut count = 0;
            while !list.is_empty() {
                let (part_tag, part) = list.element()?;
                match part_tag {
                    INITIAL if count == 0 => sub.initial = Some(Cow::Borrowed(part)),
                    ANY if sub.last.is_none() => sub.any.push(Cow::Borrowed(part)),
                    FINAL if sub.last.is_none() => sub.last = Some(Cow::Borrowed(part)),
                    _ => return Err(Error::Malformed("substrings out of order")),
                }
                count += 1;
            }
            if count == 0 {
                return Err(Error::Malformed("a substring filter with no substrings"));
            }
            Filter::Substrings(sub)
        }
        PRESENT => return Ok(Filter::Present(utf8(contents, "a present filter's attribute")?)),
        EXTENSIBLE => {
            let rule = match inner.optional(RULE)? {
                Some(rule) => Some(utf8(rule, "a matching rule")?),
                None => None,
            };
            let attribute = match inner.optional(TYPE)? {
                Some(attr) => Some(utf8(attr, "an extensible filter's attribute")?),
                None => None,
            };
            let value = Cow::Borrowed(inner.expect(MATCH_VALUE, "an extensible filter's value")?);
            let dn_attributes = match inner.optional(DN_ATTRIBUTES)? {
                Some(flag) => crate::ber::decode_boolean(flag, "a dnAttributes flag")?,
                None => false,
            };
            if rule.is_none() && attribute.is_none() {
                return Err(Error::Malformed(
                    "an extensible filter with neither a rule nor an attribute",
                ));
            }
            Filter::Extensible(Extensible {
                rule,
                attribute,
                value,
                dn_attributes,
            })
        }
        _ => return Err(Error::Malformed("an unknown filter choice")),
    };
    skip_rest(inner)?;
    Ok(filter)
}

/// `value` in the string form of RFC 4515 §3, with `*`, `(`, `)`, `\`, the control characters and every byte
/// outside valid UTF-8 escaped as a backslash and two lowercase hexadecimal digits.
pub fn escape(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len());
    for chunk in value.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '*' | '(' | ')' | '\\' | '\0'..='\u{1f}' | '\u{7f}' => {
                    out.push_str(&format!("\\{:02x}", c as u32))
                }
                c => out.push(c),
            }
        }
        for b in chunk.invalid() {
            out.push_str(&format!("\\{b:02x}"));
        }
    }
    out
}

impl fmt::Display for Filter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("(")?;
        match self {
            Filter::And(list) => {
                f.write_str("&")?;
                list.iter().try_for_each(|filter| write!(f, "{filter}"))?;
            }
            Filter::Or(list) => {
                f.write_str("|")?;
                list.iter().try_for_each(|filter| write!(f, "{filter}"))?;
            }
            Filter::Not(inner) => write!(f, "!{inner}")?,
            Filter::Equality(attr, value) => write!(f, "{attr}={}", escape(value))?,
            Filter::Substrings(sub) => {
                write!(f, "{}=", sub.attribute)?;
                if let Some(initial) = &sub.initial {
                    f.write_str(&escape(initial))?;
                }
                f.write_str("*")?;
                for any in &sub.any {
                    write!(f, "{}*", escape(any))?;
                }
                if let Some(last) = &sub.last {
                    f.write_str(&escape(last))?;
                }
            }
            Filter::GreaterOrEqual(attr, value) => write!(f, "{attr}>={}", escape(value))?,
            Filter::LessOrEqual(attr, value) => write!(f, "{attr}<={}", escape(value))?,
            Filter::Present(attr) => write!(f, "{attr}=*")?,
            Filter::Approx(attr, value) => write!(f, "{attr}~={}", escape(value))?,
            Filter::Extensible(ext) => {
                if let Some(attr) = &ext.attribute {
                    f.write_str(attr)?;
                }
                if ext.dn_attributes {
                    f.write_str(":dn")?;
                }
                if let Some(rule) = &ext.rule {
                    write!(f, ":{rule}")?;
                }
                write!(f, ":={}", escape(&ext.value))?;
            }
        }
        f.write_str(")")
    }
}

struct Parser<'a> {
    s: &'a str,
    at: usize,
}

impl<'a> Parser<'a> {
    fn error(&self) -> Error {
        Error::Syntax {
            what: "a filter",
            at: self.at,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, b: u8) -> Result<()> {
        if self.peek() == Some(b) {
            self.at += 1;
            Ok(())
        } else {
            Err(self.error())
        }
    }

    fn filter(&mut self, depth: usize) -> Result<Filter<'a>> {
        if depth > MAX_DEPTH {
            return Err(self.error());
        }
        self.eat(b'(')?;
        let filter = match self.peek() {
            Some(b'&') => {
                self.at += 1;
                Filter::And(self.list(depth)?)
            }
            Some(b'|') => {
                self.at += 1;
                Filter::Or(self.list(depth)?)
            }
            Some(b'!') => {
                self.at += 1;
                Filter::Not(Box::new(self.filter(depth + 1)?))
            }
            _ => self.item()?,
        };
        self.eat(b')')?;
        Ok(filter)
    }

    fn list(&mut self, depth: usize) -> Result<Vec<Filter<'a>>> {
        let mut list = Vec::new();
        while self.peek() == Some(b'(') {
            list.push(self.filter(depth + 1)?);
        }
        if list.is_empty() {
            return Err(self.error());
        }
        Ok(list)
    }

    fn item(&mut self) -> Result<Filter<'a>> {
        let start = self.at;
        let rest = &self.s[start..];
        let end = rest.find([')', '(']).ok_or(Error::Syntax {
            what: "a filter",
            at: self.s.len(),
        })?;
        if rest.as_bytes()[end] == b'(' {
            return Err(Error::Syntax {
                what: "a filter",
                at: start + end,
            });
        }
        let item = &rest[..end];
        self.at = start + end;
        let eq = item.find('=').ok_or(Error::Syntax {
            what: "a filter",
            at: start,
        })?;
        let (left, value) = (&item[..eq], &item[eq + 1..]);
        let value_at = start + eq + 1;
        let attr_error = Error::Syntax {
            what: "a filter's attribute description",
            at: start,
        };
        if let Some(left) = left.strip_suffix(':') {
            return extensible(left, value, start, value_at);
        }
        let (attr, kind) = match left.as_bytes().last() {
            Some(b'~') => (&left[..left.len() - 1], b'~'),
            Some(b'>') => (&left[..left.len() - 1], b'>'),
            Some(b'<') => (&left[..left.len() - 1], b'<'),
            _ => (left, b'='),
        };
        if !attribute_description(attr) {
            return Err(attr_error);
        }
        let attr = Cow::Borrowed(attr);
        if kind != b'=' {
            let value = unescape(value, value_at)?;
            return Ok(match kind {
                b'~' => Filter::Approx(attr, value),
                b'>' => Filter::GreaterOrEqual(attr, value),
                _ => Filter::LessOrEqual(attr, value),
            });
        }
        if value == "*" {
            return Ok(Filter::Present(attr));
        }
        if !value.contains('*') {
            return Ok(Filter::Equality(attr, unescape(value, value_at)?));
        }
        let mut parts = Vec::new();
        let mut offset = value_at;
        for part in value.split('*') {
            parts.push(unescape(part, offset)?);
            offset += part.len() + 1;
        }
        let last = parts.pop().filter(|p| !p.is_empty());
        let initial = Some(parts.remove(0)).filter(|p| !p.is_empty());
        Ok(Filter::Substrings(Substrings {
            attribute: attr,
            initial,
            any: parts,
            last,
        }))
    }
}

fn extensible<'a>(left: &'a str, value: &'a str, start: usize, value_at: usize) -> Result<Filter<'a>> {
    let error = Error::Syntax {
        what: "an extensible filter",
        at: start,
    };
    let mut parts = left.split(':');
    let first = parts.next().unwrap_or_default();
    let attribute = if first.is_empty() {
        None
    } else if attribute_description(first) {
        Some(Cow::Borrowed(first))
    } else {
        return Err(error);
    };
    let mut rest: Vec<&str> = parts.collect();
    let dn_attributes = rest.first().is_some_and(|p| p.eq_ignore_ascii_case("dn"));
    if dn_attributes {
        rest.remove(0);
    }
    let rule = match rest.as_slice() {
        [] => None,
        [rule] if oid(rule) => Some(Cow::Borrowed(*rule)),
        _ => return Err(error),
    };
    if attribute.is_none() && rule.is_none() {
        return Err(error);
    }
    let value = unescape(value, value_at)?;
    Ok(Filter::Extensible(Extensible {
        rule,
        attribute,
        value,
        dn_attributes,
    }))
}

fn unescape(value: &str, at: usize) -> Result<Bytes<'_>> {
    let bytes = value.as_bytes();
    if let Some(bad) = bytes.iter().position(|&b| matches!(b, b'*' | b'(' | b')' | 0)) {
        return Err(Error::Syntax {
            what: "a filter value",
            at: at + bad,
        });
    }
    if !value.contains('\\') {
        return Ok(Cow::Borrowed(bytes));
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
        let byte = hex
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(byte.ok_or(Error::Syntax {
            what: "a filter value's escape",
            at: at + i,
        })?);
        i += 3;
    }
    Ok(Cow::Owned(out))
}

/// Whether `s` is an `attributedescription = attributetype options` (RFC 4512 §2.5), a name or a numeric OID
/// with options each led by a semicolon.
pub fn attribute_description(s: &str) -> bool {
    let mut parts = s.split(';');
    parts.next().is_some_and(oid) && parts.all(|opt| !opt.is_empty() && opt.bytes().all(keychar))
}

/// `oid = descr / numericoid` (RFC 4512 §1.4).
pub fn oid(s: &str) -> bool {
    descr(s) || numericoid(s)
}

fn descr(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic()) && bytes.all(keychar)
}

fn keychar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

/// `numericoid = number 1*( DOT number )`, where a number has no leading zero.
pub fn numericoid(s: &str) -> bool {
    let mut count = 0;
    let ok = s.split('.').all(|number| {
        count += 1;
        !number.is_empty()
            && number.bytes().all(|b| b.is_ascii_digit())
            && (number.len() == 1 || !number.starts_with('0'))
    });
    ok && count >= 2
}
