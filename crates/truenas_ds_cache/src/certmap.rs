// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeSet;

use openssl::asn1::Asn1Object;
use openssl::hash::{MessageDigest, hash};
use openssl::x509::X509;
use regex::Regex;
use serde::{Deserialize, Serialize};
use truenas_ldap::Filter;
use truenas_rds_common::base64;
use truenas_xdr::Strictness;

use crate::certificate::{SID_EXTENSION, extensions, tlv};
use crate::error::Result;

const DEFAULT_MATCHING: &str = "<KU>digitalSignature<EKU>clientAuth";
const DEFAULT_MAPPING: &str = "LDAP:(userCertificate;binary={cert!bin})";
const SAN: &[u8] = &[0x55, 0x1d, 0x11];
const EKU: &[u8] = &[0x55, 0x1d, 0x25];
const NT_PRINCIPAL: &str = "1.3.6.1.4.1.311.20.2.3";
const PKINIT: &str = "1.3.6.1.5.2.2";
const SID_OBJECT: &str = "1.3.6.1.4.1.311.25.2.1";

const KEY_USAGES: [(&str, u32); 9] = [
    ("digitalSignature", 0x0080),
    ("nonRepudiation", 0x0040),
    ("keyEncipherment", 0x0020),
    ("dataEncipherment", 0x0010),
    ("keyAgreement", 0x0008),
    ("keyCertSign", 0x0004),
    ("cRLSign", 0x0002),
    ("encipherOnly", 0x0001),
    ("decipherOnly", 0x8000),
];

const EXTENDED_KEY_USAGES: [(&str, &str); 9] = [
    ("serverAuth", "1.3.6.1.5.5.7.3.1"),
    ("clientAuth", "1.3.6.1.5.5.7.3.2"),
    ("codeSigning", "1.3.6.1.5.5.7.3.3"),
    ("emailProtection", "1.3.6.1.5.5.7.3.4"),
    ("timeStamping", "1.3.6.1.5.5.7.3.8"),
    ("OCSPSigning", "1.3.6.1.5.5.7.3.9"),
    ("KPClientAuth", "1.3.6.1.5.2.3.4"),
    ("pkinit", "1.3.6.1.5.2.3.4"),
    ("msScLogin", "1.3.6.1.4.1.311.20.2.2"),
];

const SAN_OPTIONS: [(&str, Option<Kind>); 13] = [
    ("otherName", None),
    ("rfc822Name", Some(Kind::Rfc822)),
    ("dNSName", Some(Kind::Dns)),
    ("x400Address", None),
    ("directoryName", Some(Kind::Directory)),
    ("ediPartyName", None),
    ("uniformResourceIdentifier", Some(Kind::Uri)),
    ("iPAddress", Some(Kind::Ip)),
    ("registeredID", Some(Kind::Registered)),
    ("pkinitSAN", Some(Kind::Pkinit)),
    ("ntPrincipalName", Some(Kind::Nt)),
    ("Principal", Some(Kind::Principal)),
    ("stringOtherName", Some(Kind::Principal)),
];

const NSS_NAMES: [(&str, &str); 5] = [
    ("GN", "givenName"),
    ("mail", "MAIL"),
    ("description", "OID.2.5.4.13"),
    ("emailAddress", "E"),
    ("street", "STREET"),
];

const AD_NAMES: [(&str, &str); 16] = [
    ("ST", "S"),
    ("serialNumber", "SERIALNUMBER"),
    ("title", "T"),
    ("givenName", "G"),
    ("initials", "I"),
    ("generationQualifier", "OID.2.5.4.44"),
    ("MAIL", "OID,0.9.2342.19200300.100.1.3"),
    ("UID", "OID.0.9.2342.19200300.100.1.1"),
    ("OID.2.5.4.13", "Description"),
    ("postalAddress", "OID.2.5.4.16"),
    ("postalCode", "PostalCode"),
    ("postOfficeBox", "POBox"),
    ("houseIdentifier", "OID.2.5.4.51"),
    ("pseudonym", "OID.2.5.4.65"),
    ("businessCategory", "OID.2.5.4.15"),
    ("name", "OID.2.5.4.41"),
];

/// A certificate mapping rule as the directory holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) name: String,
    pub(crate) priority: u32,
    pub(crate) matching: Option<String>,
    pub(crate) mapping: Option<String>,
    pub(crate) domains: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rules {
    Read(Vec<Stored>),
    Unreadable,
}

#[derive(Serialize, Deserialize)]
struct RulesRecord<'a> {
    unreadable: bool,
    #[serde(borrow)]
    rules: Vec<RuleRecord<'a>>,
}

#[derive(Serialize, Deserialize)]
struct RuleRecord<'a> {
    name: &'a str,
    priority: u32,
    #[serde(borrow)]
    matching: Option<&'a str>,
    #[serde(borrow)]
    mapping: Option<&'a str>,
    #[serde(borrow)]
    domains: Vec<&'a str>,
}

pub(crate) fn encode(rules: &Rules) -> Result<Vec<u8>> {
    let (unreadable, held) = match rules {
        Rules::Read(held) => (false, held.as_slice()),
        Rules::Unreadable => (true, &[][..]),
    };
    let record = RulesRecord {
        unreadable,
        rules: held
            .iter()
            .map(|rule| RuleRecord {
                name: &rule.name,
                priority: rule.priority,
                matching: rule.matching.as_deref(),
                mapping: rule.mapping.as_deref(),
                domains: rule.domains.iter().map(String::as_str).collect(),
            })
            .collect(),
    };
    Ok(truenas_xdr::to_bytes(&record)?)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Rules> {
    let record: RulesRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    if record.unreadable {
        return Ok(Rules::Unreadable);
    }
    Ok(Rules::Read(
        record
            .rules
            .into_iter()
            .map(|rule| Stored {
                name: rule.name.to_owned(),
                priority: rule.priority,
                matching: rule.matching.map(str::to_owned),
                mapping: rule.mapping.map(str::to_owned),
                domains: rule.domains.into_iter().map(str::to_owned).collect(),
            })
            .collect(),
    ))
}

pub(crate) fn stored(
    name: Option<String>,
    priority: Option<&str>,
    matching: Option<String>,
    mapping: Option<String>,
    domains: Vec<String>,
) -> Option<Stored> {
    let priority = match priority {
        None => u32::MAX,
        Some(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text.parse().ok()?,
        Some(_) => return None,
    };
    Some(Stored {
        name: name?,
        priority,
        matching,
        mapping,
        domains,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Attr {
    CertMapData,
    Principal,
    Canonical,
    Uid,
    Mail,
}

impl Attr {
    fn code(self) -> u8 {
        match self {
            Attr::CertMapData => b'm',
            Attr::Principal => b'k',
            Attr::Canonical => b'c',
            Attr::Uid => b'u',
            Attr::Mail => b'e',
        }
    }

    fn ignores_case(self) -> bool {
        matches!(self, Attr::CertMapData | Attr::Uid | Attr::Mail)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Attr::CertMapData => "ipaCertMapData",
            Attr::Principal => "krbPrincipalName",
            Attr::Canonical => "krbCanonicalName",
            Attr::Uid => "uid",
            Attr::Mail => "mail",
        }
    }

    fn of(description: &str) -> Option<Attr> {
        match description.to_ascii_lowercase().as_str() {
            "ipacertmapdata" => Some(Attr::CertMapData),
            "krbprincipalname" => Some(Attr::Principal),
            "krbcanonicalname" => Some(Attr::Canonical),
            "uid" | "userid" => Some(Attr::Uid),
            "mail" | "rfc822mailbox" => Some(Attr::Mail),
            _ => None,
        }
    }
}

pub(crate) fn attribute_key(attr: Attr, value: &[u8]) -> Vec<u8> {
    let mut words: Vec<&[u8]> = value
        .split(|&b| b == b' ')
        .filter(|word| !word.is_empty())
        .collect();
    if words.is_empty() {
        words.push(b"");
    }
    let mut key = vec![b'a', attr.code(), 0];
    for (at, word) in words.into_iter().enumerate() {
        if at > 0 {
            key.push(b' ');
        }
        if attr.ignores_case() {
            key.extend(word.iter().map(u8::to_ascii_lowercase));
        } else {
            key.extend_from_slice(word);
        }
    }
    key
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Rfc822,
    Dns,
    Directory,
    Uri,
    Ip,
    Registered,
    Pkinit,
    Nt,
    Principal,
}

#[derive(Debug)]
pub(crate) struct Rule {
    priority: u32,
    matching: Matching,
    mapping: Template,
    domains: Vec<String>,
}

#[derive(Debug)]
struct Matching {
    any: bool,
    parts: Vec<Part>,
}

#[derive(Debug)]
enum Part {
    Issuer(Pattern),
    Subject(Pattern),
    Usage(u32),
    Extended(String),
    San(Kind, Pattern),
    Named(String, Pattern),
    Blob(Vec<u8>),
    Never,
    Unknown,
}

#[derive(Debug)]
struct Pattern {
    regex: Regex,
    ascii: bool,
    anchored: bool,
}

#[derive(Debug)]
struct Template {
    pieces: Vec<Piece>,
}

#[derive(Debug)]
enum Piece {
    Text(Vec<u8>),
    Field(Field),
}

#[derive(Clone, Debug)]
enum Field {
    Issuer(Conversion),
    Subject(Conversion),
    Bin,
    Base64,
    Digest(String, Hex),
    San(Kind, bool),
    Missing,
    Serial(Hex),
    KeyId(Hex),
    Component(bool, Option<String>, i32),
    Sid(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Conversion {
    NssLdap,
    AdLdap,
    NssX500,
    AdX500,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Hex {
    decimal: bool,
    upper: bool,
    colon: bool,
    reverse: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Chosen {
    Nobody,
    Filter(String),
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Found {
    Users(BTreeSet<Vec<u8>>),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    Failed,
    Unknown,
}

pub(crate) fn parse(stored: &[Stored]) -> Vec<Rule> {
    stored
        .iter()
        .filter_map(|rule| {
            Some(Rule {
                priority: rule.priority,
                matching: matching_rule(rule.matching.as_deref().unwrap_or(DEFAULT_MATCHING))?,
                mapping: mapping_rule(rule.mapping.as_deref().unwrap_or(DEFAULT_MAPPING))?,
                domains: rule.domains.clone(),
            })
        })
        .collect()
}

pub(crate) fn referenced(rules: &[Rule]) -> BTreeSet<Attr> {
    let mut held = BTreeSet::new();
    for template in rules.iter().map(|rule| &rule.mapping) {
        let mut text = Vec::new();
        for piece in &template.pieces {
            match piece {
                Piece::Text(literal) => text.extend_from_slice(literal),
                Piece::Field(_) => text.push(b'x'),
            }
        }
        if let Ok(text) = std::str::from_utf8(&text)
            && let Ok(filter) = Filter::parse(text)
        {
            attributes(&filter, &mut held);
        }
    }
    held
}

fn attributes(filter: &Filter<'_>, held: &mut BTreeSet<Attr>) {
    match filter {
        Filter::And(all) | Filter::Or(all) => all.iter().for_each(|one| attributes(one, held)),
        Filter::Equality(attribute, _) => held.extend(Attr::of(attribute)),
        _ => {}
    }
}

pub(crate) fn chosen(
    rules: &[Rule],
    content: &std::result::Result<Content, Problem>,
    domain: &str,
) -> Chosen {
    let content = match content {
        Ok(content) => content,
        Err(Problem::Failed) => return Chosen::Nobody,
        Err(Problem::Unknown) => return Chosen::Unknown,
    };
    let mut priorities: Vec<u32> = rules.iter().map(|rule| rule.priority).collect();
    priorities.sort_unstable();
    priorities.dedup();
    for priority in priorities {
        let mut picked = None;
        let mut unknown = false;
        for rule in rules.iter().filter(|rule| rule.priority == priority) {
            match rule.matching.test(content) {
                Some(true) if picked.is_some() => return Chosen::Unknown,
                Some(true) => picked = Some(rule),
                Some(false) => {}
                None => unknown = true,
            }
        }
        if unknown {
            return Chosen::Unknown;
        }
        let Some(rule) = picked else {
            continue;
        };
        if !rule.domains.is_empty() && !rule.domains.iter().any(|one| one.eq_ignore_ascii_case(domain)) {
            return Chosen::Nobody;
        }
        return match rule.mapping.expand(content) {
            Ok(filter) => match String::from_utf8(filter) {
                Ok(filter) => Chosen::Filter(filter),
                Err(_) => Chosen::Unknown,
            },
            Err(Problem::Failed) => Chosen::Nobody,
            Err(Problem::Unknown) => Chosen::Unknown,
        };
    }
    Chosen::Nobody
}

pub(crate) type Finder<'a> = dyn FnMut(&[u8]) -> Result<BTreeSet<Vec<u8>>> + 'a;

pub(crate) fn evaluate(filter: &Filter<'_>, find: &mut Finder<'_>) -> Result<Found> {
    Ok(match filter {
        Filter::And(all) => {
            let mut found: Option<BTreeSet<Vec<u8>>> = None;
            let mut unknown = false;
            for one in all {
                match evaluate(one, find)? {
                    Found::Users(users) => {
                        found = Some(match found {
                            Some(held) => held.intersection(&users).cloned().collect(),
                            None => users,
                        });
                    }
                    Found::Unknown => unknown = true,
                }
            }
            match found {
                Some(held) if held.is_empty() => Found::Users(held),
                _ if unknown => Found::Unknown,
                Some(held) => Found::Users(held),
                None => Found::Unknown,
            }
        }
        Filter::Or(all) => {
            let mut found = BTreeSet::new();
            for one in all {
                match evaluate(one, find)? {
                    Found::Users(users) => found.extend(users),
                    Found::Unknown => return Ok(Found::Unknown),
                }
            }
            Found::Users(found)
        }
        Filter::Equality(description, value) => {
            let (base, options) = match description.split_once(';') {
                Some((base, options)) => (base, Some(options)),
                None => (description.as_ref(), None),
            };
            if base.eq_ignore_ascii_case("userCertificate")
                && options.is_none_or(|options| options.eq_ignore_ascii_case("binary"))
            {
                return Ok(Found::Users(find(&crate::certificate::published(value))?));
            }
            match (Attr::of(base), options) {
                (Some(attr), None) if value.is_ascii() => Found::Users(find(&attribute_key(attr, value))?),
                _ => Found::Unknown,
            }
        }
        _ => Found::Unknown,
    })
}

fn prefixed(rule: &str) -> (Option<&str>, &str) {
    let Some(at) = rule.find(':') else {
        return (None, rule);
    };
    if at == 0 {
        return (None, &rule[1..]);
    }
    let head = &rule[..at];
    if head.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()) {
        (Some(head), &rule[at + 1..])
    } else {
        (None, rule)
    }
}

fn matching_rule(text: &str) -> Option<Matching> {
    let (kind, rest) = prefixed(text);
    if kind.is_some_and(|kind| kind != "KRB5") {
        return None;
    }
    let (any, mut rest) = if let Some(rest) = rest.strip_prefix("&&") {
        (false, rest)
    } else if let Some(rest) = rest.strip_prefix("||") {
        (true, rest)
    } else {
        (false, rest)
    };
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let after = rest.strip_prefix('<')?;
        if let Some(after) = after.strip_prefix("ISSUER>") {
            let (value, after) = component(after)?;
            parts.push(pattern(value).map_or(Part::Unknown, Part::Issuer));
            rest = after;
        } else if let Some(after) = after.strip_prefix("SUBJECT>") {
            let (value, after) = component(after)?;
            parts.push(pattern(value).map_or(Part::Unknown, Part::Subject));
            rest = after;
        } else if let Some(after) = after.strip_prefix("KU>") {
            let (value, after) = component(after)?;
            let mut usage = 0;
            for name in listed(value) {
                usage |= KEY_USAGES
                    .iter()
                    .find(|(known, _)| known.eq_ignore_ascii_case(name))?
                    .1;
            }
            parts.push(Part::Usage(usage));
            rest = after;
        } else if let Some(after) = after.strip_prefix("EKU>") {
            let (value, after) = component(after)?;
            let mut oids = Vec::new();
            for name in listed(value) {
                match EXTENDED_KEY_USAGES
                    .iter()
                    .find(|(known, _)| known.eq_ignore_ascii_case(name))
                {
                    Some((_, oid)) => oids.push((*oid).to_owned()),
                    None if dotted(name) => oids.push(name.to_owned()),
                    None => return None,
                }
            }
            if oids.is_empty() {
                parts.push(Part::Unknown);
            }
            parts.extend(oids.into_iter().map(Part::Extended));
            rest = after;
        } else if let Some(after) = after.strip_prefix("SAN>") {
            let (value, after) = component(after)?;
            parts.push(pattern(value).map_or(Part::Unknown, |pattern| Part::San(Kind::Principal, pattern)));
            rest = after;
        } else {
            let after = after.strip_prefix("SAN:")?;
            let end = after.find('>')?;
            let option = &after[..end];
            let (value, after) = component(&after[end + 1..])?;
            parts.push(san_part(option, value)?);
            rest = after;
        }
    }
    Some(Matching { any, parts })
}

fn san_part(option: &str, value: &str) -> Option<Part> {
    if option.is_empty() {
        return Some(pattern(value).map_or(Part::Unknown, |pattern| Part::San(Kind::Principal, pattern)));
    }
    let known = SAN_OPTIONS.iter().position(|(name, _)| {
        name.len() >= option.len() && name.as_bytes()[..option.len()].eq_ignore_ascii_case(option.as_bytes())
    });
    let Some(at) = known else {
        if !dotted(option) {
            return None;
        }
        return Some(pattern(value).map_or(Part::Unknown, |pattern| Part::Named(option.to_owned(), pattern)));
    };
    Some(match (at, SAN_OPTIONS[at].1) {
        (0, _) => blob(value).map_or(Part::Unknown, Part::Blob),
        (3 | 5, _) => blob(value).map_or(Part::Unknown, |_| Part::Never),
        (12, _) => pattern(value).map_or(Part::Unknown, |_| Part::Never),
        (_, Some(kind)) => pattern(value).map_or(Part::Unknown, |pattern| Part::San(kind, pattern)),
        (_, None) => return None,
    })
}

fn blob(value: &str) -> Option<Vec<u8>> {
    base64::decode(value.as_bytes()).filter(|bytes| !bytes.is_empty())
}

fn component(text: &str) -> Option<(&str, &str)> {
    let end = text.find('<').unwrap_or(text.len());
    (end > 0).then(|| (&text[..end], &text[end..]))
}

fn listed(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(|item| item.trim_matches(|c: char| c == ' ' || ('\t'..='\r').contains(&c)))
        .filter(|item| !item.is_empty())
}

fn dotted(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_digit)
        && bytes.iter().all(|b| b.is_ascii_digit() || *b == b'.')
        && bytes.contains(&b'.')
        && bytes.last().is_some_and(u8::is_ascii_digit)
}

impl Matching {
    fn test(&self, content: &Content) -> Option<bool> {
        if self.parts.is_empty() {
            return Some(false);
        }
        let mut unknown = false;
        for part in &self.parts {
            match (part.test(content), self.any) {
                (Some(true), true) => return Some(true),
                (Some(false), false) => return Some(false),
                (None, _) => unknown = true,
                _ => {}
            }
        }
        if unknown { None } else { Some(!self.any) }
    }
}

impl Part {
    fn test(&self, content: &Content) -> Option<bool> {
        match self {
            Part::Issuer(pattern) => pattern.test(dn(&content.issuer, Conversion::NssLdap).as_bytes()),
            Part::Subject(pattern) => pattern.test(dn(&content.subject, Conversion::NssLdap).as_bytes()),
            Part::Usage(usage) => Some(content.usage & usage == *usage),
            Part::Extended(oid) => Some(content.extended.iter().any(|held| held == oid)),
            Part::San(Kind::Ip, _) => content.texts(Kind::Ip).next().map_or(Some(false), |_| None),
            Part::San(kind, pattern) => every(content.texts(*kind).map(|text| pattern.test(&text))),
            Part::Named(oid, pattern) => every(content.sans.iter().filter_map(|item| match item {
                Item::Other(held, value) if held == oid => Some(pattern.test(until_nul(value))),
                _ => None,
            })),
            Part::Blob(wanted) => every(content.sans.iter().filter_map(|item| match item {
                Item::Other(_, value) => Some(Some(contains(value, wanted))),
                _ => None,
            })),
            Part::Never => Some(false),
            Part::Unknown => None,
        }
    }
}

fn every(results: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut any = false;
    let mut unknown = false;
    for result in results {
        match result {
            Some(false) => return Some(false),
            Some(true) => any = true,
            None => unknown = true,
        }
    }
    if unknown { None } else { Some(any) }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !haystack.is_empty() && haystack.windows(needle.len()).any(|window| window == needle)
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

impl Pattern {
    fn test(&self, text: &[u8]) -> Option<bool> {
        if (self.ascii && !text.is_ascii()) || (self.anchored && text.contains(&b'\n')) {
            return None;
        }
        Some(self.regex.is_match(std::str::from_utf8(text).ok()?))
    }
}

fn pattern(text: &str) -> Option<Pattern> {
    let mut parser = Posix {
        chars: text.chars().collect(),
        at: 0,
        out: String::from("(?s)"),
        ascii: false,
        anchored: false,
    };
    parser.alternation()?;
    if parser.at != parser.chars.len() {
        return None;
    }
    Some(Pattern {
        regex: Regex::new(&parser.out).ok()?,
        ascii: parser.ascii,
        anchored: parser.anchored,
    })
}

struct Posix {
    chars: Vec<char>,
    at: usize,
    out: String,
    ascii: bool,
    anchored: bool,
}

impl Posix {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.at).copied()
    }

    fn alternation(&mut self) -> Option<()> {
        self.branch()?;
        while self.peek() == Some('|') {
            self.at += 1;
            self.out.push('|');
            self.branch()?;
        }
        Some(())
    }

    fn branch(&mut self) -> Option<()> {
        let mut pieces = 0;
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            self.piece()?;
            pieces += 1;
        }
        (pieces > 0).then_some(())
    }

    fn piece(&mut self) -> Option<()> {
        let c = self.peek()?;
        let repeatable = match c {
            '(' => {
                self.at += 1;
                self.out.push_str("(?:");
                self.alternation()?;
                if self.peek() != Some(')') {
                    return None;
                }
                self.at += 1;
                self.out.push(')');
                true
            }
            '.' => {
                self.at += 1;
                self.out.push('.');
                self.ascii = true;
                true
            }
            '^' | '$' => {
                self.at += 1;
                self.out.push(c);
                self.anchored = true;
                false
            }
            '[' => {
                self.bracket()?;
                true
            }
            '\\' => {
                let escaped = *self.chars.get(self.at + 1)?;
                if !".[]()*+?{}|^$\\".contains(escaped) {
                    return None;
                }
                self.at += 2;
                self.out.push_str(&regex::escape(&escaped.to_string()));
                true
            }
            '*' | '+' | '?' | '{' | ']' | '}' => return None,
            c => {
                self.at += 1;
                self.out.push_str(&regex::escape(&c.to_string()));
                c.is_ascii()
            }
        };
        if let Some(repeat) = self.peek().filter(|c| matches!(c, '*' | '+' | '?' | '{')) {
            if !repeatable {
                return None;
            }
            if repeat == '{' {
                self.bound()?;
            } else {
                self.at += 1;
                self.out.push(repeat);
            }
            if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
                return None;
            }
        }
        Some(())
    }

    fn bound(&mut self) -> Option<()> {
        self.at += 1;
        let low = self.number()?;
        let high = if self.peek() == Some(',') {
            self.at += 1;
            if self.peek() == Some('}') {
                None
            } else {
                Some(self.number()?)
            }
        } else {
            Some(low)
        };
        if self.peek() != Some('}') || high.is_some_and(|high| high < low) {
            return None;
        }
        self.at += 1;
        match high {
            Some(high) if high == low => self.out.push_str(&format!("{{{low}}}")),
            Some(high) => self.out.push_str(&format!("{{{low},{high}}}")),
            None => self.out.push_str(&format!("{{{low},}}")),
        }
        Some(())
    }

    fn number(&mut self) -> Option<u32> {
        let start = self.at;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.at += 1;
        }
        let text: String = self.chars[start..self.at].iter().collect();
        text.parse().ok().filter(|n| *n <= 255)
    }

    fn bracket(&mut self) -> Option<()> {
        self.at += 1;
        self.ascii = true;
        self.out.push('[');
        if self.peek() == Some('^') {
            self.at += 1;
            self.out.push('^');
        }
        let mut items = 0;
        loop {
            let c = self.peek()?;
            if c == ']' {
                if items == 0 {
                    return None;
                }
                self.at += 1;
                self.out.push(']');
                return Some(());
            }
            if c == '[' {
                let rest: String = self.chars[self.at..].iter().collect();
                let class = [
                    "alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space",
                    "upper", "xdigit",
                ]
                .into_iter()
                .find(|class| rest.starts_with(&format!("[:{class}:]")))?;
                self.at += class.len() + 4;
                self.out.push_str(&format!("[:{class}:]"));
                items += 1;
                continue;
            }
            if c == '\\' || !c.is_ascii() || c.is_ascii_control() {
                return None;
            }
            if self.chars.get(self.at + 1) == Some(&'-')
                && self.chars.get(self.at + 2).is_some_and(|end| *end != ']')
            {
                let end = self.chars[self.at + 2];
                let same = (c.is_ascii_digit() && end.is_ascii_digit())
                    || (c.is_ascii_lowercase() && end.is_ascii_lowercase())
                    || (c.is_ascii_uppercase() && end.is_ascii_uppercase());
                if !same || end < c {
                    return None;
                }
                self.at += 3;
                self.out.push_str(&format!("{c}-{end}"));
                items += 1;
                continue;
            }
            if c == '-' && items != 0 && self.chars.get(self.at + 1) != Some(&']') {
                return None;
            }
            self.at += 1;
            if "\\]^-[&~".contains(c) {
                self.out.push('\\');
            }
            self.out.push(c);
            items += 1;
        }
    }
}

fn mapping_rule(text: &str) -> Option<Template> {
    let (kind, rest) = prefixed(text);
    let extended = match kind {
        None | Some("LDAP") => false,
        Some("LDAPU1") => true,
        Some(_) => return None,
    };
    let mut pieces = Vec::new();
    let mut held = Vec::new();
    let mut inside = false;
    let bytes = rest.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'{' if inside => return None,
            b'{' if bytes.get(at + 1) == Some(&b'{') => {
                held.push(b'{');
                at += 2;
            }
            b'{' => {
                if !held.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut held)));
                }
                inside = true;
                at += 1;
            }
            b'}' if bytes.get(at + 1) == Some(&b'}') => {
                if inside {
                    return None;
                }
                held.push(b'}');
                at += 2;
            }
            b'}' => {
                let template = String::from_utf8(std::mem::take(&mut held)).ok()?;
                pieces.push(Piece::Field(field(&template, extended)?));
                inside = false;
                at += 1;
            }
            byte => {
                held.push(byte);
                at += 1;
            }
        }
    }
    if inside {
        return None;
    }
    if !held.is_empty() {
        pieces.push(Piece::Text(held));
    }
    Some(Template { pieces })
}

fn field(template: &str, extended: bool) -> Option<Field> {
    let dot = template.find('.');
    let bang = template.find('!');
    if dot.is_some_and(|dot| template[dot + 1..].contains('.')) {
        return None;
    }
    if dot == Some(0) || bang == Some(0) {
        return None;
    }
    let conversion = bang
        .map(|bang| &template[bang + 1..])
        .filter(|conversion| !conversion.is_empty());
    let attribute = dot.and_then(|dot| {
        let end = bang.filter(|bang| *bang > dot).unwrap_or(template.len());
        Some(&template[dot + 1..end]).filter(|attribute| !attribute.is_empty() && !attribute.starts_with('!'))
    });
    let name = &template[..dot.or(bang).unwrap_or(template.len())];
    base_field(name, attribute, conversion).or_else(|| {
        if extended {
            extended_field(name, attribute, conversion)
        } else {
            None
        }
    })
}

fn base_field(name: &str, attribute: Option<&str>, conversion: Option<&str>) -> Option<Field> {
    let short = match attribute {
        None => false,
        Some("short_name") => true,
        Some(_) => return None,
    };
    let dn = |conversion: Option<&str>| -> Option<Conversion> {
        Some(match conversion {
            None | Some("nss" | "nss_ldap") => Conversion::NssLdap,
            Some("ad_ldap") => Conversion::AdLdap,
            Some("nss_x500") => Conversion::NssX500,
            Some("ad" | "ad_x500") => Conversion::AdX500,
            Some(_) => return None,
        })
    };
    let named = |kind: Kind, allowed: bool| -> Option<Field> {
        if conversion.is_some() || (short && !allowed) {
            return None;
        }
        Some(Field::San(kind, short))
    };
    match name {
        "issuer_dn" if !short => Some(Field::Issuer(dn(conversion)?)),
        "subject_dn" if !short => Some(Field::Subject(dn(conversion)?)),
        "cert" if !short => match conversion {
            None | Some("bin") => Some(Field::Bin),
            Some("base64") => Some(Field::Base64),
            Some(_) => None,
        },
        "subject_rfc822_name" => named(Kind::Rfc822, true),
        "subject_dns_name" => named(Kind::Dns, true),
        "subject_pkinit_principal" => named(Kind::Pkinit, true),
        "subject_nt_principal" => named(Kind::Nt, true),
        "subject_principal" => named(Kind::Principal, true),
        "subject_uri" => named(Kind::Uri, false),
        "subject_ip_address" => named(Kind::Ip, false),
        "subject_registered_id" => named(Kind::Registered, false),
        "subject_directory_name" => named(Kind::Directory, false),
        "subject_x400_address" | "subject_ediparty_name" if !short && conversion.is_none() => {
            Some(Field::Missing)
        }
        _ => None,
    }
}

fn extended_field(name: &str, attribute: Option<&str>, conversion: Option<&str>) -> Option<Field> {
    match name {
        "serial_number" if attribute.is_none() => Some(Field::Serial(hex_conversion(conversion, true)?)),
        "subject_key_id" if attribute.is_none() => Some(Field::KeyId(hex_conversion(conversion, false)?)),
        "cert" if attribute.is_none() => {
            let conversion = conversion?;
            let (digest, flags) = match conversion.find('_') {
                Some(at) => (&conversion[..at], Some(&conversion[at + 1..])),
                None => (conversion, None),
            };
            if !listed_digest(digest) {
                return None;
            }
            Some(Field::Digest(digest.to_owned(), hex_flags(flags)?))
        }
        "subject_dn_component" | "issuer_dn_component" if conversion.is_none() => {
            let (name_of, number) = match attribute {
                None => (None, 0),
                Some(spec) => match spec.find('[') {
                    None => (Some(spec.to_owned()), 0),
                    Some(open) => {
                        let inner = spec[open + 1..].strip_suffix(']')?;
                        if inner.is_empty() || inner.contains(']') {
                            return None;
                        }
                        ((open > 0).then(|| spec[..open].to_owned()), c_number(inner)?)
                    }
                },
            };
            Some(Field::Component(name == "issuer_dn_component", name_of, number))
        }
        "sid" if conversion.is_none() => match attribute {
            None => Some(Field::Sid(false)),
            Some("rid") => Some(Field::Sid(true)),
            Some(_) => None,
        },
        _ => None,
    }
}

fn listed_digest(name: &str) -> bool {
    const ALIASES: [&str; 4] = ["ssl3-md5", "ssl3-sha1", "ripemd", "rmd160"];
    if name.to_ascii_lowercase().contains("rsa") {
        return false;
    }
    let Some(digest) = MessageDigest::from_name(name) else {
        return false;
    };
    let nid = digest.type_();
    let listed = [nid.long_name().ok(), nid.short_name().ok()]
        .into_iter()
        .flatten()
        .chain(ALIASES)
        .any(|known| known.eq_ignore_ascii_case(name));
    let fetched = hash(digest, &[]).is_ok();
    drop(openssl::error::ErrorStack::get());
    listed && fetched
}

fn c_number(text: &str) -> Option<i32> {
    let text = text.trim_start_matches(|c: char| c == ' ' || ('\t'..='\r').contains(&c));
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: i64 = digits.parse().ok()?;
    let value = if negative { -value } else { value };
    i32::try_from(value).ok().filter(|n| *n != 0)
}

fn hex_conversion(conversion: Option<&str>, decimal: bool) -> Option<Hex> {
    let Some(conversion) = conversion else {
        return Some(Hex::default());
    };
    let (head, flags) = match conversion.find('_') {
        Some(at) => (&conversion[..at], Some(&conversion[at + 1..])),
        None => (conversion, None),
    };
    if head.len() != 3 {
        return None;
    }
    if head.eq_ignore_ascii_case("hex") {
        return hex_flags(flags);
    }
    (decimal && flags.is_none() && head.eq_ignore_ascii_case("dec")).then_some(Hex {
        decimal: true,
        ..Hex::default()
    })
}

fn hex_flags(flags: Option<&str>) -> Option<Hex> {
    let mut hex = Hex::default();
    for flag in flags.unwrap_or_default().chars() {
        match flag.to_ascii_lowercase() {
            'u' => hex.upper = true,
            'c' => hex.colon = true,
            'r' => hex.reverse = true,
            _ => return None,
        }
    }
    Some(hex)
}

impl Template {
    fn expand(&self, content: &Content) -> std::result::Result<Vec<u8>, Problem> {
        let mut out = Vec::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => out.extend_from_slice(text),
                Piece::Field(Field::Bin) => {
                    for byte in &content.der {
                        out.extend_from_slice(format!("\\{byte:02x}").as_bytes());
                    }
                }
                Piece::Field(field) => out.extend(sanitized(&content.value(field)?)),
            }
        }
        Ok(out)
    }
}

fn sanitized(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &byte in value {
        match byte {
            b'\t' => out.extend_from_slice(b"\\09"),
            b' ' => out.extend_from_slice(b"\\20"),
            b'*' => out.extend_from_slice(b"\\2a"),
            b'(' => out.extend_from_slice(b"\\28"),
            b')' => out.extend_from_slice(b"\\29"),
            b'\\' => out.extend_from_slice(b"\\5c"),
            b'\r' => out.extend_from_slice(b"\\0d"),
            b'\n' => out.extend_from_slice(b"\\0a"),
            byte => out.push(byte),
        }
    }
    out
}

fn hexed(bytes: &[u8], hex: Hex) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    if hex.reverse {
        bytes.reverse();
    }
    let parts: Vec<String> = bytes
        .iter()
        .map(|byte| {
            if hex.upper {
                format!("{byte:02X}")
            } else {
                format!("{byte:02x}")
            }
        })
        .collect();
    parts.join(if hex.colon { ":" } else { "" }).into_bytes()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    Other(String, Vec<u8>),
    Text(Kind, Vec<u8>),
    Directory(Vec<String>),
}

/// What a certificate holds, read the way the rules see it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Content {
    issuer: Vec<String>,
    subject: Vec<String>,
    usage: u32,
    extended: Vec<String>,
    sans: Vec<Item>,
    serial: Vec<u8>,
    decimal: String,
    key_id: Vec<u8>,
    sid: Option<Vec<u8>>,
    der: Vec<u8>,
}

impl Content {
    fn texts(&self, kind: Kind) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.sans.iter().filter_map(move |item| match item {
            Item::Text(held, text) if *held == kind => Some(text.clone()),
            Item::Directory(rdns) if kind == Kind::Directory => {
                Some(dn(rdns, Conversion::NssLdap).into_bytes())
            }
            _ => None,
        })
    }

    fn value(&self, field: &Field) -> std::result::Result<Vec<u8>, Problem> {
        match field {
            Field::Issuer(conversion) => Ok(dn(&self.issuer, *conversion).into_bytes()),
            Field::Subject(conversion) => Ok(dn(&self.subject, *conversion).into_bytes()),
            Field::Bin => unreachable!("the certificate is escaped where it is expanded"),
            Field::Base64 => Ok(base64::encode(&self.der).into_bytes()),
            Field::Digest(name, hex) => {
                let digest = MessageDigest::from_name(name).ok_or(Problem::Failed)?;
                let held = hash(digest, &self.der).map_err(|_| Problem::Failed)?;
                Ok(hexed(&held, *hex))
            }
            Field::San(Kind::Ip, _) => Err(if self.texts(Kind::Ip).next().is_some() {
                Problem::Unknown
            } else {
                Problem::Failed
            }),
            Field::San(kind, short) => {
                let text = self.texts(*kind).next().ok_or(Problem::Failed)?;
                if !short {
                    return Ok(text);
                }
                let at = if *kind == Kind::Dns { b'.' } else { b'@' };
                Ok(text.split(|&b| b == at).next().unwrap_or_default().to_vec())
            }
            Field::Missing => Err(Problem::Failed),
            Field::Serial(hex) if hex.decimal => Ok(self.decimal.clone().into_bytes()),
            Field::Serial(hex) => Ok(hexed(&self.serial, *hex)),
            Field::KeyId(_) if self.key_id.is_empty() => Err(Problem::Failed),
            Field::KeyId(hex) => Ok(hexed(&self.key_id, *hex)),
            Field::Component(issuer, name, number) => {
                let rdns = if *issuer { &self.issuer } else { &self.subject };
                component_of(rdns, name.as_deref(), *number).map(String::into_bytes)
            }
            Field::Sid(rid) => match (&self.sid, *rid) {
                (None, false) => Err(Problem::Failed),
                (None, true) => Err(Problem::Unknown),
                (Some(sid), false) => Ok(sid.clone()),
                (Some(sid), true) => {
                    let at = sid.iter().rposition(|&b| b == b'-').ok_or(Problem::Failed)?;
                    if at + 1 == sid.len() {
                        return Err(Problem::Failed);
                    }
                    Ok(sid[at + 1..].to_vec())
                }
            },
        }
    }
}

fn component_of(rdns: &[String], name: Option<&str>, number: i32) -> std::result::Result<String, Problem> {
    let count = rdns.len();
    if count == 0 || number.unsigned_abs() as usize > count {
        return Err(Problem::Failed);
    }
    let split = |rdn: &str| {
        rdn.split_once('=')
            .map(|(held, value)| (held.to_owned(), value.to_owned()))
    };
    if number == 0
        && let Some(name) = name
    {
        for rdn in rdns.iter().rev() {
            let (held, value) = split(rdn).ok_or(Problem::Failed)?;
            if held.eq_ignore_ascii_case(name) {
                return Ok(value);
            }
        }
        return Err(Problem::Failed);
    }
    let at = match number {
        0 => count - 1,
        n if n > 0 => count - n as usize,
        n => n.unsigned_abs() as usize - 1,
    };
    let (held, value) = split(&rdns[at]).ok_or(Problem::Failed)?;
    if name.is_some_and(|name| !held.eq_ignore_ascii_case(name)) {
        return Err(Problem::Failed);
    }
    Ok(value)
}

fn dn(rdns: &[String], conversion: Conversion) -> String {
    let named = |rdn: &String| -> String {
        if matches!(conversion, Conversion::AdLdap | Conversion::AdX500)
            && let Some((name, value)) = rdn.split_once('=')
            && let Some((_, ad)) = AD_NAMES.iter().find(|(nss, _)| *nss == name)
        {
            return format!("{ad}={value}");
        }
        rdn.clone()
    };
    let mut parts: Vec<String> = rdns.iter().map(named).collect();
    if matches!(conversion, Conversion::NssLdap | Conversion::AdLdap) {
        parts.reverse();
    }
    parts.join(",")
}

pub(crate) fn content(der: &[u8]) -> std::result::Result<Content, Problem> {
    let certificate = X509::from_der(der).map_err(|_| Problem::Failed)?;
    let (0x30, body, _) = tlv(der).ok_or(Problem::Failed)? else {
        return Err(Problem::Failed);
    };
    let (0x30, mut tbs, _) = tlv(body).ok_or(Problem::Failed)? else {
        return Err(Problem::Failed);
    };
    let mut fields = Vec::new();
    while let Some((tag, value, rest)) = tlv(tbs) {
        let whole = &tbs[..tbs.len() - rest.len()];
        fields.push((tag, value, whole));
        tbs = rest;
    }
    let skip = usize::from(fields.first().is_some_and(|(tag, _, _)| *tag == 0xa0));
    let name_at = |at: usize| {
        fields
            .get(skip + at)
            .filter(|(tag, _, _)| *tag == 0x30)
            .map(|(_, _, whole)| *whole)
    };
    let issuer = rdns(name_at(2).ok_or(Problem::Failed)?)?;
    let subject = rdns(name_at(4).ok_or(Problem::Failed)?)?;
    let mut seen: Vec<&[u8]> = Vec::new();
    let mut san = None;
    let mut eku = None;
    let mut sid = None;
    if let Some(mut all) = extensions(der) {
        while let Some((0x30, extension, rest)) = tlv(all) {
            all = rest;
            let (0x06, oid, mut fields) = tlv(extension).ok_or(Problem::Failed)? else {
                return Err(Problem::Failed);
            };
            let repeated = seen.contains(&oid);
            seen.push(oid);
            if let Some((0x01, _, after)) = tlv(fields) {
                fields = after;
            }
            let (0x04, value, _) = tlv(fields).ok_or(Problem::Failed)? else {
                return Err(Problem::Failed);
            };
            match oid {
                SAN | EKU if repeated => return Err(Problem::Failed),
                SAN => san = Some(value),
                EKU => eku = Some(value),
                SID_EXTENSION if sid.is_none() => sid = Some(value),
                _ => {}
            }
        }
    }
    let usage = certificate.key_usage().map_or(u32::MAX, |usage| usage.bits());
    let extended = match eku {
        None => Vec::new(),
        Some(value) => {
            let (0x30, mut oids, _) = tlv(value).ok_or(Problem::Failed)? else {
                return Err(Problem::Failed);
            };
            let mut held = Vec::new();
            while let Some((tag, oid, rest)) = tlv(oids) {
                if tag != 0x06 {
                    return Err(Problem::Failed);
                }
                held.push(oid_text(oid).ok_or(Problem::Failed)?);
                oids = rest;
            }
            held
        }
    };
    let sans = match san {
        None => Vec::new(),
        Some(value) => names(value)?,
    };
    let serial = certificate.serial_number().to_bn().map_err(|_| Problem::Failed)?;
    if serial.is_negative() || serial.num_bytes() == 0 {
        return Err(Problem::Failed);
    }
    let decimal = serial.to_dec_str().map_err(|_| Problem::Failed)?.to_string();
    let key_id = certificate
        .subject_key_id()
        .map(|id| id.as_slice().to_vec())
        .unwrap_or_default();
    Ok(Content {
        issuer,
        subject,
        usage,
        extended,
        sans,
        serial: serial.to_vec(),
        decimal,
        key_id,
        sid: sid.map(security_sid).transpose()?,
        der: der.to_vec(),
    })
}

fn security_sid(value: &[u8]) -> std::result::Result<Vec<u8>, Problem> {
    let (0x30, mut entries, _) = tlv(value).ok_or(Problem::Failed)? else {
        return Err(Problem::Failed);
    };
    let mut found = None;
    while let Some((tag, entry, rest)) = tlv(entries) {
        entries = rest;
        if tag != 0xa0 || found.is_some() {
            return Err(Problem::Failed);
        }
        let (0x06, oid, after) = tlv(entry).ok_or(Problem::Failed)? else {
            return Err(Problem::Failed);
        };
        let (0xa0, explicit, _) = tlv(after).ok_or(Problem::Failed)? else {
            return Err(Problem::Failed);
        };
        let (0x04, text, _) = tlv(explicit).ok_or(Problem::Failed)? else {
            return Err(Problem::Failed);
        };
        if oid_text(oid).as_deref() != Some(SID_OBJECT) {
            return Err(Problem::Failed);
        }
        found = Some(until_nul(text).to_vec());
    }
    found.ok_or(Problem::Failed)
}

fn names(value: &[u8]) -> std::result::Result<Vec<Item>, Problem> {
    let (0x30, mut all, _) = tlv(value).ok_or(Problem::Failed)? else {
        return Err(Problem::Failed);
    };
    let mut items = Vec::new();
    while let Some((tag, name, rest)) = tlv(all) {
        all = rest;
        match tag {
            0xa0 => {
                let (0x06, oid, after) = tlv(name).ok_or(Problem::Failed)? else {
                    return Err(Problem::Failed);
                };
                let (0xa0, explicit, _) = tlv(after).ok_or(Problem::Failed)? else {
                    return Err(Problem::Failed);
                };
                let (inner, inner_value, after_value) = tlv(explicit).ok_or(Problem::Failed)?;
                let whole = &explicit[..explicit.len() - after_value.len()];
                let oid = oid_text(oid).ok_or(Problem::Failed)?;
                items.push(Item::Other(oid.clone(), whole.to_vec()));
                let principal = match oid.as_str() {
                    NT_PRINCIPAL if inner == 0x0c => {
                        let text = until_nul(inner_value).to_vec();
                        items.push(Item::Text(Kind::Nt, text.clone()));
                        Some(text)
                    }
                    NT_PRINCIPAL => return Err(Problem::Failed),
                    PKINIT if inner == 0x30 => {
                        let text = krb5_principal(inner_value).ok_or(Problem::Failed)?;
                        items.push(Item::Text(Kind::Pkinit, text.clone()));
                        Some(text)
                    }
                    PKINIT => return Err(Problem::Failed),
                    _ => None,
                };
                if let Some(text) = principal {
                    items.push(Item::Text(Kind::Principal, text));
                }
            }
            0x81 | 0x82 | 0x86 => {
                if name.is_empty() {
                    return Err(Problem::Failed);
                }
                let kind = match tag {
                    0x81 => Kind::Rfc822,
                    0x82 => Kind::Dns,
                    _ => Kind::Uri,
                };
                items.push(Item::Text(kind, until_nul(name).to_vec()));
            }
            0x87 => items.push(Item::Text(Kind::Ip, until_nul(name).to_vec())),
            0x88 => items.push(Item::Text(
                Kind::Registered,
                oid_text(name).ok_or(Problem::Failed)?.into_bytes(),
            )),
            0xa4 => items.push(Item::Directory(rdns(name)?)),
            _ => return Err(Problem::Failed),
        }
    }
    items.reverse();
    Ok(items)
}

fn krb5_principal(sequence: &[u8]) -> Option<Vec<u8>> {
    let (0xa0, realm, rest) = tlv(sequence)? else {
        return None;
    };
    let (0x1b, realm, _) = tlv(realm)? else {
        return None;
    };
    let (0xa1, principal, rest) = tlv(rest)? else {
        return None;
    };
    if !rest.is_empty() {
        return None;
    }
    let (0x30, principal, _) = tlv(principal)? else {
        return None;
    };
    let (0xa0, name_type, rest) = tlv(principal)? else {
        return None;
    };
    let (0x02, _, _) = tlv(name_type)? else {
        return None;
    };
    let (0xa1, strings, rest) = tlv(rest)? else {
        return None;
    };
    if !rest.is_empty() {
        return None;
    }
    let (0x30, mut strings, _) = tlv(strings)? else {
        return None;
    };
    let mut text = Vec::new();
    let mut count = 0;
    while let Some((tag, part, after)) = tlv(strings) {
        if tag != 0x1b {
            return None;
        }
        if count > 0 {
            text.push(b'/');
        }
        text.extend_from_slice(until_nul(part));
        count += 1;
        strings = after;
    }
    if count == 0 {
        return None;
    }
    text.push(b'@');
    text.extend_from_slice(until_nul(realm));
    Some(text)
}

fn oid_text(oid: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut value: u128 = 0;
    let mut pending = false;
    for &byte in oid {
        if !pending && byte == 0x80 {
            return None;
        }
        value = value.checked_mul(128)? | u128::from(byte & 0x7f);
        pending = byte & 0x80 != 0;
        if !pending {
            arcs.push(value);
            value = 0;
        }
    }
    if pending || arcs.is_empty() {
        return None;
    }
    let first = arcs[0];
    let (a, b) = match first {
        0..40 => (0, first),
        40..80 => (1, first - 40),
        _ => (2, first - 80),
    };
    let mut text = format!("{a}.{b}");
    for arc in &arcs[1..] {
        text.push_str(&format!(".{arc}"));
    }
    Some(text)
}

fn rdns(name: &[u8]) -> std::result::Result<Vec<String>, Problem> {
    let (0x30, mut sets, _) = tlv(name).ok_or(Problem::Failed)? else {
        return Err(Problem::Failed);
    };
    let mut rdns = Vec::new();
    while let Some((0x31, mut set, rest)) = tlv(sets) {
        sets = rest;
        while let Some((0x30, value, after)) = tlv(set) {
            set = after;
            let (0x06, oid, rest) = tlv(value).ok_or(Problem::Failed)? else {
                return Err(Problem::Failed);
            };
            let (tag, content, _) = tlv(rest).ok_or(Problem::Failed)?;
            let whole = &rest[..rest.len() - tlv(rest).map_or(0, |(_, _, after)| after.len())];
            let text = rendered(tag, content, whole)?;
            if text.is_empty() {
                return Err(Problem::Failed);
            }
            rdns.push(format!("{}={text}", attribute_name(oid)?));
        }
        if !set.is_empty() {
            return Err(Problem::Failed);
        }
    }
    if !sets.is_empty() {
        return Err(Problem::Failed);
    }
    Ok(rdns)
}

fn attribute_name(oid: &[u8]) -> std::result::Result<String, Problem> {
    let dotted = oid_text(oid).ok_or(Problem::Failed)?;
    let short = Asn1Object::from_str(&dotted)
        .ok()
        .and_then(|object| object.nid().short_name().ok().map(str::to_owned))
        .unwrap_or_else(|| "UNDEF".to_owned());
    Ok(NSS_NAMES
        .iter()
        .find(|(openssl, _)| *openssl == short)
        .map_or(short.clone(), |(_, nss)| (*nss).to_owned()))
}

fn rendered(tag: u8, content: &[u8], whole: &[u8]) -> std::result::Result<String, Problem> {
    let chars: Vec<u32> = match tag {
        0x0c => std::str::from_utf8(content)
            .map_err(|_| Problem::Failed)?
            .chars()
            .map(u32::from)
            .collect(),
        0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1a => content.iter().map(|&b| u32::from(b)).collect(),
        0x1c => {
            if !content.len().is_multiple_of(4) {
                return Err(Problem::Failed);
            }
            content
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_be_bytes(*c))
                .collect()
        }
        0x1e => {
            if !content.len().is_multiple_of(2) {
                return Err(Problem::Failed);
            }
            content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u32::from(u16::from_be_bytes(*c)))
                .collect()
        }
        tag if tag & 0xc0 == 0 && tag & 0x1f != 0x1f => {
            let mut text = String::from("#");
            for byte in whole {
                text.push_str(&format!("{byte:02X}"));
            }
            return Ok(text);
        }
        _ => return Err(Problem::Unknown),
    };
    let mut text = String::new();
    let last = chars.len().saturating_sub(1);
    for (at, code) in chars.iter().enumerate() {
        let Some(c) = char::from_u32(*code) else {
            continue;
        };
        let first = at == 0 && chars.len() > 1;
        let mut utf8 = [0; 4];
        for &byte in c.encode_utf8(&mut utf8).as_bytes() {
            if !(0x20..0x7f).contains(&byte) {
                text.push_str(&format!("\\{byte:02X}"));
            } else if b",+\"\\<>;".contains(&byte)
                || (first && (byte == b'#' || byte == b' '))
                || (at == last && byte == b' ')
            {
                text.push('\\');
                text.push(char::from(byte));
            } else {
                text.push(char::from(byte));
            }
        }
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use openssl::asn1::{Asn1Integer, Asn1OctetString, Asn1Time};
    use openssl::bn::BigNum;
    use openssl::ec::{EcGroup, EcKey};
    use openssl::nid::Nid;
    use openssl::pkey::PKey;
    use openssl::x509::{X509Builder, X509Extension, X509Name};

    use super::*;

    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];
    const ST: &[u8] = &[0x55, 0x04, 0x08];
    const GIVEN: &[u8] = &[0x55, 0x04, 0x2a];
    const DC: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19];
    const UID: &[u8] = &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01];
    const EMAIL: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01];
    const UNNAMED: &[u8] = &[0x2a, 0x03, 0x04];
    const NT_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x14, 0x02, 0x03];
    const PKINIT_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x02, 0x02];
    const SID_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x19, 0x02, 0x01];
    const CLIENT_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
    const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            n @ 0..=0x7f => out.push(n as u8),
            n @ 0x80..=0xff => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    fn name(atvs: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut sets = Vec::new();
        for (oid, tag, value) in atvs {
            let atv = der(0x30, &[der(0x06, oid), der(*tag, value)].concat());
            sets.extend(der(0x31, &atv));
        }
        der(0x30, &sets)
    }

    fn issuer() -> Vec<u8> {
        name(&[
            (DC, 0x16, b"com"),
            (DC, 0x16, b"example"),
            (CN, 0x0c, b"Example CA"),
        ])
    }

    fn subject() -> Vec<u8> {
        name(&[
            (DC, 0x16, b"com"),
            (DC, 0x16, b"example"),
            (O, 0x0c, b"Example"),
            (UID, 0x0c, b"alice"),
            (CN, 0x0c, b"Alice"),
        ])
    }

    fn usage(bits: &[u8]) -> (&'static str, Vec<u8>) {
        ("2.5.29.15", der(0x03, bits))
    }

    fn extended(oids: &[&[u8]]) -> (&'static str, Vec<u8>) {
        (
            "2.5.29.37",
            der(
                0x30,
                &oids.iter().flat_map(|oid| der(0x06, oid)).collect::<Vec<_>>(),
            ),
        )
    }

    fn other_name(oid: &[u8], value: &[u8]) -> Vec<u8> {
        der(0xa0, &[der(0x06, oid), der(0xa0, value)].concat())
    }

    fn pkinit(realm: &str, names: &[&str]) -> Vec<u8> {
        let strings: Vec<u8> = names.iter().flat_map(|name| der(0x1b, name.as_bytes())).collect();
        let principal = der(
            0x30,
            &[der(0xa0, &der(0x02, &[1])), der(0xa1, &der(0x30, &strings))].concat(),
        );
        der(
            0x30,
            &[der(0xa0, &der(0x1b, realm.as_bytes())), der(0xa1, &principal)].concat(),
        )
    }

    fn sans(names: &[Vec<u8>]) -> (&'static str, Vec<u8>) {
        ("2.5.29.17", der(0x30, &names.concat()))
    }

    fn security(sids: &[&str]) -> (&'static str, Vec<u8>) {
        let entries: Vec<u8> = sids
            .iter()
            .flat_map(|sid| {
                der(
                    0xa0,
                    &[der(0x06, SID_OID), der(0xa0, &der(0x04, sid.as_bytes()))].concat(),
                )
            })
            .collect();
        ("1.3.6.1.4.1.311.25.2", der(0x30, &entries))
    }

    fn certificate_of(
        issuer: &[u8],
        subject: &[u8],
        serial: &[u8],
        extensions: &[(&str, Vec<u8>)],
    ) -> Vec<u8> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        builder
            .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_slice(serial).unwrap()).unwrap())
            .unwrap();
        builder
            .set_issuer_name(&X509Name::from_der(issuer).unwrap())
            .unwrap();
        builder
            .set_subject_name(&X509Name::from_der(subject).unwrap())
            .unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        for (oid, value) in extensions {
            let oid = Asn1Object::from_str(oid).unwrap();
            let value = Asn1OctetString::new_from_bytes(value).unwrap();
            builder
                .append_extension(X509Extension::new_from_der(&oid, false, &value).unwrap())
                .unwrap();
        }
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        builder.build().to_der().unwrap()
    }

    fn alice() -> Vec<u8> {
        certificate_of(
            &issuer(),
            &subject(),
            &[0x01, 0x02, 0xab],
            &[
                usage(&[0x07, 0x80]),
                extended(&[CLIENT_AUTH]),
                ("2.5.29.14", der(0x04, &[0x0a, 0x0b])),
                sans(&[
                    der(0x81, b"first@example.com"),
                    der(0x81, b"second@example.com"),
                    der(0x82, b"host.example.com"),
                    der(0x86, b"urn:x"),
                    other_name(NT_OID, &der(0x0c, b"nt@AD.EXAMPLE")),
                    other_name(PKINIT_OID, &pkinit("IPA.EXAMPLE", &["host", "pk"])),
                ]),
                security(&["S-1-5-21-1-2-3-1104"]),
            ],
        )
    }

    fn matched(rule: &str, content: &Content) -> Option<bool> {
        matching_rule(rule).expect("a matching rule").test(content)
    }

    fn expanded(rule: &str, content: &Content) -> std::result::Result<String, Problem> {
        let template = mapping_rule(rule).expect("a mapping rule");
        template
            .expand(content)
            .map(|filter| String::from_utf8(filter).unwrap())
    }

    fn rendered_name(atvs: &[(&[u8], u8, &[u8])]) -> std::result::Result<Vec<String>, Problem> {
        rdns(&name(atvs))
    }

    // sss-certmap(5), MATCHING RULE, <SUBJECT>: RFC 4514, most specific first.
    #[test]
    fn a_name_reads_as_rfc_4514_writes_it() {
        let rdns =
            rendered_name(&[(DC, 0x16, b"com"), (DC, 0x16, b"example"), (CN, 0x0c, b"Ab, Cd")]).unwrap();
        assert_eq!(rdns, ["DC=com", "DC=example", "CN=Ab\\, Cd"]);
        assert_eq!(dn(&rdns, Conversion::NssLdap), "CN=Ab\\, Cd,DC=example,DC=com");
        assert_eq!(dn(&rdns, Conversion::NssX500), "DC=com,DC=example,CN=Ab\\, Cd");
    }

    // RFC 4514 2.4, as the string conversion of the reference implementation applies it.
    #[test]
    fn values_are_escaped_where_rfc_4514_says() {
        let one = |tag: u8, value: &[u8]| rendered_name(&[(CN, tag, value)]).map(|mut rdns| rdns.remove(0));
        assert_eq!(one(0x0c, b"#a").unwrap(), "CN=\\#a");
        assert_eq!(one(0x0c, b" a").unwrap(), "CN=\\ a");
        assert_eq!(one(0x0c, b"a ").unwrap(), "CN=a\\ ");
        assert_eq!(one(0x0c, b"a#").unwrap(), "CN=a#");
        assert_eq!(one(0x0c, b"#").unwrap(), "CN=#");
        assert_eq!(one(0x0c, b" ").unwrap(), "CN=\\ ");
        assert_eq!(
            one(0x0c, br#"a+b;c<d>e"f\g"#).unwrap(),
            r#"CN=a\+b\;c\<d\>e\"f\\g"#
        );
        assert_eq!(one(0x0c, "é".as_bytes()).unwrap(), "CN=\\C3\\A9");
        assert_eq!(one(0x1e, &[0x00, 0xe9]).unwrap(), "CN=\\C3\\A9");
        assert_eq!(one(0x14, &[0xe9]).unwrap(), "CN=\\C3\\A9");
        assert_eq!(one(0x0c, b"a\nb").unwrap(), "CN=a\\0Ab");
        assert_eq!(one(0x04, b"ab").unwrap(), "CN=#04026162");
        assert_eq!(one(0x0c, b""), Err(Problem::Failed));
        assert_eq!(one(0x0c, &[0xff]), Err(Problem::Failed));
        assert_eq!(one(0x1e, &[0x00]), Err(Problem::Failed));
    }

    // sss-certmap(5), MAPPING RULE, {issuer_dn[!((ad|ad_x500)|ad_ldap|nss_x500|(nss|nss_ldap))]}.
    #[test]
    fn names_are_converted_as_their_template_asks() {
        let rdns = rendered_name(&[
            (DC, 0x16, b"com"),
            (ST, 0x0c, b"Bavaria"),
            (GIVEN, 0x0c, b"Ann"),
            (EMAIL, 0x16, b"ann@example.com"),
            (UNNAMED, 0x0c, b"x"),
        ])
        .unwrap();
        assert_eq!(
            rdns,
            [
                "DC=com",
                "ST=Bavaria",
                "givenName=Ann",
                "E=ann@example.com",
                "UNDEF=x"
            ]
        );
        assert_eq!(
            dn(&rdns, Conversion::NssLdap),
            "UNDEF=x,E=ann@example.com,givenName=Ann,ST=Bavaria,DC=com"
        );
        assert_eq!(
            dn(&rdns, Conversion::AdX500),
            "DC=com,S=Bavaria,G=Ann,E=ann@example.com,UNDEF=x"
        );
        assert_eq!(
            dn(&rdns, Conversion::AdLdap),
            "UNDEF=x,E=ann@example.com,G=Ann,S=Bavaria,DC=com"
        );
        let content = content(&alice()).unwrap();
        assert_eq!(
            expanded(
                "(ipacertmapdata=X509:<I>{issuer_dn!nss_x500}<S>{subject_dn!nss_x500})",
                &content
            )
            .unwrap(),
            "(ipacertmapdata=X509:<I>DC=com,DC=example,CN=Example\\20CA\
             <S>DC=com,DC=example,O=Example,UID=alice,CN=Alice)"
        );
        assert_eq!(
            expanded("(x={issuer_dn})", &content).unwrap(),
            "(x=CN=Example\\20CA,DC=example,DC=com)"
        );
        assert_eq!(
            expanded("(x={subject_dn!ad_ldap})", &content).unwrap(),
            "(x=CN=Alice,OID.0.9.2342.19200300.100.1.1=alice,O=Example,DC=example,DC=com)"
        );
    }

    // sss-certmap(5), MAPPING RULE, {cert[!(bin|base64)]}.
    #[test]
    fn a_certificate_goes_into_a_filter_whole() {
        let der = alice();
        let content = content(&der).unwrap();
        let escaped: String = der.iter().map(|byte| format!("\\{byte:02x}")).collect();
        assert_eq!(
            expanded("LDAP:(userCertificate;binary={cert!bin})", &content).unwrap(),
            format!("(userCertificate;binary={escaped})")
        );
        assert_eq!(
            expanded("(userCertificate;binary={cert})", &content).unwrap(),
            format!("(userCertificate;binary={escaped})")
        );
        assert_eq!(
            expanded("(c={cert!base64})", &content).unwrap(),
            format!("(c={})", openssl::base64::encode_block(&der))
        );
    }

    // sss-certmap(5), MAPPING RULE, {subject_rfc822_name[.short_name]} to {subject_registered_id}.
    #[test]
    fn a_name_template_takes_the_last_name_of_its_kind() {
        let content = content(&alice()).unwrap();
        let expand = |template: &str| expanded(&format!("(a={template})"), &content);
        assert_eq!(expand("{subject_rfc822_name}").unwrap(), "(a=second@example.com)");
        assert_eq!(expand("{subject_rfc822_name.short_name}").unwrap(), "(a=second)");
        assert_eq!(expand("{subject_dns_name}").unwrap(), "(a=host.example.com)");
        assert_eq!(expand("{subject_dns_name.short_name}").unwrap(), "(a=host)");
        assert_eq!(expand("{subject_uri}").unwrap(), "(a=urn:x)");
        assert_eq!(expand("{subject_nt_principal}").unwrap(), "(a=nt@AD.EXAMPLE)");
        assert_eq!(expand("{subject_nt_principal.short_name}").unwrap(), "(a=nt)");
        assert_eq!(
            expand("{subject_pkinit_principal}").unwrap(),
            "(a=host/pk@IPA.EXAMPLE)"
        );
        assert_eq!(expand("{subject_principal}").unwrap(), "(a=host/pk@IPA.EXAMPLE)");
        assert_eq!(expand("{subject_principal.short_name}").unwrap(), "(a=host/pk)");
        assert_eq!(expand("{subject_registered_id}"), Err(Problem::Failed));
        assert_eq!(expand("{subject_x400_address}"), Err(Problem::Failed));
    }

    // sss-certmap(5), MAPPING RULE, LDAPU1 extension.
    #[test]
    fn the_ldapu1_templates_want_their_prefix() {
        let content = content(&alice()).unwrap();
        let expand = |template: &str| expanded(&format!("LDAPU1:(a={template})"), &content);
        assert!(mapping_rule("(a={serial_number})").is_none());
        assert_eq!(expand("{serial_number}").unwrap(), "(a=0102ab)");
        assert_eq!(expand("{serial_number!hex_uc}").unwrap(), "(a=01:02:AB)");
        assert_eq!(expand("{serial_number!hex_r}").unwrap(), "(a=ab0201)");
        assert_eq!(expand("{serial_number!dec}").unwrap(), "(a=66219)");
        assert_eq!(expand("{subject_key_id!hex_u}").unwrap(), "(a=0A0B)");
        let digest: String = openssl::sha::sha256(&alice_der(&content))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(expand("{cert!sha256}").unwrap(), format!("(a={digest})"));
        assert_eq!(expand("{subject_dn_component}").unwrap(), "(a=Alice)");
        assert_eq!(expand("{subject_dn_component.uid}").unwrap(), "(a=alice)");
        assert_eq!(expand("{subject_dn_component.[2]}").unwrap(), "(a=alice)");
        assert_eq!(expand("{subject_dn_component.[-1]}").unwrap(), "(a=com)");
        assert_eq!(expand("{subject_dn_component.O[3]}").unwrap(), "(a=Example)");
        assert_eq!(expand("{subject_dn_component.O[2]}"), Err(Problem::Failed));
        assert_eq!(expand("{issuer_dn_component.[-2]}").unwrap(), "(a=example)");
        assert_eq!(expand("{sid}").unwrap(), "(a=S-1-5-21-1-2-3-1104)");
        assert_eq!(expand("{sid.rid}").unwrap(), "(a=1104)");
        assert!(mapping_rule("LDAPU1:(a={subject_dn_component.[0]})").is_none());
        assert!(mapping_rule("LDAPU1:(a={serial_number!hex_x})").is_none());
        assert!(mapping_rule("LDAPU1:(a={cert!nosuchdigest})").is_none());
    }

    // sss-certmap(5), MAPPING RULE, LDAPU1 extension: the digest of {cert!digest} is one that OpenSSL
    // supports. sssd takes it from the names that OpenSSL lists for its digests, in either case, and leaves
    // out the names of RSA signatures. A name that only a provider gives a digest, such as SHA2-256, is not
    // listed.
    #[test]
    fn a_digest_is_one_of_the_names_that_sssd_lists() {
        for listed in ["sha256", "SHA256", "sha1", "sha512_u", "SHA3-256_cr", "ssl3-sha1"] {
            assert!(
                mapping_rule(&format!("LDAPU1:(a={{cert!{listed}}})")).is_some(),
                "{listed}"
            );
        }
        for unlisted in ["RSA-SHA256", "sha256WithRSAEncryption", "SHA2-256", "SHA-256"] {
            assert!(
                mapping_rule(&format!("LDAPU1:(a={{cert!{unlisted}}})")).is_none(),
                "{unlisted}"
            );
        }
    }

    fn alice_der(content: &Content) -> Vec<u8> {
        content.der.clone()
    }

    // sss-certmap(5), MAPPING RULE: templates in curly braces, with '{{' and '}}' for the braces themselves.
    #[test]
    fn a_mapping_rule_is_parsed_as_its_grammar_says() {
        let content = content(&alice()).unwrap();
        assert_eq!(expanded("(cn={{x}})", &content).unwrap(), "(cn={x})");
        for refused in [
            "(cn={issuer_dn)",
            "(cn={issuer_dn!bogus})",
            "(cn={subject_uri.short_name})",
            "(cn={cert!sha256})",
            "(cn={})",
            "(cn={a.b.c})",
            "LDAPU1:(cn={subject_dn_component.a.b})",
            "(cn={issuer_dn!!nss})",
            "LDAPX:(cn=x)",
        ] {
            assert!(mapping_rule(refused).is_none(), "{refused}");
        }
    }

    // sss-certmap(5), MATCHING RULE: components, '&&' and '||'.
    #[test]
    fn a_matching_rule_joins_its_components() {
        let content = content(&alice()).unwrap();
        assert_eq!(
            matched("<ISSUER>^CN=Example CA,DC=example,DC=com$", &content),
            Some(true)
        );
        assert_eq!(matched("KRB5:<SUBJECT>^CN=Alice,", &content), Some(true));
        assert_eq!(matched("<ISSUER>Other<SUBJECT>Alice", &content), Some(false));
        assert_eq!(matched("&&<ISSUER>Other<SUBJECT>Alice", &content), Some(false));
        assert_eq!(matched("||<ISSUER>Other<SUBJECT>Alice", &content), Some(true));
        assert_eq!(matched("<KU>digitalSignature", &content), Some(true));
        assert_eq!(
            matched("<KU>digitalSignature,keyEncipherment", &content),
            Some(false)
        );
        assert_eq!(matched("<EKU>clientAuth,serverAuth", &content), Some(false));
        assert_eq!(matched("||<EKU>clientAuth,serverAuth", &content), Some(true));
        assert_eq!(matched("<EKU>1.3.6.1.5.5.7.3.2", &content), Some(true));
        assert_eq!(matched(DEFAULT_MATCHING, &content), Some(true));
        let bare = content_of(&certificate_of(
            &issuer(),
            &subject(),
            &[1],
            &[extended(&[SERVER_AUTH])],
        ));
        assert_eq!(matched("<KU>keyCertSign,cRLSign", &bare), Some(true));
        assert_eq!(matched(DEFAULT_MATCHING, &bare), Some(false));
        for refused in [
            "LDAP:<ISSUER>x",
            "<ISSUER>",
            "ISSUER>x",
            "<KU>42",
            "<EKU>bogus",
            "<SAN:bogus>x",
            "<FOO>x",
        ] {
            assert!(matching_rule(refused).is_none(), "{refused}");
        }
        assert_eq!(matched("<SAN:otherName>!!", &content), None);
    }

    fn content_of(der: &[u8]) -> Content {
        content(der).unwrap()
    }

    // sss-certmap(5), MATCHING RULE, <SAN> and <SAN:...>.
    #[test]
    fn a_san_component_holds_for_every_name_of_its_kind() {
        let content = content(&alice()).unwrap();
        assert_eq!(matched("<SAN:rfc822Name>^first@", &content), Some(false));
        assert_eq!(matched("<SAN:rfc822Name>@example\\.com$", &content), Some(true));
        assert_eq!(matched("<SAN:rfc822>@example\\.com$", &content), Some(true));
        assert_eq!(matched("<SAN:dNSName>^host\\.", &content), Some(true));
        assert_eq!(
            matched("<SAN:uniformResourceIdentifier>^urn:", &content),
            Some(true)
        );
        assert_eq!(matched("<SAN:registeredID>.*", &content), Some(false));
        assert_eq!(
            matched("<SAN:ntPrincipalName>@AD\\.EXAMPLE$", &content),
            Some(true)
        );
        assert_eq!(matched("<SAN:pkinit>^host/pk@", &content), Some(true));
        assert_eq!(matched("<SAN>@IPA\\.EXAMPLE$", &content), Some(false));
        assert_eq!(
            matched("<SAN:Principal>@(AD|IPA)\\.EXAMPLE$", &content),
            Some(true)
        );
        assert_eq!(matched("<SAN:1.3.6.1.4.1.311.20.2.3>nt@AD", &content), Some(true));
        let blob = openssl::base64::encode_block(b"nt@AD");
        assert_eq!(matched(&format!("<SAN:otherName>{blob}"), &content), Some(false));
        let blob = openssl::base64::encode_block(b"EXAMPLE");
        assert_eq!(matched(&format!("<SAN:otherName>{blob}"), &content), Some(true));
        assert_eq!(matched("<SAN:stringOtherName>.*", &content), Some(false));
    }

    // sss-certmap(5), MATCHING RULE: POSIX Extended Regular Expression syntax, see regex(7).
    #[test]
    fn a_pattern_outside_the_shared_dialect_is_unknown() {
        for unknown in [
            "\\d", "[a\\]]", "a**", "(|a)", "é+", "[é]", "x{3", "*a", "[]a]", "a\\,b", "x{1,300}",
        ] {
            assert!(pattern(unknown).is_none(), "{unknown}");
        }
        let admin = pattern("^CN=.* \\(Admin\\),DC=MY,DC=DOMAIN$").unwrap();
        assert_eq!(admin.test(b"CN=Joe (Admin),DC=MY,DC=DOMAIN"), Some(true));
        assert_eq!(admin.test(b"CN=Joe Admin,DC=MY,DC=DOMAIN"), Some(false));
        let digits = pattern("^[[:digit:]]{2,4}-[a-z]+$").unwrap();
        assert_eq!(digits.test(b"123-abc"), Some(true));
        assert_eq!(digits.test(b"1-abc"), Some(false));
        assert_eq!(pattern("a.b").unwrap().test(b"a\nb"), Some(true));
        assert_eq!(pattern("[^,]+").unwrap().test("é".as_bytes()), None);
        assert_eq!(pattern("é").unwrap().test("xéx".as_bytes()), Some(true));
        assert_eq!(pattern("a&&b|[a&&b]").unwrap().test(b"&"), Some(true));
    }

    // regex(7): without REG_NEWLINE a line feed is an ordinary character. glibc's matcher still lets an
    // anchor inside a pattern stand beside one, so "$." matches a lone line feed there and "a.^b" matches
    // "a\nb".
    #[test]
    fn an_anchor_over_a_text_with_a_line_feed_is_unknown() {
        for anchored in ["$.", ".^", "a$.b", "a.^b", "^a$", "(^a|b$)"] {
            let pattern = pattern(anchored).unwrap();
            assert_eq!(pattern.test(b"\n"), None, "{anchored}");
            assert_eq!(pattern.test(b"a\nb"), None, "{anchored}");
        }
        assert_eq!(pattern("a$.b").unwrap().test(b"a.b"), Some(false));
        assert_eq!(pattern("^a$").unwrap().test(b"a"), Some(true));
        assert_eq!(pattern("a\\$b").unwrap().test(b"a$b\n"), Some(true));
        assert_eq!(pattern("[$^]").unwrap().test(b"^\n"), Some(true));
    }

    fn rule(priority: u32, matching: &str, mapping: &str, domains: &[&str]) -> Stored {
        Stored {
            name: "r".into(),
            priority,
            matching: Some(matching.into()),
            mapping: Some(mapping.into()),
            domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
        }
    }

    // sss-certmap(5), PRIORITY.
    #[test]
    fn the_first_rule_to_match_by_priority_decides() {
        let content = Ok(content(&alice()).unwrap());
        let rules = parse(&[
            rule(5, "<ISSUER>Example", "(uid=five)", &[]),
            rule(1, "<ISSUER>Other", "(uid=one)", &[]),
            rule(3, "<SUBJECT>Alice", "(uid=three)", &[]),
            rule(u32::MAX, "<ISSUER>Example", "(uid=last)", &[]),
        ]);
        assert_eq!(
            chosen(&rules, &content, "ipa.example"),
            Chosen::Filter("(uid=three)".into())
        );
        let rules = parse(&[
            rule(3, "<ISSUER>Example", "(uid=a)", &[]),
            rule(3, "<SUBJECT>Alice", "(uid=b)", &[]),
        ]);
        assert_eq!(chosen(&rules, &content, "ipa.example"), Chosen::Unknown);
        let rules = parse(&[
            rule(1, "<ISSUER>Example", "(a={subject_registered_id})", &[]),
            rule(2, "<ISSUER>Example", "(uid=later)", &[]),
        ]);
        assert_eq!(chosen(&rules, &content, "ipa.example"), Chosen::Nobody);
        let rules = parse(&[
            rule(1, "<ISSUER>Exa\\d", "(uid=a)", &[]),
            rule(2, "<ISSUER>Example", "(uid=b)", &[]),
        ]);
        assert_eq!(chosen(&rules, &content, "ipa.example"), Chosen::Unknown);
        let rules = parse(&[
            rule(1, "<ISSUER>Other<SUBJECT>Exa\\d", "(uid=a)", &[]),
            rule(2, "<ISSUER>Example", "(uid=b)", &[]),
        ]);
        assert_eq!(
            chosen(&rules, &content, "ipa.example"),
            Chosen::Filter("(uid=b)".into())
        );
        assert_eq!(
            chosen(
                &parse(&[rule(1, "<ISSUER>Other", "(uid=a)", &[])]),
                &content,
                "ipa.example"
            ),
            Chosen::Nobody
        );
        assert_eq!(
            chosen(&rules, &Err(Problem::Failed), "ipa.example"),
            Chosen::Nobody
        );
    }

    // sss-certmap(5), DOMAIN LIST.
    #[test]
    fn a_rule_that_names_domains_applies_to_those_alone() {
        let content = Ok(content(&alice()).unwrap());
        let rules = parse(&[rule(1, "<ISSUER>Example", "(uid=a)", &["ad.example"])]);
        assert_eq!(chosen(&rules, &content, "ipa.example"), Chosen::Nobody);
        let rules = parse(&[rule(
            1,
            "<ISSUER>Example",
            "(uid=a)",
            &["ad.example", "IPA.example"],
        )]);
        assert_eq!(
            chosen(&rules, &content, "ipa.example"),
            Chosen::Filter("(uid=a)".into())
        );
    }

    fn held(index: &BTreeMap<Vec<u8>, Vec<&str>>, key: &[u8]) -> BTreeSet<Vec<u8>> {
        index
            .get(key)
            .into_iter()
            .flatten()
            .map(|name| name.as_bytes().to_vec())
            .collect()
    }

    fn found(names: &[&str]) -> Found {
        Found::Users(names.iter().map(|name| name.as_bytes().to_vec()).collect())
    }

    // RFC 4517 3.3.19, 3.3.18 and 3.3.6: caseIgnoreMatch, caseIgnoreIA5Match and caseExactIA5Match.
    #[test]
    fn a_filter_finds_users_by_their_attributes() {
        let mut index: BTreeMap<Vec<u8>, Vec<&str>> = BTreeMap::new();
        index.insert(attribute_key(Attr::Uid, b"Alice"), vec!["alice"]);
        index.insert(attribute_key(Attr::Mail, b"Alice@Example.com"), vec!["alice"]);
        index.insert(attribute_key(Attr::Mail, b"bob@example.com"), vec!["bob"]);
        index.insert(
            attribute_key(Attr::Principal, b"alice@IPA.EXAMPLE"),
            vec!["alice"],
        );
        index.insert(
            attribute_key(Attr::CertMapData, b"X509:<I>CN=CA  <S>CN=a "),
            vec!["alice"],
        );
        let evaluated = |text: &str| {
            let filter = Filter::parse(text).unwrap();
            evaluate(&filter, &mut |key: &[u8]| Ok(held(&index, key))).unwrap()
        };
        assert_eq!(evaluated("(uid=alice)"), found(&["alice"]));
        assert_eq!(
            evaluated("(&(uid=ALICE)(mail=alice@example.COM))"),
            found(&["alice"])
        );
        assert_eq!(
            evaluated("(|(mail=bob@example.com)(uid=alice))"),
            found(&["alice", "bob"])
        );
        assert_eq!(evaluated("(&(uid=alice)(mail=bob@example.com))"), found(&[]));
        assert_eq!(
            evaluated("(krbPrincipalName=alice@IPA.EXAMPLE)"),
            found(&["alice"])
        );
        assert_eq!(evaluated("(krbPrincipalName=ALICE@IPA.EXAMPLE)"), found(&[]));
        assert_eq!(
            evaluated("(ipaCertMapData=x509:<i>cn=ca <s>cn=a)"),
            found(&["alice"])
        );
        assert_eq!(evaluated("(cn=alice)"), Found::Unknown);
        assert_eq!(evaluated("(!(uid=alice))"), Found::Unknown);
        assert_eq!(evaluated("(uid=al*)"), Found::Unknown);
        assert_eq!(evaluated("(uid=\\c3\\a9)"), Found::Unknown);
        assert_eq!(evaluated("(|(uid=alice)(cn=x))"), Found::Unknown);
        assert_eq!(evaluated("(&(cn=x)(uid=nobody))"), found(&[]));
        assert_eq!(evaluated("(&(cn=x)(uid=alice))"), Found::Unknown);
        assert_eq!(evaluated("(mail;lang-en=bob@example.com)"), Found::Unknown);
    }

    // sss-certmap(5), MAPPING RULE: the attributes that a filter's templates are compared with.
    #[test]
    fn the_attributes_that_rules_compare_with() {
        let rules = parse(&[
            rule(
                1,
                "<ISSUER>a",
                "(|(ipacertmapdata=X509:<I>{issuer_dn}<S>{subject_dn})(mail={subject_rfc822_name}))",
                &[],
            ),
            rule(
                2,
                "<ISSUER>b",
                "(&(cn={subject_dn})(krbPrincipalName={subject_principal}))",
                &[],
            ),
            rule(3, "<ISSUER>c", "(userCertificate;binary={cert!bin})", &[]),
        ]);
        assert_eq!(
            referenced(&rules).into_iter().collect::<Vec<_>>(),
            [Attr::CertMapData, Attr::Principal, Attr::Mail]
        );
    }

    #[test]
    fn a_certificate_that_the_rules_cannot_read_maps_to_no_one() {
        let base = |more: Vec<(&str, Vec<u8>)>| content(&certificate_of(&issuer(), &subject(), &[1], &more));
        assert_eq!(
            base(vec![security(&["S-1-5-21-1-2-3-1", "S-1-5-21-1-2-3-2"])]),
            Err(Problem::Failed)
        );
        assert_eq!(base(vec![security(&[])]), Err(Problem::Failed));
        assert_eq!(
            base(vec![sans(&[other_name(NT_OID, &der(0x13, b"nt@AD"))])]),
            Err(Problem::Failed)
        );
        assert_eq!(
            base(vec![sans(&[der(0xa3, &der(0x30, &[]))])]),
            Err(Problem::Failed)
        );
        assert_eq!(base(vec![sans(&[der(0x81, b"")])]), Err(Problem::Failed));
        assert_eq!(
            base(vec![
                sans(&[der(0x81, b"a@example.com")]),
                sans(&[der(0x82, b"x")])
            ]),
            Err(Problem::Failed)
        );
        assert!(
            base(vec![
                ("2.5.29.14", der(0x04, &[1])),
                ("2.5.29.14", der(0x04, &[2]))
            ])
            .is_ok()
        );
        assert_eq!(
            content(&certificate_of(&issuer(), &subject(), &[0], &[])),
            Err(Problem::Failed)
        );
    }

    #[test]
    fn rules_keep_through_their_record() {
        let rules = Rules::Read(vec![
            rule(7, "<ISSUER>a", "(uid=a)", &["ipa.example"]),
            Stored {
                name: "default".into(),
                priority: u32::MAX,
                matching: None,
                mapping: None,
                domains: Vec::new(),
            },
        ]);
        assert_eq!(decode(&encode(&rules).unwrap()).unwrap(), rules);
        assert_eq!(
            decode(&encode(&Rules::Unreadable).unwrap()).unwrap(),
            Rules::Unreadable
        );
        let priority = |text: Option<&str>| {
            stored(Some("r".into()), text, None, None, Vec::new()).map(|rule| rule.priority)
        };
        assert_eq!(priority(None), Some(u32::MAX));
        assert_eq!(priority(Some("10")), Some(10));
        assert_eq!(priority(Some("4294967295")), Some(u32::MAX));
        for unreadable in ["-1", "+5", "4294967296", "x", ""] {
            assert_eq!(priority(Some(unreadable)), None, "{unreadable}");
        }
        assert_eq!(stored(None, None, None, None, Vec::new()), None);
    }
}
