// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The root DSE and the descriptions that a subschema entry holds (RFC 4512).
//!
//! The root DSE of RFC 4512 §5.1 says which controls, extended operations and SASL mechanisms a server takes,
//! and names the subschema entry that controls it. A subschema entry holds one description per value of
//! `attributeTypes`, `objectClasses`, `matchingRules` and `ldapSyntaxes`, each in the string form of RFC
//! 4512 §4.1. [`Subschema`] holds them, and finds an attribute type's syntax and matching rules through its
//! supertypes as §4.1.2 has them inherited.
//!
//! A description is read as the ABNF of §4.1 writes it, with its fields in that order and its keywords
//! without regard to case, as RFC 4234 §2.3 reads an ABNF string. What real servers write beyond it is taken
//! as well. The SYNTAX of an attribute type may be in single quotes, and may be the word `OctetString` in
//! place of the Octet String syntax, as [MS-ADTS] 3.1.1.3.1.1.1 has Active Directory write it. The OID of a
//! description may be a short name such as `nsHost-oid`, since a directory server names some descriptions so.
//! Servers also write an empty DESC and a backslash in a DESC that begins no escape, so a quoted string may
//! be empty and a backslash before anything but `27` or `5C` stands for itself. An attribute type must have
//! SUP or SYNTAX as §4.1.2 requires. The other rules that §4.1.2 sets between its fields are not held, since
//! the grammar of [MS-ADTS] marks NO-USER-MODIFICATION and has no USAGE.

use std::collections::HashMap;
use std::str::FromStr;

use crate::error::{Error, Result};
use crate::owned::Entry;
use crate::syntax::{
    AttributeType, DirectoryString, DistinguishedName, Ia5String, Integer, OctetString, Oid, Syntax,
};

/// A term of a description whose keyword begins with `X-`, with its strings (RFC 4512 §4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The keyword, as written.
    pub name: String,
    /// The strings, unescaped.
    pub values: Vec<String>,
}

/// The usage of an attribute type (RFC 4512 §4.1.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Usage {
    /// `userApplications`, for user information, which is the default.
    #[default]
    UserApplications,
    /// `directoryOperation`, for a directory operational attribute.
    DirectoryOperation,
    /// `distributedOperation`, for a DSA-shared operational attribute.
    DistributedOperation,
    /// `dSAOperation`, for a DSA-specific operational attribute.
    DsaOperation,
}

/// The kind of an object class (RFC 4512 §4.1.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// `ABSTRACT`, which an entry holds only through a class derived from it.
    Abstract,
    /// `STRUCTURAL`, which is the default.
    #[default]
    Structural,
    /// `AUXILIARY`, which an entry may hold beside its structural class.
    Auxiliary,
}

/// The description of an attribute type (RFC 4512 §4.1.2), which is a value of the Attribute Type
/// Description syntax (RFC 4517 §3.3.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttributeTypeDescription {
    /// The OID, which is numeric unless the server names it with a short name.
    pub oid: String,
    /// The short names of NAME.
    pub names: Vec<String>,
    /// DESC, unescaped.
    pub description: Option<String>,
    /// Whether OBSOLETE marks the attribute type as not active.
    pub obsolete: bool,
    /// SUP, the direct supertype.
    pub superior: Option<String>,
    /// EQUALITY, the equality matching rule.
    pub equality: Option<String>,
    /// ORDERING, the ordering matching rule.
    pub ordering: Option<String>,
    /// SUBSTR, the substrings matching rule.
    pub substring: Option<String>,
    /// The numeric OID of SYNTAX, the syntax of the values.
    pub syntax: Option<String>,
    /// The suggested minimum upper bound that SYNTAX gives in braces.
    pub bound: Option<u64>,
    /// Whether SINGLE-VALUE holds the attribute to one value.
    pub single_value: bool,
    /// Whether COLLECTIVE marks the attribute as one that entries take from a collective area (RFC 3671).
    pub collective: bool,
    /// Whether NO-USER-MODIFICATION keeps clients from changing the attribute.
    pub no_user_modification: bool,
    /// USAGE, whether the attribute is for users or is operational, `userApplications` unless given.
    pub usage: Usage,
    /// The terms that begin with `X-`.
    pub extensions: Vec<Extension>,
}

/// The description of an object class (RFC 4512 §4.1.1), which is a value of the Object Class Description
/// syntax (RFC 4517 §3.3.24).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectClassDescription {
    /// The OID, which is numeric unless the server names it with a short name.
    pub oid: String,
    /// The short names of NAME.
    pub names: Vec<String>,
    /// DESC, unescaped.
    pub description: Option<String>,
    /// Whether OBSOLETE marks the object class as not active.
    pub obsolete: bool,
    /// SUP, the direct superclasses.
    pub superiors: Vec<String>,
    /// ABSTRACT, STRUCTURAL or AUXILIARY, or STRUCTURAL where the description names none (RFC 4512 §4.1.1).
    pub kind: Kind,
    /// MUST, the attribute types that an entry of the class requires.
    pub must: Vec<String>,
    /// MAY, the attribute types that an entry of the class may hold.
    pub may: Vec<String>,
    /// The terms that begin with `X-`.
    pub extensions: Vec<Extension>,
}

/// The description of a matching rule (RFC 4512 §4.1.3), which is a value of the Matching Rule Description
/// syntax (RFC 4517 §3.3.19).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MatchingRuleDescription {
    /// The OID, which is numeric unless the server names it with a short name.
    pub oid: String,
    /// The short names of NAME.
    pub names: Vec<String>,
    /// DESC, unescaped.
    pub description: Option<String>,
    /// Whether OBSOLETE marks the matching rule as not active.
    pub obsolete: bool,
    /// The numeric OID of SYNTAX, the syntax of an assertion value.
    pub syntax: String,
    /// The terms that begin with `X-`.
    pub extensions: Vec<Extension>,
}

/// The description of an LDAP syntax (RFC 4512 §4.1.5), which is a value of the LDAP Syntax Description
/// syntax (RFC 4517 §3.3.18).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyntaxDescription {
    /// The OID, which is numeric unless the server names it with a short name.
    pub oid: String,
    /// DESC, unescaped.
    pub description: Option<String>,
    /// The terms that begin with `X-`.
    pub extensions: Vec<Extension>,
}

impl FromStr for AttributeTypeDescription {
    type Err = Error;

    fn from_str(text: &str) -> Result<AttributeTypeDescription> {
        let mut reader = Reader::new(text, "an attribute type description");
        let mut found = AttributeTypeDescription {
            oid: reader.start()?.to_owned(),
            ..AttributeTypeDescription::default()
        };
        const TERMS: &[&[&str]] = &[
            &["NAME"],
            &["DESC"],
            &["OBSOLETE"],
            &["SUP"],
            &["EQUALITY"],
            &["ORDERING"],
            &["SUBSTR"],
            &["SYNTAX"],
            &["SINGLE-VALUE"],
            &["COLLECTIVE"],
            &["NO-USER-MODIFICATION"],
            &["USAGE"],
        ];
        found.extensions = reader.terms(TERMS, |reader, term| {
            match term {
                "NAME" => found.names = reader.after_space(Reader::qdescrs)?,
                "DESC" => found.description = Some(reader.after_space(Reader::qdstring)?),
                "OBSOLETE" => found.obsolete = true,
                "SUP" => found.superior = Some(reader.after_space(Reader::oid)?.to_owned()),
                "EQUALITY" => found.equality = Some(reader.after_space(Reader::oid)?.to_owned()),
                "ORDERING" => found.ordering = Some(reader.after_space(Reader::oid)?.to_owned()),
                "SUBSTR" => found.substring = Some(reader.after_space(Reader::oid)?.to_owned()),
                "SYNTAX" => {
                    let (syntax, bound) = reader.after_space(Reader::attribute_syntax)?;
                    found.syntax = Some(syntax.to_owned());
                    found.bound = bound;
                }
                "SINGLE-VALUE" => found.single_value = true,
                "COLLECTIVE" => found.collective = true,
                "NO-USER-MODIFICATION" => found.no_user_modification = true,
                _ => {
                    found.usage = match reader.after_space(Reader::word)? {
                        word if word.eq_ignore_ascii_case("userApplications") => Usage::UserApplications,
                        word if word.eq_ignore_ascii_case("directoryOperation") => Usage::DirectoryOperation,
                        word if word.eq_ignore_ascii_case("distributedOperation") => {
                            Usage::DistributedOperation
                        }
                        word if word.eq_ignore_ascii_case("dSAOperation") => Usage::DsaOperation,
                        _ => return Err(reader.error()),
                    }
                }
            }
            Ok(())
        })?;
        if found.superior.is_none() && found.syntax.is_none() {
            return Err(reader.error());
        }
        Ok(found)
    }
}

impl FromStr for ObjectClassDescription {
    type Err = Error;

    fn from_str(text: &str) -> Result<ObjectClassDescription> {
        let mut reader = Reader::new(text, "an object class description");
        let mut found = ObjectClassDescription {
            oid: reader.start()?.to_owned(),
            ..ObjectClassDescription::default()
        };
        const TERMS: &[&[&str]] = &[
            &["NAME"],
            &["DESC"],
            &["OBSOLETE"],
            &["SUP"],
            &["ABSTRACT", "STRUCTURAL", "AUXILIARY"],
            &["MUST"],
            &["MAY"],
        ];
        found.extensions = reader.terms(TERMS, |reader, term| {
            match term {
                "NAME" => found.names = reader.after_space(Reader::qdescrs)?,
                "DESC" => found.description = Some(reader.after_space(Reader::qdstring)?),
                "OBSOLETE" => found.obsolete = true,
                "SUP" => found.superiors = reader.after_space(Reader::oids)?,
                "ABSTRACT" => found.kind = Kind::Abstract,
                "STRUCTURAL" => found.kind = Kind::Structural,
                "AUXILIARY" => found.kind = Kind::Auxiliary,
                "MUST" => found.must = reader.after_space(Reader::oids)?,
                _ => found.may = reader.after_space(Reader::oids)?,
            }
            Ok(())
        })?;
        Ok(found)
    }
}

impl FromStr for MatchingRuleDescription {
    type Err = Error;

    fn from_str(text: &str) -> Result<MatchingRuleDescription> {
        let mut reader = Reader::new(text, "a matching rule description");
        let mut found = MatchingRuleDescription {
            oid: reader.start()?.to_owned(),
            ..MatchingRuleDescription::default()
        };
        let mut syntax = None;
        const TERMS: &[&[&str]] = &[&["NAME"], &["DESC"], &["OBSOLETE"], &["SYNTAX"]];
        found.extensions = reader.terms(TERMS, |reader, term| {
            match term {
                "NAME" => found.names = reader.after_space(Reader::qdescrs)?,
                "DESC" => found.description = Some(reader.after_space(Reader::qdstring)?),
                "OBSOLETE" => found.obsolete = true,
                _ => syntax = Some(reader.after_space(Reader::numericoid)?.to_owned()),
            }
            Ok(())
        })?;
        found.syntax = syntax.ok_or_else(|| reader.error())?;
        Ok(found)
    }
}

impl FromStr for SyntaxDescription {
    type Err = Error;

    fn from_str(text: &str) -> Result<SyntaxDescription> {
        let mut reader = Reader::new(text, "an LDAP syntax description");
        let mut found = SyntaxDescription {
            oid: reader.start()?.to_owned(),
            ..SyntaxDescription::default()
        };
        found.extensions = reader.terms(&[&["DESC"]], |reader, _| {
            found.description = Some(reader.after_space(Reader::qdstring)?);
            Ok(())
        })?;
        Ok(found)
    }
}

fn utf8<'a>(value: &'a [u8], what: &'static str) -> Result<&'a str> {
    std::str::from_utf8(value).map_err(|_| Error::Malformed(what))
}

impl Syntax for AttributeTypeDescription {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.3";
    type Value = AttributeTypeDescription;

    fn decode(value: &[u8]) -> Result<AttributeTypeDescription> {
        utf8(value, "an attribute type description that is not UTF-8")?.parse()
    }
}

impl Syntax for ObjectClassDescription {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.37";
    type Value = ObjectClassDescription;

    fn decode(value: &[u8]) -> Result<ObjectClassDescription> {
        utf8(value, "an object class description that is not UTF-8")?.parse()
    }
}

impl Syntax for MatchingRuleDescription {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.30";
    type Value = MatchingRuleDescription;

    fn decode(value: &[u8]) -> Result<MatchingRuleDescription> {
        utf8(value, "a matching rule description that is not UTF-8")?.parse()
    }
}

impl Syntax for SyntaxDescription {
    const OID: &'static str = "1.3.6.1.4.1.1466.115.121.1.54";
    type Value = SyntaxDescription;

    fn decode(value: &[u8]) -> Result<SyntaxDescription> {
        utf8(value, "an LDAP syntax description that is not UTF-8")?.parse()
    }
}

/// `attributeTypes` (RFC 4512 §4.2.2).
pub const ATTRIBUTE_TYPES: AttributeType<AttributeTypeDescription> = AttributeType::new("attributeTypes");
/// `objectClasses` (RFC 4512 §4.2.1).
pub const OBJECT_CLASSES: AttributeType<ObjectClassDescription> = AttributeType::new("objectClasses");
/// `matchingRules` (RFC 4512 §4.2.3).
pub const MATCHING_RULES: AttributeType<MatchingRuleDescription> = AttributeType::new("matchingRules");
/// `ldapSyntaxes` (RFC 4512 §4.2.5).
pub const LDAP_SYNTAXES: AttributeType<SyntaxDescription> = AttributeType::new("ldapSyntaxes");

/// The filter of a search for a subschema entry (RFC 4512 §4.4).
pub const SUBSCHEMA_FILTER: &str = "(objectClass=subschema)";

/// The descriptions that a subschema entry holds (RFC 4512 §4.2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subschema {
    /// The values of `attributeTypes`.
    pub attribute_types: Vec<AttributeTypeDescription>,
    /// The values of `objectClasses`.
    pub object_classes: Vec<ObjectClassDescription>,
    /// The values of `matchingRules`.
    pub matching_rules: Vec<MatchingRuleDescription>,
    /// The values of `ldapSyntaxes`.
    pub syntaxes: Vec<SyntaxDescription>,
}

impl Subschema {
    /// The attributes that hold the descriptions, which RFC 4512 §4.4 has a client ask for by name.
    pub const ATTRIBUTES: &'static [&'static str] =
        &["attributeTypes", "objectClasses", "matchingRules", "ldapSyntaxes"];

    /// The descriptions in `entry`, which fail together where one does not parse.
    pub fn from_entry(entry: &Entry) -> Result<Subschema> {
        Ok(Subschema {
            attribute_types: ATTRIBUTE_TYPES.values(entry)?,
            object_classes: OBJECT_CLASSES.values(entry)?,
            matching_rules: MATCHING_RULES.values(entry)?,
            syntaxes: LDAP_SYNTAXES.values(entry)?,
        })
    }

    /// The attribute type that `oid` names by its OID or by one of its names, which compare without regard to
    /// case. A name that more than one attribute type has names none, as RFC 4512 §1.4 has an ambiguous name
    /// treated.
    pub fn attribute_type(&self, oid: &str) -> Option<&AttributeTypeDescription> {
        named(&self.attribute_types, oid, |found| (&found.oid, &found.names))
    }

    /// The object class that `oid` names, found as [`attribute_type`](Self::attribute_type) finds one.
    pub fn object_class(&self, oid: &str) -> Option<&ObjectClassDescription> {
        named(&self.object_classes, oid, |found| (&found.oid, &found.names))
    }

    /// The attribute type that `oid` names, with the SYNTAX, EQUALITY, ORDERING and SUBSTR that it leaves out
    /// taken from the nearest supertype that has them (RFC 4512 §4.1.2). A bound comes with the SYNTAX that
    /// it is part of. A supertype in the chain that the subschema does not hold is an error, and so is a
    /// chain that comes back to itself.
    pub fn inherited(&self, oid: &str) -> Result<Option<AttributeTypeDescription>> {
        let Some(found) = self.attribute_type(oid) else {
            return Ok(None);
        };
        let mut found = found.clone();
        let mut superior = found.superior.clone();
        let index = superior.is_some().then(|| Index::of(&self.attribute_types));
        let mut steps = 0;
        while let Some(name) = superior.take() {
            steps += 1;
            if steps > self.attribute_types.len() {
                return Err(Error::Malformed("an attribute type whose supertypes form a loop"));
            }
            let above = index
                .as_ref()
                .and_then(|index| index.find(&self.attribute_types, &name))
                .ok_or(Error::Malformed(
                    "an attribute type whose supertype the subschema does not hold",
                ))?;
            if found.syntax.is_none() {
                found.syntax.clone_from(&above.syntax);
                found.bound = above.bound;
            }
            for (field, above) in [
                (&mut found.equality, &above.equality),
                (&mut found.ordering, &above.ordering),
                (&mut found.substring, &above.substring),
            ] {
                if field.is_none() {
                    field.clone_from(above);
                }
            }
            superior.clone_from(&above.superior);
        }
        Ok(Some(found))
    }
}

struct Index {
    oids: HashMap<String, usize>,
    names: HashMap<String, Option<usize>>,
}

impl Index {
    fn of(types: &[AttributeTypeDescription]) -> Index {
        let mut oids = HashMap::with_capacity(types.len());
        let mut names: HashMap<String, Option<usize>> = HashMap::new();
        for (at, found) in types.iter().enumerate() {
            oids.entry(found.oid.to_ascii_lowercase()).or_insert(at);
            for name in &found.names {
                names
                    .entry(name.to_ascii_lowercase())
                    .and_modify(|held| {
                        if *held != Some(at) {
                            *held = None;
                        }
                    })
                    .or_insert(Some(at));
            }
        }
        Index { oids, names }
    }

    fn find<'a>(
        &self,
        types: &'a [AttributeTypeDescription],
        oid: &str,
    ) -> Option<&'a AttributeTypeDescription> {
        let key = oid.to_ascii_lowercase();
        if let Some(&at) = self.oids.get(&key) {
            return types.get(at);
        }
        if oid.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        self.names
            .get(&key)
            .copied()
            .flatten()
            .and_then(|at| types.get(at))
    }
}

fn named<'a, T>(list: &'a [T], oid: &str, names: impl Fn(&T) -> (&String, &Vec<String>)) -> Option<&'a T> {
    if let Some(found) = list.iter().find(|found| names(found).0.eq_ignore_ascii_case(oid)) {
        return Some(found);
    }
    if oid.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let mut matching = list
        .iter()
        .filter(|found| names(found).1.iter().any(|name| name.eq_ignore_ascii_case(oid)));
    let first = matching.next();
    match matching.next() {
        None => first,
        Some(_) => None,
    }
}

/// What the root DSE says of a server (RFC 4512 §5.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootDse {
    /// `altServer`, the URIs of other servers that may be used when this one is not available.
    pub alt_servers: Vec<String>,
    /// `namingContexts`, the DNs of the naming contexts that the server masters or shadows.
    pub naming_contexts: Vec<String>,
    /// `supportedControl`, the OIDs of the controls that the server recognizes.
    pub supported_controls: Vec<String>,
    /// `supportedExtension`, the OIDs of the extended operations that the server recognizes.
    pub supported_extensions: Vec<String>,
    /// `supportedFeatures`, the OIDs of the features that the server supports.
    pub supported_features: Vec<String>,
    /// `supportedLDAPVersion`, the versions of LDAP that the server implements.
    pub supported_versions: Vec<i64>,
    /// `supportedSASLMechanisms`, the SASL mechanisms that the server offers.
    pub supported_sasl_mechanisms: Vec<String>,
    /// `subschemaSubentry`, the DN of the subschema entry that controls the root DSE.
    pub subschema_subentry: Option<String>,
}

impl RootDse {
    /// The attributes that it holds, which are operational and so are returned only when asked for by name.
    pub const ATTRIBUTES: &'static [&'static str] = &[
        "altServer",
        "namingContexts",
        "supportedControl",
        "supportedExtension",
        "supportedFeatures",
        "supportedLDAPVersion",
        "supportedSASLMechanisms",
        "subschemaSubentry",
    ];

    /// What the root DSE in `entry` says, by the syntax that RFC 4512 §5.1 gives each attribute.
    pub fn from_entry(entry: &Entry) -> Result<RootDse> {
        let oids = |name| AttributeType::<Oid>::new(name).values(entry);
        Ok(RootDse {
            alt_servers: AttributeType::<Ia5String>::new("altServer").values(entry)?,
            naming_contexts: AttributeType::<DistinguishedName>::new("namingContexts").values(entry)?,
            supported_controls: oids("supportedControl")?,
            supported_extensions: oids("supportedExtension")?,
            supported_features: oids("supportedFeatures")?,
            supported_versions: AttributeType::<Integer>::new("supportedLDAPVersion").values(entry)?,
            supported_sasl_mechanisms: AttributeType::<DirectoryString>::new("supportedSASLMechanisms")
                .values(entry)?,
            subschema_subentry: AttributeType::<DistinguishedName>::new("subschemaSubentry").first(entry)?,
        })
    }

    /// Whether `supportedControl` lists the control `oid`.
    pub fn supports_control(&self, oid: &str) -> bool {
        self.supported_controls.iter().any(|found| found == oid)
    }

    /// Whether `supportedExtension` lists the extended operation `oid`.
    pub fn supports_extension(&self, oid: &str) -> bool {
        self.supported_extensions.iter().any(|found| found == oid)
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str, what: &'static str) -> Reader<'a> {
        Reader { text, at: 0, what }
    }

    fn error(&self) -> Error {
        Error::Syntax {
            what: self.what,
            at: self.at,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn eat(&mut self, byte: u8) -> Result<()> {
        if self.peek() != Some(byte) {
            return Err(self.error());
        }
        self.at += 1;
        Ok(())
    }

    fn spaces(&mut self) -> usize {
        let count = self.text.as_bytes()[self.at..]
            .iter()
            .take_while(|&&b| b == b' ')
            .count();
        self.at += count;
        count
    }

    fn after_space<T>(&mut self, then: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.spaces() == 0 {
            return Err(self.error());
        }
        then(self)
    }

    fn take_while(&mut self, keep: impl Fn(u8) -> bool) -> &'a str {
        let start = self.at;
        while self.peek().is_some_and(&keep) {
            self.at += 1;
        }
        &self.text[start..self.at]
    }

    fn start(&mut self) -> Result<&'a str> {
        self.eat(b'(')?;
        self.spaces();
        self.oid()
    }

    fn terms(
        &mut self,
        terms: &[&[&'static str]],
        mut field: impl FnMut(&mut Self, &'static str) -> Result<()>,
    ) -> Result<Vec<Extension>> {
        let mut next = 0;
        let mut extensions = Vec::new();
        loop {
            let spaced = self.spaces();
            if self.peek() == Some(b')') {
                self.at += 1;
                break;
            }
            if spaced == 0 {
                return Err(self.error());
            }
            let at = self.at;
            let word = self.word()?;
            if let Some(rest) = word
                .strip_prefix(['X', 'x'])
                .and_then(|rest| rest.strip_prefix('-'))
            {
                if rest.is_empty()
                    || !rest
                        .bytes()
                        .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
                {
                    self.at = at;
                    return Err(self.error());
                }
                let values = self.after_space(Reader::qdstrings)?;
                extensions.push(Extension {
                    name: word.to_owned(),
                    values,
                });
                continue;
            }
            let found = terms.iter().enumerate().skip(next).find_map(|(rank, words)| {
                let term = words.iter().find(|term| term.eq_ignore_ascii_case(word))?;
                Some((rank, *term))
            });
            let (Some((rank, term)), true) = (found, extensions.is_empty()) else {
                self.at = at;
                return Err(self.error());
            };
            next = rank + 1;
            field(self, term)?;
        }
        if self.at != self.text.len() {
            return Err(self.error());
        }
        Ok(extensions)
    }

    fn word(&mut self) -> Result<&'a str> {
        let word = self.take_while(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if word.is_empty() {
            return Err(self.error());
        }
        Ok(word)
    }

    fn number(&mut self) -> Result<()> {
        let at = self.at;
        let digits = self.take_while(|b| b.is_ascii_digit());
        if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
            self.at = at;
            return Err(self.error());
        }
        Ok(())
    }

    fn numericoid(&mut self) -> Result<&'a str> {
        let start = self.at;
        self.number()?;
        let mut arcs = 1;
        while self.peek() == Some(b'.') {
            self.at += 1;
            self.number()?;
            arcs += 1;
        }
        if arcs < 2 {
            return Err(self.error());
        }
        Ok(&self.text[start..self.at])
    }

    fn descr(&mut self) -> Result<&'a str> {
        if !self.peek().is_some_and(|b| b.is_ascii_alphabetic()) {
            return Err(self.error());
        }
        Ok(self.take_while(|b| b.is_ascii_alphanumeric() || b == b'-'))
    }

    fn oid(&mut self) -> Result<&'a str> {
        match self.peek() {
            Some(b'0'..=b'9') => self.numericoid(),
            _ => self.descr(),
        }
    }

    fn oids(&mut self) -> Result<Vec<String>> {
        if self.peek() != Some(b'(') {
            return Ok(vec![self.oid()?.to_owned()]);
        }
        self.at += 1;
        self.spaces();
        let mut oids = vec![self.oid()?.to_owned()];
        loop {
            self.spaces();
            match self.peek() {
                Some(b'$') => {
                    self.at += 1;
                    self.spaces();
                    oids.push(self.oid()?.to_owned());
                }
                _ => break,
            }
        }
        self.eat(b')')?;
        Ok(oids)
    }

    fn attribute_syntax(&mut self) -> Result<(&'a str, Option<u64>)> {
        if self.peek() != Some(b'\'') {
            return self.noidlen();
        }
        self.at += 1;
        let oid = match self.peek() {
            Some(b'0'..=b'9') => self.numericoid()?,
            _ => match self.word()? {
                word if word.eq_ignore_ascii_case("OctetString") => OctetString::OID,
                _ => return Err(self.error()),
            },
        };
        self.eat(b'\'')?;
        Ok((oid, None))
    }

    fn noidlen(&mut self) -> Result<(&'a str, Option<u64>)> {
        let oid = self.numericoid()?;
        let mut bound = None;
        if self.peek() == Some(b'{') {
            self.at += 1;
            let at = self.at;
            self.number()?;
            bound = Some(
                self.text[at..self.at]
                    .parse()
                    .map_err(|_| Error::Syntax { what: self.what, at })?,
            );
            self.eat(b'}')?;
        }
        Ok((oid, bound))
    }

    fn list<T>(&mut self, item: impl Fn(&mut Self) -> Result<T>) -> Result<Vec<T>> {
        if self.peek() != Some(b'(') {
            return Ok(vec![item(self)?]);
        }
        self.at += 1;
        let mut spaced = self.spaces();
        let mut items = Vec::new();
        while self.peek() != Some(b')') {
            if !items.is_empty() && spaced == 0 {
                return Err(self.error());
            }
            items.push(item(self)?);
            spaced = self.spaces();
        }
        self.at += 1;
        Ok(items)
    }

    fn qdescr(&mut self) -> Result<String> {
        self.eat(b'\'')?;
        let descr = self.descr()?.to_owned();
        self.eat(b'\'')?;
        Ok(descr)
    }

    fn qdescrs(&mut self) -> Result<Vec<String>> {
        self.list(Reader::qdescr)
    }

    fn qdstring(&mut self) -> Result<String> {
        self.eat(b'\'')?;
        let mut text = String::new();
        loop {
            let run = self.take_while(|b| b != b'\'' && b != b'\\');
            text.push_str(run);
            match self.peek() {
                Some(b'\'') => break,
                Some(b'\\') => match self.text.as_bytes().get(self.at + 1..self.at + 3) {
                    Some(b"27") => {
                        text.push('\'');
                        self.at += 3;
                    }
                    Some(b"5C" | b"5c") => {
                        text.push('\\');
                        self.at += 3;
                    }
                    _ => {
                        text.push('\\');
                        self.at += 1;
                    }
                },
                _ => return Err(self.error()),
            }
        }
        self.at += 1;
        Ok(text)
    }

    fn qdstrings(&mut self) -> Result<Vec<String>> {
        self.list(Reader::qdstring)
    }
}
