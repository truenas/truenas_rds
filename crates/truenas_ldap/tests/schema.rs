// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 4512's descriptions and root DSE, with the definitions that RFC 4512, RFC 4517 and RFC 4519 write in
//! that form, and the form of [MS-ADTS] 3.1.1.3.1.1.1. A definition that a document wraps over lines is
//! joined with single spaces, as RFC 4517 §3.3.1 says it is transferred.

use std::time::{Duration, Instant};

use truenas_ldap::schema::{
    AttributeTypeDescription, Extension, Kind, MatchingRuleDescription, ObjectClassDescription, RootDse,
    Subschema, SyntaxDescription, Usage,
};
use truenas_ldap::{Attribute, Entry, Error};
use truenas_testkit::under_memcheck;

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| value.to_string()).collect()
}

fn entry(attributes: &[(&str, &[&str])]) -> Entry {
    Entry {
        dn: String::new(),
        attributes: attributes
            .iter()
            .map(|(name, values)| Attribute {
                name: name.to_string(),
                values: values.iter().map(|value| value.as_bytes().to_vec()).collect(),
            })
            .collect(),
    }
}

fn attribute_type(text: &str) -> AttributeTypeDescription {
    text.parse().unwrap_or_else(|err| panic!("{text}: {err}"))
}

/// RFC 4512 §3.4 and RFC 4517 §3.3.1, createTimestamp.
#[test]
fn rfc4512_4_1_2_an_attribute_type() {
    let found = attribute_type(
        "( 2.5.18.1 NAME 'createTimestamp' EQUALITY generalizedTimeMatch \
         ORDERING generalizedTimeOrderingMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.24 SINGLE-VALUE \
         NO-USER-MODIFICATION USAGE directoryOperation )",
    );
    let want = AttributeTypeDescription {
        oid: "2.5.18.1".into(),
        names: strings(&["createTimestamp"]),
        equality: Some("generalizedTimeMatch".into()),
        ordering: Some("generalizedTimeOrderingMatch".into()),
        syntax: Some("1.3.6.1.4.1.1466.115.121.1.24".into()),
        single_value: true,
        no_user_modification: true,
        usage: Usage::DirectoryOperation,
        ..AttributeTypeDescription::default()
    };
    assert_eq!(found, want);
}

/// RFC 4512 §4.1.2 and §4.1: every field, with the bound of §4.1.2's example, both escapes of `dstring` and
/// extensions of one string and of a list.
#[test]
fn rfc4512_4_1_2_every_field_of_an_attribute_type() {
    let found = attribute_type(
        "( 1.3.6.1.4.1.32473.1 NAME ( 'first' 'second' ) DESC 'it\\27s a \\5C and a \\5c' OBSOLETE SUP name \
         EQUALITY caseIgnoreMatch ORDERING caseIgnoreOrderingMatch SUBSTR caseIgnoreSubstringsMatch \
         SYNTAX 1.3.6.4.1.1466.0{64} SINGLE-VALUE COLLECTIVE NO-USER-MODIFICATION USAGE dSAOperation \
         X-ORIGIN ( 'RFC 4519' 'user defined' ) X-NOT-HUMAN-READABLE 'TRUE' )",
    );
    let want = AttributeTypeDescription {
        oid: "1.3.6.1.4.1.32473.1".into(),
        names: strings(&["first", "second"]),
        description: Some("it's a \\ and a \\".into()),
        obsolete: true,
        superior: Some("name".into()),
        equality: Some("caseIgnoreMatch".into()),
        ordering: Some("caseIgnoreOrderingMatch".into()),
        substring: Some("caseIgnoreSubstringsMatch".into()),
        syntax: Some("1.3.6.4.1.1466.0".into()),
        bound: Some(64),
        single_value: true,
        collective: true,
        no_user_modification: true,
        usage: Usage::DsaOperation,
        extensions: vec![
            Extension {
                name: "X-ORIGIN".into(),
                values: strings(&["RFC 4519", "user defined"]),
            },
            Extension {
                name: "X-NOT-HUMAN-READABLE".into(),
                values: strings(&["TRUE"]),
            },
        ],
    };
    assert_eq!(found, want);
    for (usage, want) in [
        ("", Usage::UserApplications),
        (" USAGE userApplications", Usage::UserApplications),
        (" USAGE distributedOperation", Usage::DistributedOperation),
    ] {
        let found = attribute_type(&format!("( 2.5.4.3 SUP name{usage} )"));
        assert_eq!(found.usage, want, "{usage}");
    }
}

/// RFC 4512 §4.2, RFC 4519 §3.12, RFC 4512 §2.4.1 and RFC 4517 §3.3.24, with a class of no kind, which §4.1.1
/// makes STRUCTURAL.
#[test]
fn rfc4512_4_1_1_an_object_class() {
    let class =
        |text: &str| -> ObjectClassDescription { text.parse().unwrap_or_else(|err| panic!("{text}: {err}")) };
    assert_eq!(
        class(
            "( 2.5.20.1 NAME 'subschema' AUXILIARY MAY ( dITStructureRules $ nameForms $ ditContentRules $ \
             objectClasses $ attributeTypes $ matchingRules $ matchingRuleUse ) )"
        ),
        ObjectClassDescription {
            oid: "2.5.20.1".into(),
            names: strings(&["subschema"]),
            kind: Kind::Auxiliary,
            may: strings(&[
                "dITStructureRules",
                "nameForms",
                "ditContentRules",
                "objectClasses",
                "attributeTypes",
                "matchingRules",
                "matchingRuleUse",
            ]),
            ..ObjectClassDescription::default()
        }
    );
    assert_eq!(
        class(
            "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ \
             telephoneNumber $ seeAlso $ description ) )"
        ),
        ObjectClassDescription {
            oid: "2.5.6.6".into(),
            names: strings(&["person"]),
            superiors: strings(&["top"]),
            kind: Kind::Structural,
            must: strings(&["sn", "cn"]),
            may: strings(&["userPassword", "telephoneNumber", "seeAlso", "description"]),
            ..ObjectClassDescription::default()
        }
    );
    let top = class("( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )");
    assert_eq!((top.kind, top.must), (Kind::Abstract, strings(&["objectClass"])));
    let country =
        class("( 2.5.6.2 NAME 'country' SUP top STRUCTURAL MUST c MAY ( searchGuide $ description ) )");
    assert_eq!(
        (country.must, country.may),
        (strings(&["c"]), strings(&["searchGuide", "description"]))
    );
    assert_eq!(
        class(
            "( 1.3.6.1.4.1.32473.2 DESC 'an example' OBSOLETE SUP ( top $ 2.5.6.6 ) X-ORIGIN 'user defined' )"
        ),
        ObjectClassDescription {
            oid: "1.3.6.1.4.1.32473.2".into(),
            description: Some("an example".into()),
            obsolete: true,
            superiors: strings(&["top", "2.5.6.6"]),
            kind: Kind::Structural,
            extensions: vec![Extension {
                name: "X-ORIGIN".into(),
                values: strings(&["user defined"]),
            }],
            ..ObjectClassDescription::default()
        }
    );
}

/// RFC 4517 §3.3.19, caseIgnoreMatch, and §4.1.3's other fields.
#[test]
fn rfc4512_4_1_3_a_matching_rule() {
    let rule: MatchingRuleDescription =
        "( 2.5.13.2 NAME 'caseIgnoreMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"
            .parse()
            .unwrap();
    assert_eq!(
        rule,
        MatchingRuleDescription {
            oid: "2.5.13.2".into(),
            names: strings(&["caseIgnoreMatch"]),
            syntax: "1.3.6.1.4.1.1466.115.121.1.15".into(),
            ..MatchingRuleDescription::default()
        }
    );
    let rule: MatchingRuleDescription =
        "( 1.3.6.1.4.1.32473.3 DESC 'old' OBSOLETE SYNTAX 1.3.6.1.4.1.1466.115.121.1.38 X-A 'b' )"
            .parse()
            .unwrap();
    assert_eq!(
        (rule.description.as_deref(), rule.obsolete, rule.extensions.len()),
        (Some("old"), true, 1)
    );
}

/// RFC 4517 §3.3.1 and §3.3.25, an LDAP syntax with and without DESC.
#[test]
fn rfc4512_4_1_5_a_syntax() {
    let syntax: SyntaxDescription = "( 1.3.6.1.4.1.1466.115.121.1.3 DESC 'Attribute Type Description' )"
        .parse()
        .unwrap();
    assert_eq!(
        syntax,
        SyntaxDescription {
            oid: "1.3.6.1.4.1.1466.115.121.1.3".into(),
            description: Some("Attribute Type Description".into()),
            extensions: Vec::new(),
        }
    );
    let bare: SyntaxDescription = "( 1.3.6.1.4.1.1466.115.121.1.40 X-NOT-HUMAN-READABLE 'TRUE' )"
        .parse()
        .unwrap();
    assert_eq!((bare.description, bare.extensions.len()), (None, 1));
}

/// RFC 4512 §4.1 and §1.4: the lists of `qdescrs`, `oids` and `qdstrings` in each form that their ABNF
/// admits, with WSP of none or many, and keywords in any case, as RFC 4234 §2.3 reads an ABNF string.
#[test]
fn rfc4512_4_1_the_forms_of_the_productions() {
    let names = |list: &str| attribute_type(&format!("( 2.5.4.3 NAME {list} SUP name )")).names;
    assert_eq!(names("'cn'"), strings(&["cn"]));
    assert_eq!(names("('cn')"), strings(&["cn"]));
    assert_eq!(names("( 'cn' 'commonName' )"), strings(&["cn", "commonName"]));
    assert_eq!(names("( )"), strings(&[]));
    assert_eq!(names("()"), strings(&[]));

    let must = |list: &str| -> Vec<String> {
        let class: ObjectClassDescription = format!("( 2.5.6.6 MUST {list} )").parse().unwrap();
        class.must
    };
    assert_eq!(must("(sn$cn)"), strings(&["sn", "cn"]));
    assert_eq!(must("(  2.5.4.4  $  cn  )"), strings(&["2.5.4.4", "cn"]));

    let empty = attribute_type("( 2.5.4.3 SUP name X-EMPTY ( ) )");
    assert_eq!(
        empty.extensions,
        [Extension {
            name: "X-EMPTY".into(),
            values: Vec::new(),
        }]
    );

    assert_eq!(
        attribute_type("(2.5.4.3 SUP name)").superior.as_deref(),
        Some("name")
    );
    assert_eq!(
        attribute_type("(   2.5.4.3   SUP   name   )").superior.as_deref(),
        Some("name")
    );
    let lower = attribute_type("( 2.5.4.3 name 'cn' sup name single-value usage DSAOPERATION x-origin 'b' )");
    assert_eq!(
        (
            lower.names,
            lower.superior.as_deref(),
            lower.single_value,
            lower.usage
        ),
        (strings(&["cn"]), Some("name"), true, Usage::DsaOperation)
    );
    assert_eq!(lower.extensions[0].name, "x-origin");
}

/// RFC 4512 §4.1 and §1.4: what the ABNF does not admit, with where each stops where that is the point.
#[test]
fn rfc4512_4_1_what_does_not_parse() {
    let refused = |what: &'static str, text: &str, parsed: Result<(), Error>, at: Option<usize>| match parsed
    {
        Err(Error::Syntax {
            what: found,
            at: stop,
        }) if found == what => {
            if let Some(at) = at {
                assert_eq!(stop, at, "{text}");
            }
        }
        other => panic!("{text}: {other:?}"),
    };
    let attribute = |text: &str, at: Option<usize>| {
        refused(
            "an attribute type description",
            text,
            text.parse::<AttributeTypeDescription>().map(drop),
            at,
        )
    };
    attribute("( 2.5.4.3 SUP name NAME 'cn' )", Some(19));
    attribute("( 2.5.4.3 SUP name SUP cn )", Some(19));
    attribute("( 2.5.4.3 SUP name MUST cn )", Some(19));
    attribute("( 2.5.4.3 SUP name X-A 'b' SINGLE-VALUE )", Some(27));
    attribute("( 2.5.4.3 NAME 'cn' )", None);
    attribute("( 2.5.4.3 NAME 'cn'SUP name )", Some(19));
    attribute("( 2.05.4.3 SUP name )", None);
    attribute("( 2 SUP name )", None);
    attribute("( 2.5.4.3 DESC 'open SUP name )", None);
    attribute("( 2.5.4.3 NAME ( 'a''b' ) SUP name )", None);
    attribute("( 2.5.4.3 NAME '1a' SUP name )", None);
    attribute("( 2.5.4.3 SUP name USAGE other )", None);
    attribute("( 2.5.4.3 SUP name X-A1 'b' )", Some(19));
    attribute("( 2.5.4.3 SUP name X- 'b' )", Some(19));
    attribute("( 2.5.4.3 SUP 'name' )", None);
    attribute("( 2.5.4.3 SUP name SYNTAX 1.2.3{} )", None);
    attribute("( 2.5.4.3 SUP name ) ", Some(20));
    attribute(" ( 2.5.4.3 SUP name )", Some(0));
    attribute("( 2.5.4.3 SUP name", None);
    attribute("( -x SUP name )", Some(2));
    attribute("( 1a SUP name )", None);

    let class = |text: &str| {
        refused(
            "an object class description",
            text,
            text.parse::<ObjectClassDescription>().map(drop),
            None,
        )
    };
    class("( 2.5.6.6 MUST ( ) )");
    class("( 2.5.6.6 MUST ( sn $ ) )");
    class("( 2.5.6.6 MUST ( sn cn ) )");
    class("( 2.5.6.6 STRUCTURAL ABSTRACT )");
    class("( 2.5.6.6 MAY sn MUST cn )");

    let rule = |text: &str| {
        refused(
            "a matching rule description",
            text,
            text.parse::<MatchingRuleDescription>().map(drop),
            None,
        )
    };
    rule("( 2.5.13.2 NAME 'caseIgnoreMatch' )");
    rule("( 2.5.13.2 SYNTAX caseIgnoreMatch )");
    rule("( 2.5.13.2 SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' )");

    refused(
        "an LDAP syntax description",
        "( 1.3.6.1.4.1.1466.115.121.1.3 NAME 'x' )",
        "( 1.3.6.1.4.1.1466.115.121.1.3 NAME 'x' )"
            .parse::<SyntaxDescription>()
            .map(drop),
        Some(31),
    );
}

/// [MS-ADTS] 3.1.1.3.1.1.1: Active Directory's attribute types, whose SYNTAX is a numeric OID in single
/// quotes or the word OctetString, which stands for the Octet String syntax of RFC 4517 §3.3.25. The
/// definitions are sAMAccountName and repsFrom as [MS-ADA3] gives them.
#[test]
fn ms_adts_3_1_1_3_1_1_1_the_form_of_active_directory() {
    let account = attribute_type(
        "( 1.2.840.113556.1.4.221 NAME 'sAMAccountName' SYNTAX '1.3.6.1.4.1.1466.115.121.1.15' \
         SINGLE-VALUE )",
    );
    assert_eq!(
        account,
        AttributeTypeDescription {
            oid: "1.2.840.113556.1.4.221".into(),
            names: strings(&["sAMAccountName"]),
            syntax: Some("1.3.6.1.4.1.1466.115.121.1.15".into()),
            single_value: true,
            ..AttributeTypeDescription::default()
        }
    );
    let link =
        attribute_type("( 1.2.840.113556.1.2.91 NAME 'repsFrom' SYNTAX 'OctetString' NO-USER-MODIFICATION )");
    assert_eq!(
        (link.syntax.as_deref(), link.no_user_modification, link.usage),
        (
            Some("1.3.6.1.4.1.1466.115.121.1.40"),
            true,
            Usage::UserApplications
        )
    );
    for text in [
        "( 1.2.840.113556.1.2.91 SYNTAX 'Other' )",
        "( 1.2.840.113556.1.2.91 SYNTAX '1.3.6.1.4.1.1466.115.121.1.15{64}' )",
        "( 1.2.840.113556.1.2.91 SYNTAX '1.3.6.1.4.1.1466.115.121.1.15 )",
    ] {
        assert!(text.parse::<AttributeTypeDescription>().is_err(), "{text}");
    }
}

/// The forms that 389 Directory Server writes beyond RFC 4512 §4.1, which FreeIPA's subschema holds: an OID
/// that is a short name, an empty DESC, and a backslash that begins no escape. A description so named is
/// found by its OID as by its names.
#[test]
fn the_forms_of_389_directory_server() {
    let host: ObjectClassDescription = "( nsHost-oid NAME 'nsHost' DESC 'Netscape defined objectclass' \
                                        SUP top STRUCTURAL MUST cn MAY ( serverHostName $ description ) \
                                        X-ORIGIN 'Netscape' )"
        .parse()
        .unwrap();
    assert_eq!(
        host,
        ObjectClassDescription {
            oid: "nsHost-oid".into(),
            names: strings(&["nsHost"]),
            description: Some("Netscape defined objectclass".into()),
            superiors: strings(&["top"]),
            kind: Kind::Structural,
            must: strings(&["cn"]),
            may: strings(&["serverHostName", "description"]),
            extensions: vec![Extension {
                name: "X-ORIGIN".into(),
                values: strings(&["Netscape"]),
            }],
            ..ObjectClassDescription::default()
        }
    );
    let challenge = attribute_type(
        "( acmeChallengeId-oid NAME 'acmeChallengeId'  SUP name EQUALITY caseIgnoreMatch SUBSTR \
         caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE \
         X-ORIGIN 'user defined' )",
    );
    assert_eq!(
        (
            challenge.oid.as_str(),
            challenge.superior.as_deref(),
            challenge.single_value
        ),
        ("acmeChallengeId-oid", Some("name"), true)
    );
    let empty: ObjectClassDescription =
        "( 1.3.6.1.4.1.32473.4 NAME 'rewriterEntry' DESC '' SUP top STRUCTURAL \
                                         MUST nsslapd-libPath )"
            .parse()
            .unwrap();
    assert_eq!(
        (empty.description.as_deref(), empty.must),
        (Some(""), strings(&["nsslapd-libPath"]))
    );
    let rule: MatchingRuleDescription =
        "( 1.3.6.1.4.1.32473.5 NAME 'listMatch' DESC 'the escaping of \"\\\" and \
                                         \"$\" characters, and \\5C, \\27 and \\41' \
                                         SYNTAX 1.3.6.1.4.1.1466.115.121.1.58 )"
            .parse()
            .unwrap();
    assert_eq!(
        rule.description.as_deref(),
        Some("the escaping of \"\\\" and \"$\" characters, and \\, ' and \\41")
    );
    let schema = Subschema {
        object_classes: vec![host],
        ..Subschema::default()
    };
    for name in ["nsHost-oid", "NSHOST-OID", "nshost"] {
        assert_eq!(
            schema.object_class(name).map(|found| found.oid.as_str()),
            Some("nsHost-oid"),
            "{name}"
        );
    }
}

fn subschema() -> Subschema {
    Subschema::from_entry(&entry(&[
        (
            "attributeTypes",
            &[
                "( 2.5.4.41 NAME 'name' EQUALITY caseIgnoreMatch SUBSTR caseIgnoreSubstringsMatch \
                 SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                "( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name )",
                "( 1.3.6.1.4.1.32473.10 NAME 'top10' EQUALITY first SYNTAX 1.3.6.1.4.1.32473.0{64} )",
                "( 1.3.6.1.4.1.32473.11 NAME 'middle' SUP top10 ORDERING second )",
                "( 1.3.6.1.4.1.32473.12 NAME 'bottom' SUP middle EQUALITY third )",
                "( 1.3.6.1.4.1.32473.13 NAME 'own' SUP top10 SYNTAX 1.3.6.1.4.1.32473.1 )",
                "( 1.3.6.1.4.1.32473.14 NAME 'orphan' SUP missing )",
                "( 1.3.6.1.4.1.32473.15 NAME 'loop' SUP round )",
                "( 1.3.6.1.4.1.32473.16 NAME 'round' SUP loop SYNTAX 1.3.6.1.4.1.32473.2 )",
                "( 1.3.6.1.4.1.32473.17 NAME 'twice' SYNTAX 1.3.6.1.4.1.32473.3 )",
                "( 1.3.6.1.4.1.32473.18 NAME 'TWICE' SYNTAX 1.3.6.1.4.1.32473.4 )",
                "( 1.3.6.1.4.1.32473.19 NAME 'byOid' SUP 1.3.6.1.4.1.32473.10 )",
                "( 1.3.6.1.4.1.32473.21 NAME 'doubled' SUP twice )",
            ],
        ),
        (
            "objectClasses",
            &["( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) )"],
        ),
        (
            "matchingRules",
            &["( 2.5.13.2 NAME 'caseIgnoreMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )"],
        ),
        (
            "ldapSyntaxes",
            &["( 1.3.6.1.4.1.1466.115.121.1.15 DESC 'Directory String' )"],
        ),
    ]))
    .unwrap()
}

/// RFC 4512 §4.2 and §4.4: a subschema entry's four attributes of descriptions, which fail together.
#[test]
fn rfc4512_4_2_a_subschema_entry() {
    let schema = subschema();
    assert_eq!(
        (
            schema.attribute_types.len(),
            schema.object_classes.len(),
            schema.matching_rules.len(),
            schema.syntaxes.len()
        ),
        (13, 1, 1, 1)
    );
    assert_eq!(schema.matching_rules[0].names, strings(&["caseIgnoreMatch"]));
    assert_eq!(
        schema.syntaxes[0].description.as_deref(),
        Some("Directory String")
    );
    assert_eq!(
        Subschema::ATTRIBUTES,
        ["attributeTypes", "objectClasses", "matchingRules", "ldapSyntaxes"]
    );
    assert_eq!(Subschema::from_entry(&entry(&[])).unwrap(), Subschema::default());
    let broken = entry(&[(
        "objectClasses",
        &["( 2.5.6.6 NAME 'person' )", "( 2.5.6.0 MUST )"],
    )]);
    assert!(matches!(
        Subschema::from_entry(&broken),
        Err(Error::Syntax { .. })
    ));
    let mut binary = entry(&[]);
    binary.attributes.push(Attribute {
        name: "ldapSyntaxes".into(),
        values: vec![b"( 1.2 DESC '\xff' )".to_vec()],
    });
    assert!(matches!(Subschema::from_entry(&binary), Err(Error::Malformed(_))));
}

/// RFC 4512 §1.4: a short name finds what it names without regard to case, a numeric OID finds by its digits,
/// and a name that two attribute types have finds neither.
#[test]
fn rfc4512_1_4_a_name_or_an_oid() {
    let schema = subschema();
    for name in ["2.5.4.3", "cn", "CN", "commonName"] {
        assert_eq!(schema.attribute_type(name).unwrap().oid, "2.5.4.3", "{name}");
    }
    assert!(schema.attribute_type("2.5.4.30").is_none());
    assert!(schema.attribute_type("sn").is_none());
    assert!(schema.attribute_type("twice").is_none());
    assert_eq!(schema.object_class("PERSON").unwrap().oid, "2.5.6.6");
    assert!(schema.object_class("cn").is_none());
}

/// RFC 4512 §4.1.2, with RFC 4519's `cn`, which is `name` by its SUP: a field left out comes from the nearest
/// supertype that has it, and a bound comes with its SYNTAX. A SUP finds its supertype by OID or by name as
/// §1.4 has one found, so a name that two attribute types share finds none.
#[test]
fn rfc4512_4_1_2_what_a_supertype_gives() {
    let schema = subschema();
    let cn = schema.inherited("commonName").unwrap().unwrap();
    assert_eq!(
        (
            cn.syntax.as_deref(),
            cn.equality.as_deref(),
            cn.ordering.as_deref(),
            cn.substring.as_deref(),
            cn.names
        ),
        (
            Some("1.3.6.1.4.1.1466.115.121.1.15"),
            Some("caseIgnoreMatch"),
            None,
            Some("caseIgnoreSubstringsMatch"),
            strings(&["cn", "commonName"])
        )
    );
    let bottom = schema.inherited("bottom").unwrap().unwrap();
    assert_eq!(
        (
            bottom.syntax.as_deref(),
            bottom.bound,
            bottom.equality.as_deref(),
            bottom.ordering.as_deref()
        ),
        (
            Some("1.3.6.1.4.1.32473.0"),
            Some(64),
            Some("third"),
            Some("second")
        )
    );
    let own = schema.inherited("own").unwrap().unwrap();
    assert_eq!(
        (own.syntax.as_deref(), own.bound, own.equality.as_deref()),
        (Some("1.3.6.1.4.1.32473.1"), None, Some("first"))
    );
    let by_oid = schema.inherited("byOid").unwrap().unwrap();
    assert_eq!(
        (by_oid.syntax.as_deref(), by_oid.bound, by_oid.equality.as_deref()),
        (Some("1.3.6.1.4.1.32473.0"), Some(64), Some("first"))
    );
    assert!(matches!(schema.inherited("doubled"), Err(Error::Malformed(_))));
    assert!(schema.inherited("nothing").unwrap().is_none());
    assert!(matches!(schema.inherited("orphan"), Err(Error::Malformed(_))));
    assert!(matches!(schema.inherited("loop"), Err(Error::Malformed(_))));
}

#[test]
fn a_chain_of_supertypes_is_walked_in_linear_time() {
    if under_memcheck() {
        return truenas_testkit::skipped("memcheck slows the walk past the time that the test allows");
    }
    const TYPES: usize = 40_000;
    let attribute_types = (0..TYPES)
        .map(|n| AttributeTypeDescription {
            oid: format!("1.3.6.1.4.1.32473.20.{n}"),
            names: vec![format!("link{n}")],
            superior: (n + 1 < TYPES).then(|| format!("link{}", n + 1)),
            syntax: (n + 1 == TYPES).then(|| "1.3.6.1.4.1.1466.115.121.1.15".to_owned()),
            ..AttributeTypeDescription::default()
        })
        .collect();
    let schema = Subschema {
        attribute_types,
        ..Subschema::default()
    };
    let started = Instant::now();
    let first = schema.inherited("link0").unwrap().unwrap();
    let took = started.elapsed();
    assert_eq!(first.syntax.as_deref(), Some("1.3.6.1.4.1.1466.115.121.1.15"));
    assert!(took < Duration::from_secs(5), "{took:?}");
}

/// RFC 4512 §5.1, each attribute of the root DSE by the syntax that §5.1 gives it.
#[test]
fn rfc4512_5_1_the_root_dse() {
    let root = entry(&[
        ("altServer", &["ldap://other.example.com/"]),
        ("namingContexts", &["dc=example,dc=com", "o=other"]),
        (
            "supportedControl",
            &["1.2.840.113556.1.4.319", "1.2.840.113556.1.4.473"],
        ),
        ("supportedExtension", &["1.3.6.1.4.1.4203.1.11.3"]),
        ("supportedFeatures", &["1.3.6.1.4.1.4203.1.5.1"]),
        ("supportedLDAPVersion", &["3"]),
        ("supportedSASLMechanisms", &["GSSAPI", "EXTERNAL"]),
        ("subschemaSubentry", &["cn=Subschema"]),
    ]);
    let dse = RootDse::from_entry(&root).unwrap();
    assert_eq!(
        dse,
        RootDse {
            alt_servers: strings(&["ldap://other.example.com/"]),
            naming_contexts: strings(&["dc=example,dc=com", "o=other"]),
            supported_controls: strings(&["1.2.840.113556.1.4.319", "1.2.840.113556.1.4.473"]),
            supported_extensions: strings(&["1.3.6.1.4.1.4203.1.11.3"]),
            supported_features: strings(&["1.3.6.1.4.1.4203.1.5.1"]),
            supported_versions: vec![3],
            supported_sasl_mechanisms: strings(&["GSSAPI", "EXTERNAL"]),
            subschema_subentry: Some("cn=Subschema".into()),
        }
    );
    assert!(dse.supports_control("1.2.840.113556.1.4.473"));
    assert!(!dse.supports_control("1.2.840.113556.1.4.474"));
    assert!(dse.supports_extension("1.3.6.1.4.1.4203.1.11.3"));
    assert!(!dse.supports_extension("1.2.840.113556.1.4.319"));
    let mut asked = RootDse::ATTRIBUTES.to_vec();
    asked.sort_unstable();
    let mut held: Vec<&str> = root
        .attributes
        .iter()
        .map(|attribute| attribute.name.as_str())
        .collect();
    held.sort_unstable();
    assert_eq!(asked, held);
    assert_eq!(RootDse::from_entry(&entry(&[])).unwrap(), RootDse::default());
    for (name, value) in [
        ("supportedLDAPVersion", "03"),
        ("supportedControl", "1.02"),
        ("supportedExtension", "-cn"),
        ("namingContexts", "no equals"),
        ("subschemaSubentry", "no equals"),
        ("altServer", "ldap://ünïcode/"),
        ("supportedSASLMechanisms", ""),
    ] {
        let one = entry(&[(name, &[value])]);
        assert!(RootDse::from_entry(&one).is_err(), "{name}: {value}");
    }
}
