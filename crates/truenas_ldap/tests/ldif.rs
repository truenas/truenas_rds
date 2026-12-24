// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! RFC 2849, with every example that it gives and the errata that correct it. Example 3 is as erratum 2258
//! corrects it. The comment that Example 4 wraps over two lines is folded as note 2 has it, and Examples 5
//! and 6 leave out the empty line that each prints inside a record, which would end the record there.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use truenas_ldap::ldif::{Change, ChangeRecord, Reader, Record, Writer};
use truenas_ldap::{Attribute, Control, Entry, Error, Modification};
use truenas_testkit::under_memcheck;

fn attribute(name: &str, values: &[&str]) -> Attribute {
    Attribute {
        name: name.into(),
        values: values.iter().map(|value| value.as_bytes().to_vec()).collect(),
    }
}

fn entry(dn: &str, attributes: Vec<Attribute>) -> Record {
    Record::Entry(Entry {
        dn: dn.into(),
        attributes,
    })
}

fn change(dn: &str, controls: Vec<Control<'static>>, change: Change) -> Record {
    Record::Change(ChangeRecord {
        dn: dn.into(),
        controls,
        change,
    })
}

fn read(text: &str) -> Vec<Record> {
    Reader::new(text.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap_or_else(|err| panic!("{err}"))
}

fn only_entry(records: Vec<Record>) -> Entry {
    match <[Record; 1]>::try_from(records) {
        Ok([Record::Entry(entry)]) => entry,
        other => panic!("{other:?}"),
    }
}

fn person(classes: &[&str]) -> Attribute {
    attribute("objectclass", classes)
}

const EXAMPLE_1: &str = "\
version: 1
dn: cn=Barbara Jensen, ou=Product Development, dc=airius, dc=com
objectclass: top
objectclass: person
objectclass: organizationalPerson
cn: Barbara Jensen
cn: Barbara J Jensen
cn: Babs Jensen
sn: Jensen
uid: bjensen
telephonenumber: +1 408 555 1212
description: A big sailing fan.

dn: cn=Bjorn Jensen, ou=Accounting, dc=airius, dc=com
objectclass: top
objectclass: person
objectclass: organizationalPerson
cn: Bjorn Jensen
sn: Jensen
telephonenumber: +1 408 555 1212
";

/// Example 1: two entries, whose lines of one attribute are the values of one attribute.
#[test]
fn rfc2849_example_1_two_entries() {
    let classes = ["top", "person", "organizationalPerson"];
    assert_eq!(
        read(EXAMPLE_1),
        [
            entry(
                "cn=Barbara Jensen, ou=Product Development, dc=airius, dc=com",
                vec![
                    person(&classes),
                    attribute("cn", &["Barbara Jensen", "Barbara J Jensen", "Babs Jensen"]),
                    attribute("sn", &["Jensen"]),
                    attribute("uid", &["bjensen"]),
                    attribute("telephonenumber", &["+1 408 555 1212"]),
                    attribute("description", &["A big sailing fan."]),
                ]
            ),
            entry(
                "cn=Bjorn Jensen, ou=Accounting, dc=airius, dc=com",
                vec![
                    person(&classes),
                    attribute("cn", &["Bjorn Jensen"]),
                    attribute("sn", &["Jensen"]),
                    attribute("telephonenumber", &["+1 408 555 1212"]),
                ]
            ),
        ]
    );
}

const EXAMPLE_2: &str = "\
version: 1
dn:cn=Barbara Jensen, ou=Product Development, dc=airius, dc=com
objectclass:top
objectclass:person
objectclass:organizationalPerson
cn:Barbara Jensen
cn:Barbara J Jensen
cn:Babs Jensen
sn:Jensen
uid:bjensen
telephonenumber:+1 408 555 1212
description:Babs is a big sailing fan, and travels extensively in sea
 rch of perfect sailing conditions.
title:Product Manager, Rod and Reel Division
";

/// Example 2 and note 2: a folded value is joined without the one space that begins its continuation, and
/// FILL may be no space at all.
#[test]
fn rfc2849_example_2_a_folded_value() {
    let found = only_entry(read(EXAMPLE_2));
    assert_eq!(
        found.dn,
        "cn=Barbara Jensen, ou=Product Development, dc=airius, dc=com"
    );
    assert_eq!(
        found.first("description"),
        Some("Babs is a big sailing fan, and travels extensively in search of perfect sailing conditions.")
    );
    assert_eq!(
        found.first("title"),
        Some("Product Manager, Rod and Reel Division")
    );
    assert_eq!(found.attributes.len(), 7);
}

const EXAMPLE_3: &str = "\
version: 1
dn: cn=Gern Jensen, ou=Product Testing, dc=airius, dc=com
objectclass: top
objectclass: person
objectclass: organizationalPerson
cn: Gern Jensen
cn: Gern O Jensen
sn: Jensen
uid: gernj
telephonenumber: +1 408 555 1212
description:: V2hhdCBhIGNhcmVmdWwgcmVhZGVyIHlvdSBhcmUhICBUaGlzIHZhbHVl
 IGlzIGJhc2UtNjQtZW5jb2RlZCBiZWNhdXNlIGl0IGhhcyBhIGNvbnRyb2wgY2hhcmFjdG
 VyIGluIGl0IChhIENSKS4NICBCeSB0aGUgd2F5LCB5b3Ugc2hvdWxkIHJlYWxseSBnZXQg
 b3V0IG1vcmUu
";

/// Example 3 and note 10: a value in base64 that is folded over lines.
#[test]
fn rfc2849_example_3_a_value_in_base64() {
    let found = only_entry(read(EXAMPLE_3));
    assert_eq!(
        found.get("description").unwrap().values,
        [b"What a careful reader you are!  This value is base-64-encoded because it has a control character \
           in it (a CR).\r  By the way, you should really get out more."
            .to_vec()]
    );
    assert_eq!(found.get("cn").unwrap().values.len(), 2);
}

const EXAMPLE_4: &str = "\
version: 1
dn:: b3U95Za25qWt6YOoLG89QWlyaXVz
# dn:: ou=<JapaneseOU>,o=Airius
objectclass: top
objectclass: organizationalUnit
ou:: 5Za25qWt6YOo
# ou:: <JapaneseOU>
ou;lang-ja:: 5Za25qWt6YOo
# ou;lang-ja:: <JapaneseOU>
ou;lang-ja;phonetic:: 44GI44GE44GO44KH44GG44G2
# ou;lang-ja:: <JapaneseOU_in_phonetic_representation>
ou;lang-en: Sales
description: Japanese office

dn:: dWlkPXJvZ2FzYXdhcmEsb3U95Za25qWt6YOoLG89QWlyaXVz
# dn:: uid=<uid>,ou=<JapaneseOU>,o=Airius
userpassword: {SHA}O3HSv1MusyL4kTjP+HKI5uxuNoM=
objectclass: top
objectclass: person
objectclass: organizationalPerson
objectclass: inetOrgPerson
uid: rogasawara
mail: rogasawara@airius.co.jp
givenname;lang-ja:: 44Ot44OJ44OL44O8
# givenname;lang-ja:: <JapaneseGivenname>
sn;lang-ja:: 5bCP56yg5Y6f
# sn;lang-ja:: <JapaneseSn>
cn;lang-ja:: 5bCP56yg5Y6fIOODreODieODi+ODvA==
# cn;lang-ja:: <JapaneseCn>
title;lang-ja:: 5Za25qWt6YOoIOmDqOmVtw==
# title;lang-ja:: <JapaneseTitle>
preferredlanguage: ja
givenname:: 44Ot44OJ44OL44O8
# givenname:: <JapaneseGivenname>
sn:: 5bCP56yg5Y6f
# sn:: <JapaneseSn>
cn:: 5bCP56yg5Y6fIOODreODieODi+ODvA==
# cn:: <JapaneseCn>
title:: 5Za25qWt6YOoIOmDqOmVtw==
# title:: <JapaneseTitle>
givenname;lang-ja;phonetic:: 44KN44Gp44Gr44O8
# givenname;lang-ja;phonetic::
 <JapaneseGivenname_in_phonetic_representation_kana>
sn;lang-ja;phonetic:: 44GK44GM44GV44KP44KJ
# sn;lang-ja;phonetic:: <JapaneseSn_in_phonetic_representation_kana>
cn;lang-ja;phonetic:: 44GK44GM44GV44KP44KJIOOCjeOBqeOBq+ODvA==
# cn;lang-ja;phonetic:: <JapaneseCn_in_phonetic_representation_kana>
title;lang-ja;phonetic:: 44GI44GE44GO44KH44GG44G2IOOBtuOBoeOCh+OBhg==
# title;lang-ja;phonetic::
# <JapaneseTitle_in_phonetic_representation_kana>
givenname;lang-en: Rodney
sn;lang-en: Ogasawara
cn;lang-en: Rodney Ogasawara
title;lang-en: Sales, Director
";

/// Example 4 and note 3: DNs and values of UTF-8 in base64, attribute descriptions with options, which are
/// attributes of their own, and comments between the lines of a record.
#[test]
fn rfc2849_example_4_utf8_options_and_comments() {
    assert_eq!(
        read(EXAMPLE_4),
        [
            entry(
                "ou=営業部,o=Airius",
                vec![
                    person(&["top", "organizationalUnit"]),
                    attribute("ou", &["営業部"]),
                    attribute("ou;lang-ja", &["営業部"]),
                    attribute("ou;lang-ja;phonetic", &["えいぎょうぶ"]),
                    attribute("ou;lang-en", &["Sales"]),
                    attribute("description", &["Japanese office"]),
                ]
            ),
            entry(
                "uid=rogasawara,ou=営業部,o=Airius",
                vec![
                    attribute("userpassword", &["{SHA}O3HSv1MusyL4kTjP+HKI5uxuNoM="]),
                    person(&["top", "person", "organizationalPerson", "inetOrgPerson"]),
                    attribute("uid", &["rogasawara"]),
                    attribute("mail", &["rogasawara@airius.co.jp"]),
                    attribute("givenname;lang-ja", &["ロドニー"]),
                    attribute("sn;lang-ja", &["小笠原"]),
                    attribute("cn;lang-ja", &["小笠原 ロドニー"]),
                    attribute("title;lang-ja", &["営業部 部長"]),
                    attribute("preferredlanguage", &["ja"]),
                    attribute("givenname", &["ロドニー"]),
                    attribute("sn", &["小笠原"]),
                    attribute("cn", &["小笠原 ロドニー"]),
                    attribute("title", &["営業部 部長"]),
                    attribute("givenname;lang-ja;phonetic", &["ろどにー"]),
                    attribute("sn;lang-ja;phonetic", &["おがさわら"]),
                    attribute("cn;lang-ja;phonetic", &["おがさわら ろどにー"]),
                    attribute("title;lang-ja;phonetic", &["えいぎょうぶ ぶちょう"]),
                    attribute("givenname;lang-en", &["Rodney"]),
                    attribute("sn;lang-en", &["Ogasawara"]),
                    attribute("cn;lang-en", &["Rodney Ogasawara"]),
                    attribute("title;lang-en", &["Sales, Director"]),
                ]
            ),
        ]
    );
}

const EXAMPLE_5: &str = "\
version: 1
dn: cn=Horatio Jensen, ou=Product Testing, dc=airius, dc=com
objectclass: top
objectclass: person
objectclass: organizationalPerson
cn: Horatio Jensen
cn: Horatio N Jensen
sn: Jensen
uid: hjensen
telephonenumber: +1 408 555 1212
jpegphoto:< file:///usr/local/directory/photos/hjensen.jpg
";

const PHOTO: &[u8] = &[0xff, 0xd8, 0xff, 0xe0];

fn photos(url: &str) -> truenas_ldap::Result<Vec<u8>> {
    match url {
        "file:///usr/local/directory/photos/hjensen.jpg" => Ok(PHOTO.to_vec()),
        "file:///usr/local/directory/photos/fiona.jpg" => Ok(PHOTO[..2].to_vec()),
        _ => Err(Error::Refused("an unknown photo")),
    }
}

/// Example 5 and note 6: a value that a URL names is what the caller resolves it to, and a reader with
/// nothing to resolve it refuses the record and ends.
#[test]
fn rfc2849_example_5_a_value_that_a_url_names() {
    let found: Vec<Record> = Reader::new(EXAMPLE_5.as_bytes())
        .resolving(photos)
        .collect::<Result<_, _>>()
        .unwrap();
    let found = only_entry(found);
    assert_eq!(found.get("jpegphoto").unwrap().values, [PHOTO]);
    assert_eq!(found.get("cn").unwrap().values.len(), 2);
    let mut unresolved = Reader::new(EXAMPLE_5.as_bytes());
    assert!(matches!(unresolved.next(), Some(Err(Error::Refused(_)))));
    assert!(unresolved.next().is_none());
}

const EXAMPLE_6: &str = "\
version: 1
# Add a new entry
dn: cn=Fiona Jensen, ou=Marketing, dc=airius, dc=com
changetype: add
objectclass: top
objectclass: person
objectclass: organizationalPerson
cn: Fiona Jensen
sn: Jensen
uid: fiona
telephonenumber: +1 408 555 1212
jpegphoto:< file:///usr/local/directory/photos/fiona.jpg

# Delete an existing entry
dn: cn=Robert Jensen, ou=Marketing, dc=airius, dc=com
changetype: delete

# Modify an entry's relative distinguished name
dn: cn=Paul Jensen, ou=Product Development, dc=airius, dc=com
changetype: modrdn
newrdn: cn=Paula Jensen
deleteoldrdn: 1

# Rename an entry and move all of its children to a new location in
# the directory tree (only implemented by LDAPv3 servers).
dn: ou=PD Accountants, ou=Product Development, dc=airius, dc=com
changetype: modrdn
newrdn: ou=Product Development Accountants
deleteoldrdn: 0
newsuperior: ou=Accounting, dc=airius, dc=com

# Modify an entry: add an additional value to the postaladdress
# attribute, completely delete the description attribute, replace
# the telephonenumber attribute with two values, and delete a specific
# value from the facsimiletelephonenumber attribute
dn: cn=Paula Jensen, ou=Product Development, dc=airius, dc=com
changetype: modify
add: postaladdress
postaladdress: 123 Anystreet $ Sunnyvale, CA $ 94086
-
delete: description
-
replace: telephonenumber
telephonenumber: +1 408 555 1234
telephonenumber: +1 408 555 5678
-
delete: facsimiletelephonenumber
facsimiletelephonenumber: +1 408 555 9876
-

# Modify an entry: replace the postaladdress attribute with an empty
# set of values (which will cause the attribute to be removed), and
# delete the entire description attribute. Note that the first will
# always succeed, while the second will only succeed if at least
# one value for the description attribute is present.
dn: cn=Ingrid Jensen, ou=Product Support, dc=airius, dc=com
changetype: modify
replace: postaladdress
-
delete: description
-
";

/// Example 6 and erratum 4009: each kind of change, where `deleteoldrdn: 1` deletes the old RDN and a
/// modification without values deletes or empties the whole attribute.
#[test]
fn rfc2849_example_6_changes() {
    let found: Vec<Record> = Reader::new(EXAMPLE_6.as_bytes())
        .resolving(photos)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut fiona = vec![
        person(&["top", "person", "organizationalPerson"]),
        attribute("cn", &["Fiona Jensen"]),
        attribute("sn", &["Jensen"]),
        attribute("uid", &["fiona"]),
        attribute("telephonenumber", &["+1 408 555 1212"]),
    ];
    fiona.push(Attribute {
        name: "jpegphoto".into(),
        values: vec![PHOTO[..2].to_vec()],
    });
    assert_eq!(
        found,
        [
            change(
                "cn=Fiona Jensen, ou=Marketing, dc=airius, dc=com",
                Vec::new(),
                Change::Add(fiona)
            ),
            change(
                "cn=Robert Jensen, ou=Marketing, dc=airius, dc=com",
                Vec::new(),
                Change::Delete
            ),
            change(
                "cn=Paul Jensen, ou=Product Development, dc=airius, dc=com",
                Vec::new(),
                Change::ModDn {
                    new_rdn: "cn=Paula Jensen".into(),
                    delete_old_rdn: true,
                    new_superior: None,
                }
            ),
            change(
                "ou=PD Accountants, ou=Product Development, dc=airius, dc=com",
                Vec::new(),
                Change::ModDn {
                    new_rdn: "ou=Product Development Accountants".into(),
                    delete_old_rdn: false,
                    new_superior: Some("ou=Accounting, dc=airius, dc=com".into()),
                }
            ),
            change(
                "cn=Paula Jensen, ou=Product Development, dc=airius, dc=com",
                Vec::new(),
                Change::Modify(vec![
                    Modification::Add(attribute(
                        "postaladdress",
                        &["123 Anystreet $ Sunnyvale, CA $ 94086"]
                    )),
                    Modification::Delete(attribute("description", &[])),
                    Modification::Replace(attribute(
                        "telephonenumber",
                        &["+1 408 555 1234", "+1 408 555 5678"]
                    )),
                    Modification::Delete(attribute("facsimiletelephonenumber", &["+1 408 555 9876"])),
                ])
            ),
            change(
                "cn=Ingrid Jensen, ou=Product Support, dc=airius, dc=com",
                Vec::new(),
                Change::Modify(vec![
                    Modification::Replace(attribute("postaladdress", &[])),
                    Modification::Delete(attribute("description", &[])),
                ])
            ),
        ]
    );
}

const EXAMPLE_7: &str = "\
version: 1
# Delete an entry. The operation will attach the LDAPv3
# Tree Delete Control defined in [9]. The criticality
# field is \"true\" and the controlValue field is
# absent, as required by [9].
dn: ou=Product Development, dc=airius, dc=com
control: 1.2.840.113556.1.4.805 true
changetype: delete
";

/// Example 7 and erratum 4377: a control whose OID has many dots, which is critical and has no value.
#[test]
fn rfc2849_example_7_a_control() {
    assert_eq!(
        read(EXAMPLE_7),
        [change(
            "ou=Product Development, dc=airius, dc=com",
            vec![Control {
                oid: Cow::Borrowed("1.2.840.113556.1.4.805"),
                critical: true,
                value: None,
            }],
            Change::Delete
        )]
    );
}

/// Notes 1, 2, 3, 5 and 7, the forms of a control, and keywords in any case, as RFC 2234 §2.3 reads an ABNF
/// string.
#[test]
fn rfc2849_the_notes() {
    let one = |text: &str| -> Record {
        let [record] = read(text)
            .try_into()
            .unwrap_or_else(|found: Vec<Record>| panic!("{found:?}"));
        record
    };
    let plain = entry("cn=a", vec![attribute("cn", &["a"])]);
    assert_eq!(one("dn: cn=a\ncn: a\n"), plain);
    assert_eq!(one("version: 1\n\n\ndn: cn=a\ncn: a\n\n\n"), plain);
    assert_eq!(one("version: 1\r\ndn: cn=a\r\ncn: a\r\n"), plain);
    assert_eq!(one("dn: cn=a\ncn: a"), plain);
    assert_eq!(
        one("# a comment\n  that is folded\ndn: cn=a\n# another\ncn: a\n"),
        plain
    );
    assert_eq!(one("d\n n: cn=\n a\ncn:\n  a\n"), plain);
    assert_eq!(
        one("DN: cn=a\nCN: a\ncn: b\n"),
        entry("cn=a", vec![attribute("CN", &["a", "b"])])
    );
    assert_eq!(
        one("dn: cn=a\nseeAlso:\nseeAlso: \ncn:: \n"),
        entry(
            "cn=a",
            vec![attribute("seeAlso", &["", ""]), attribute("cn", &[""])]
        )
    );
    assert_eq!(one("dn:\ncn: a\n"), entry("", vec![attribute("cn", &["a"])]));
    assert_eq!(
        one("dn: cn=Grüße\ncn: Grüße \n"),
        entry("cn=Grüße", vec![attribute("cn", &["Grüße "])])
    );
    assert_eq!(
        one("dn: cn=a\n2.5.4.3: a\n"),
        entry("cn=a", vec![attribute("2.5.4.3", &["a"])])
    );

    let control = |line: &str| -> Control<'static> {
        match one(&format!("dn: cn=a\n{line}\nCHANGETYPE: DELETE\n")) {
            Record::Change(ChangeRecord { mut controls, .. }) if controls.len() == 1 => controls.remove(0),
            other => panic!("{other:?}"),
        }
    };
    let made = |oid: &'static str, critical, value: Option<&[u8]>| Control {
        oid: Cow::Borrowed(oid),
        critical,
        value: value.map(|value| Cow::Owned(value.to_vec())),
    };
    assert_eq!(control("control: 1.2.3"), made("1.2.3", false, None));
    assert_eq!(control("control:7"), made("7", false, None));
    assert_eq!(control("control: 1.2.3   FALSE"), made("1.2.3", false, None));
    assert_eq!(
        control("control: 1.2.3 true: text"),
        made("1.2.3", true, Some(b"text"))
    );
    assert_eq!(
        control("control: 1.2.3:: MAUCAQMEAA=="),
        made("1.2.3", false, Some(&[0x30, 5, 2, 1, 3, 4, 0]))
    );
    assert_eq!(control("control: 1.2.3 true:"), made("1.2.3", true, Some(b"")));
}

/// RFC 2849's grammar and notes: what a reader refuses, with where it stops where that is the point. A
/// reader ends at the first refusal.
#[test]
fn rfc2849_what_does_not_parse() {
    let refused = |text: &str, at: Option<usize>| {
        let mut reader = Reader::new(text.as_bytes());
        let found = reader.by_ref().find_map(Result::err);
        match found {
            Some(Error::Syntax {
                what: "LDIF",
                at: stop,
            }) => {
                if let Some(at) = at {
                    assert_eq!(stop, at, "{text:?}");
                }
            }
            other => panic!("{text:?}: {other:?}"),
        }
        assert!(reader.next().is_none(), "{text:?} reads on");
    };
    refused("version: 2\ndn: cn=a\ncn: a\n", Some(9));
    refused("version: 01\ndn: cn=a\ncn: a\n", Some(9));
    refused(" dn: cn=a\ncn: a\n", Some(0));
    refused("dn: cn=a\ncn: a\n\n continued\n", Some(16));
    refused("cn: a\n", Some(0));
    refused("dn: cn=a\n", Some(8));
    refused("dn: cn=a\ncn: a\n\ndn: cn=b\nchangetype: delete\n", Some(16));
    refused("dn: cn=a\nchangetype: delete\n\ndn: cn=b\ncn: b\n", Some(29));
    refused("dn: cn=a\ncontrol: 1.2.3\ncn: a\n", Some(24));
    refused("dn: cn=a\ncn: a\n-\n", Some(15));
    refused("dn: cn=a\ncn a\n", Some(11));
    refused("dn: cn=a\nc n: a\n", Some(10));
    refused("dn: cn=a\ncn;: a\n", Some(12));
    refused("dn: cn=a\ncn: :a\n", Some(13));
    refused("dn: cn=a\ncn: <a\n", Some(13));
    refused("dn: cn=a\ncn: a\0b\n", Some(14));
    refused("dn: cn=a\ncn: a\rb\n", Some(14));
    refused("dn: cn=a\ncn:: Zg=\n", Some(14));
    refused("dn: cn=a\ncn:: Zm9v\n Zg=\n", Some(14));
    refused("dn:: /w==\ncn: a\n", None);
    refused("dn:< file:///a\ncn: a\n", Some(3));
    refused("dn: cn=a\nchangetype: rename\n", Some(21));
    refused("dn: cn=a\nchangetype: delete\ncn: a\n", Some(28));
    refused("dn: cn=a\nchangetype: add\n", Some(24));
    refused("dn: cn=a\nchangetype: modify\nadd: cn\ncn: a\n", None);
    refused("dn: cn=a\nchangetype: modify\nadd: cn\nsn: a\n-\n", Some(36));
    refused("dn: cn=a\nchangetype: modify\nadd: cn \ncn: a\n-\n", Some(35));
    refused("dn: cn=a\nchangetype: modify\nrename: cn\n-\n", Some(28));
    refused(
        "dn: cn=a\nchangetype: modrdn\nnewrdn: cn=b\ndeleteoldrdn: 2\n",
        Some(55),
    );
    refused("dn: cn=a\nchangetype: modrdn\nnewrdn: cn=b\n", None);
    refused("dn: cn=a\nchangetype: modrdn\ndeleteoldrdn: 1\n", Some(28));
    refused("dn: cn=a\ncontrol: 1.2. true\nchangetype: delete\n", Some(21));
    refused("dn: cn=a\ncontrol: 1.2.3 maybe\nchangetype: delete\n", Some(24));
    refused("dn: cn=a\ncontrol: x\nchangetype: delete\n", Some(18));
}

fn written(records: &[Record]) -> String {
    let mut writer = Writer::new();
    for record in records {
        writer.write(record).unwrap();
    }
    String::from_utf8(writer.take()).unwrap()
}

/// Notes 2, 4, 5 and 8 as a writer keeps them: a DN or value that is not all SAFE-CHAR, that begins with
/// what SAFE-INIT-CHAR leaves out, or that ends with a space is in base64, an empty value is the description
/// and its colon, and a long line is folded at 76 columns.
#[test]
fn rfc2849_a_file_of_entries_written() {
    let long = "a".repeat(200);
    let records = [
        entry(
            "cn=é",
            vec![
                attribute("cn", &["é"]),
                attribute("description", &[" x", ":x", "<x", "x ", "a\rb", "", &long]),
                attribute("objectClass", &["top"]),
            ],
        ),
        entry(
            "",
            vec![
                attribute("supportedLDAPVersion", &["3"]),
                attribute("cn;lang-en", &["x"]),
            ],
        ),
    ];
    let want = format!(
        "version: 1\n\
         dn:: Y249w6k=\n\
         cn:: w6k=\n\
         description:: IHg=\n\
         description:: Ong=\n\
         description:: PHg=\n\
         description:: eCA=\n\
         description:: YQ1i\n\
         description:\n\
         description: {}\n {}\n {}\n\
         objectClass: top\n\
         \n\
         dn:\n\
         supportedLDAPVersion: 3\n\
         cn;lang-en: x\n",
        "a".repeat(63),
        "a".repeat(75),
        "a".repeat(62)
    );
    let text = written(&records);
    assert_eq!(text, want);
    assert!(text.lines().all(|line| line.len() <= 76), "{text}");
    assert_eq!(read(&text), records);
}

/// RFC 2849, Formal Syntax Definition of LDIF: each kind of change is written as a `changerecord`, with a
/// `control` that has a value and one that has none, and the file reads back as the records.
#[test]
fn rfc2849_a_file_of_changes_written() {
    let records = [
        change(
            "cn=a,dc=example",
            vec![Control {
                oid: Cow::Borrowed("1.2.840.113556.1.4.805"),
                critical: true,
                value: None,
            }],
            Change::Delete,
        ),
        change(
            "cn=b,dc=example",
            vec![Control {
                oid: Cow::Borrowed("1.2.840.113556.1.4.319"),
                critical: false,
                value: Some(Cow::Borrowed(&[0x30, 0x05, 0x02, 0x01, 0x03, 0x04, 0x00])),
            }],
            Change::Add(vec![
                attribute("objectClass", &["top", "person"]),
                attribute("cn", &["b"]),
                attribute("sn", &["b"]),
            ]),
        ),
        change(
            "cn=c,dc=example",
            Vec::new(),
            Change::Modify(vec![
                Modification::Add(attribute("mail", &["c@example.com"])),
                Modification::Delete(attribute("description", &[])),
                Modification::Replace(attribute("telephoneNumber", &["+1 555", "+1 556"])),
            ]),
        ),
        change(
            "cn=d,dc=example",
            Vec::new(),
            Change::ModDn {
                new_rdn: "cn=e".into(),
                delete_old_rdn: true,
                new_superior: Some("ou=moved,dc=example".into()),
            },
        ),
        change(
            "cn=f,dc=example",
            Vec::new(),
            Change::ModDn {
                new_rdn: "cn=g".into(),
                delete_old_rdn: false,
                new_superior: None,
            },
        ),
    ];
    let want = "\
version: 1
dn: cn=a,dc=example
control: 1.2.840.113556.1.4.805 true
changetype: delete

dn: cn=b,dc=example
control: 1.2.840.113556.1.4.319:: MAUCAQMEAA==
changetype: add
objectClass: top
objectClass: person
cn: b
sn: b

dn: cn=c,dc=example
changetype: modify
add: mail
mail: c@example.com
-
delete: description
-
replace: telephoneNumber
telephoneNumber: +1 555
telephoneNumber: +1 556
-

dn: cn=d,dc=example
changetype: modrdn
newrdn: cn=e
deleteoldrdn: 1
newsuperior: ou=moved,dc=example

dn: cn=f,dc=example
changetype: modrdn
newrdn: cn=g
deleteoldrdn: 0
";
    let text = written(&records);
    assert_eq!(text, want);
    assert_eq!(read(&text), records);
}

/// RFC 2849, Formal Syntax Definition of LDIF: an `ldif-change-record` has its `control` lines and its
/// `changetype` right after its `dn-spec`, so an entry whose first attribute has either name is refused,
/// whatever its case, and one that has them later is written and reads back as itself.
#[test]
fn rfc2849_an_entry_that_would_read_as_a_change() {
    for name in ["changetype", "changeType", "control", "CONTROL"] {
        let record = entry("cn=a", vec![attribute(name, &["add"]), attribute("cn", &["a"])]);
        let mut writer = Writer::new();
        assert!(matches!(writer.write(&record), Err(Error::Refused(_))), "{name}");
        assert_eq!(writer.take(), b"version: 1\n", "{name}");
    }
    let later = entry(
        "cn=a",
        vec![
            attribute("cn", &["a"]),
            attribute("changeType", &["add"]),
            attribute("control", &["1.2.3"]),
        ],
    );
    let text = written(std::slice::from_ref(&later));
    assert_eq!(
        text,
        "version: 1\ndn: cn=a\ncn: a\nchangeType: add\ncontrol: 1.2.3\n"
    );
    assert_eq!(read(&text), [later]);
}

/// [`Writer::write`]: a record that LDIF cannot hold is refused, and so is a change after an entry. A refused
/// record leaves nothing of itself written.
#[test]
fn rfc2849_what_a_writer_refuses() {
    let good = entry("cn=a", vec![attribute("cn", &["a"])]);
    let refused = [
        entry("cn=a", Vec::new()),
        entry("cn=a", vec![attribute("cn", &[])]),
        entry("cn=a", vec![attribute("c n", &["a"])]),
        entry("cn=a", vec![attribute("cn;", &["a"])]),
        change("cn=a", Vec::new(), Change::Add(Vec::new())),
        change(
            "cn=a",
            vec![Control {
                oid: Cow::Borrowed("1.2."),
                critical: false,
                value: None,
            }],
            Change::Delete,
        ),
        change(
            "cn=a",
            Vec::new(),
            Change::Modify(vec![Modification::Add(attribute("", &["a"]))]),
        ),
    ];
    for record in &refused {
        let mut writer = Writer::new();
        assert!(
            matches!(writer.write(record), Err(Error::Refused(_))),
            "{record:?}"
        );
        assert_eq!(writer.take(), b"version: 1\n", "{record:?}");
    }
    let mut writer = Writer::new();
    writer.write(&good).unwrap();
    let delete = change("cn=a", Vec::new(), Change::Delete);
    assert!(matches!(writer.write(&delete), Err(Error::Refused(_))));
    assert_eq!(writer.take(), b"version: 1\ndn: cn=a\ncn: a\n");
    writer.write(&good).unwrap();
    assert_eq!(writer.take(), b"\ndn: cn=a\ncn: a\n");
}

#[test]
fn a_record_of_many_attributes_reads_in_linear_time() {
    if under_memcheck() {
        return truenas_testkit::skipped("memcheck slows the read past the time that the test allows");
    }
    const NAMES: usize = 40_000;
    let mut text = String::from("dn: cn=a\n");
    for n in 0..NAMES {
        text.push_str(&format!("a{n}: v\n"));
    }
    let started = Instant::now();
    let read = only_entry(read(&text));
    let took = started.elapsed();
    assert_eq!(read.attributes.len(), NAMES);
    assert!(took < Duration::from_secs(5), "{took:?}");
}
