// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use truenas_ldap::client::{Entry, Ldap, Loop, Query};
use truenas_ldap::{ResultCode, Scope};
use truenas_rds_common::sid::Sid;

use truenas_xdr::Strictness;

use super::{
    Callback, Fetched, Slot, certificate_keys, dn_key, each_batch, follow_renames, into_mirror, later,
    mappings, mirrored, number, of, present, stream, text, texts,
};
use crate::config::{Domain, Kind};
use crate::error::{Error, Result};
use crate::mirror::{Class, Mirror};
use crate::model::{Group, Identity, User};
use crate::store::{Member, Staged, Staging};

pub(super) fn read(
    lp: &mut Loop,
    domain: Rc<Domain>,
    ldap: Ldap,
    slot: Slot,
    since: Option<Vec<u8>>,
    position: Vec<u8>,
    done: Callback<Fetched>,
) {
    let Kind::Ipa(ipa) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not IPA".to_owned())),
        );
    };
    let since = match since.as_deref().map(decode_mark).transpose() {
        Ok(since) => since.map(|mark| mark.usn),
        Err(error) => return later(lp, done, Err(error)),
    };
    if !domain.certificates {
        return read_users(lp, domain, ldap, slot, since, position, Vec::new(), done);
    }
    let base = ipa.base.clone();
    trusted_cas(
        lp,
        ldap,
        &base,
        Box::new(move |lp, cas| match cas {
            Ok(cas) => read_users(lp, domain, ldap, slot, since, position, cas, done),
            Err(error) => done(lp, Err(error)),
        }),
    );
}

fn trusted_cas(lp: &mut Loop, ldap: Ldap, base: &str, done: Callback<Vec<Vec<u8>>>) {
    let store = format!("cn=certificates,cn=ipa,cn=etc,{base}");
    let query = Query {
        attributes: &["cACertificate;binary", "ipaKeyTrust", "ipaKeyExtUsage"],
        ..Query::new(&store, Scope::OneLevel, "(objectClass=ipaCertificate)")
    };
    let single = format!("cn=CAcert,cn=ipa,cn=etc,{base}");
    ldap.search(lp, &query, move |lp, found| {
        let cas: Vec<Vec<u8>> = match found {
            Ok(found) => found
                .entries
                .iter()
                .filter(|entry| trusted_for_clients(entry))
                .flat_map(ca_certificates)
                .collect(),
            Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => Vec::new(),
            Err(error) => return done(lp, Err(Error::Ldap(error))),
        };
        if !cas.is_empty() {
            return done(lp, Ok(cas));
        }
        let query = Query {
            attributes: &["cACertificate;binary"],
            ..Query::new(&single, Scope::Base, "(objectClass=*)")
        };
        ldap.search(lp, &query, move |lp, found| match found {
            Ok(found) => done(lp, Ok(found.entries.iter().flat_map(ca_certificates).collect())),
            Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => done(lp, Ok(Vec::new())),
            Err(error) => done(lp, Err(Error::Ldap(error))),
        });
    });
}

fn trusted_for_clients(entry: &Entry) -> bool {
    const USES: [&str; 2] = ["1.3.6.1.5.5.7.3.2", "2.5.29.37.0"];
    let trusted = text(entry, "ipaKeyTrust").is_some_and(|trust| trust.eq_ignore_ascii_case("trusted"));
    let uses = texts(entry, "ipaKeyExtUsage");
    trusted && (uses.is_empty() || uses.iter().any(|usage| USES.contains(&usage.as_str())))
}

fn ca_certificates(entry: &Entry) -> Vec<Vec<u8>> {
    entry
        .attributes
        .iter()
        .filter(|attribute| of(&attribute.name, "cACertificate"))
        .flat_map(|attribute| attribute.values.iter().cloned())
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn read_users(
    lp: &mut Loop,
    domain: Rc<Domain>,
    ldap: Ldap,
    slot: Slot,
    since: Option<u64>,
    position: Vec<u8>,
    cas: Vec<Vec<u8>>,
    done: Callback<Fetched>,
) {
    let Kind::Ipa(ipa) = &domain.kind else {
        unreachable!("the domain was IPA when its read began");
    };
    let users_base = format!("cn=users,cn=accounts,{}", ipa.base);
    let groups_base = format!("cn=groups,cn=accounts,{}", ipa.base);
    let users_filter = changed("(objectClass=posixAccount)", since);
    let mut attributes = vec![
        "uid",
        "uidNumber",
        "gidNumber",
        "gecos",
        "cn",
        "homeDirectory",
        "loginShell",
        "ipaNTSecurityIdentifier",
        "ipaUniqueID",
        "displayName",
    ];
    if domain.certificates {
        attributes.push("userCertificate;binary");
    }
    let accounts = Query {
        attributes: &attributes,
        ..Query::new(&users_base, Scope::Subtree, &users_filter)
    };
    let name: Arc<str> = Arc::from(domain.name.as_str());
    let making = Arc::clone(&name);
    let groups_slot = Rc::clone(&slot);
    stream(
        lp,
        ldap,
        &accounts,
        |_| true,
        None,
        &slot,
        move |accounts| Ok(mirrored(&making, Class::Account, accounts, unique_id)),
        into_mirror,
        Box::new(move |lp, read| {
            if let Err(error) = read {
                return done(lp, Err(error));
            }
            let groups = Groups {
                name,
                base: groups_base,
                since,
                position,
                cas,
            };
            read_groups(lp, groups, ldap, &groups_slot, done);
        }),
    );
}

struct Groups {
    name: Arc<str>,
    base: String,
    since: Option<u64>,
    position: Vec<u8>,
    cas: Vec<Vec<u8>>,
}

const GROUPS: &str = "(|(objectClass=ipaUserGroup)(objectClass=posixGroup))";

fn read_groups(lp: &mut Loop, groups: Groups, ldap: Ldap, groups_slot: &Slot, done: Callback<Fetched>) {
    let Groups {
        name,
        base,
        since,
        position,
        cas,
    } = groups;
    let filter = changed(GROUPS, since);
    let query = Query {
        attributes: &[
            "cn",
            "gidNumber",
            "member",
            "ipaNTSecurityIdentifier",
            "ipaUniqueID",
        ],
        ..Query::new(&base, Scope::Subtree, &filter)
    };
    stream(
        lp,
        ldap,
        &query,
        |_| true,
        Some(Rc::from("member")),
        groups_slot,
        move |entries| Ok(mirrored(&name, Class::Group, entries, unique_id)),
        into_mirror,
        Box::new(move |lp, read| {
            done(
                lp,
                read.map(|()| Fetched {
                    context: Vec::new(),
                    cas,
                    mark: position,
                }),
            )
        }),
    );
}

fn changed(filter: &str, since: Option<u64>) -> String {
    match since {
        None => filter.to_owned(),
        Some(usn) => format!("(&{filter}(entryUSN>={}))", usn.saturating_add(1)),
    }
}

#[derive(Serialize, Deserialize)]
struct MarkRecord<'a> {
    server: &'a str,
    usn: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark {
    server: String,
    usn: u64,
}

fn encode_mark(mark: &Mark) -> Result<Vec<u8>> {
    Ok(truenas_xdr::to_bytes(&MarkRecord {
        server: &mark.server,
        usn: mark.usn,
    })?)
}

fn decode_mark(bytes: &[u8]) -> Result<Mark> {
    let record: MarkRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(Mark {
        server: record.server.to_owned(),
        usn: record.usn,
    })
}

pub(super) fn position(lp: &mut Loop, ldap: Ldap, server: String, done: Callback<Vec<u8>>) {
    let root = Query {
        attributes: &["lastusn"],
        ..Query::new("", Scope::Base, "(objectClass=*)")
    };
    ldap.search(lp, &root, move |lp, found| {
        let found = match found {
            Ok(found) => found,
            Err(error) => return done(lp, Err(Error::Ldap(error))),
        };
        let usns: Vec<&Vec<u8>> = found
            .entries
            .iter()
            .flat_map(|entry| &entry.attributes)
            .filter(|attribute| attribute.name.to_ascii_lowercase().starts_with("lastusn"))
            .flat_map(|attribute| &attribute.values)
            .collect();
        let usn = match usns.as_slice() {
            [usn] => std::str::from_utf8(usn)
                .ok()
                .and_then(|usn| usn.parse::<u64>().ok()),
            _ => None,
        };
        let Some(usn) = usn else {
            return done(lp, Ok(Vec::new()));
        };
        done(lp, encode_mark(&Mark { server, usn }));
    });
}

pub(super) fn continues(mark: &[u8], position: &[u8]) -> bool {
    match (decode_mark(mark), decode_mark(position)) {
        (Ok(mark), Ok(position)) => mark.server == position.server && position.usn >= mark.usn,
        _ => false,
    }
}

pub(super) fn presence(lp: &mut Loop, domain: Rc<Domain>, ldap: Ldap, slot: Slot, done: Callback<()>) {
    let Kind::Ipa(ipa) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not IPA".to_owned())),
        );
    };
    let users_base = format!("cn=users,cn=accounts,{}", ipa.base);
    let groups_base = format!("cn=groups,cn=accounts,{}", ipa.base);
    let users = Query {
        attributes: &["ipaUniqueID"],
        ..Query::new(&users_base, Scope::Subtree, "(objectClass=posixAccount)")
    };
    let groups_slot = Rc::clone(&slot);
    present(
        lp,
        ldap,
        &users,
        |_| true,
        &slot,
        Class::Account,
        unique_id,
        Box::new(move |lp, walked| {
            if let Err(error) = walked {
                return done(lp, Err(error));
            }
            let groups = Query {
                attributes: &["ipaUniqueID"],
                ..Query::new(&groups_base, Scope::Subtree, GROUPS)
            };
            present(
                lp,
                ldap,
                &groups,
                |_| true,
                &groups_slot,
                Class::Group,
                unique_id,
                done,
            );
        }),
    );
}

fn unique_id(entry: &Entry) -> Option<Vec<u8>> {
    text(entry, "ipaUniqueID").map(String::into_bytes)
}

pub(super) fn derive(staging: &mut Staging, mirror: &Mirror, domain: &Domain) -> Result<()> {
    each_batch(mirror, &domain.name, Class::Account, |accounts| {
        let keys = if domain.certificates {
            certificate_keys(&accounts, "userCertificate", None, |entry| {
                Some(dn_key(&entry.dn))
            })
        } else {
            Default::default()
        };
        let users = users(domain, &accounts)?;
        let mapped = mappings(&keys, users.iter().map(|(dn, user)| (dn, &user.name)));
        staging.add_users(&users)?;
        staging.add_certificates(&mapped)
    })?;
    staging.index_users()?;
    each_batch(mirror, &domain.name, Class::Group, |mut entries| {
        follow_renames(mirror, &domain.name, &mut entries, "member")?;
        staging.add_groups(&groups(domain, &entries)?)
    })
}

fn users(domain: &Domain, accounts: &[Entry]) -> Result<Vec<(String, User)>> {
    let mut users = Vec::new();
    for account in accounts {
        let (Some(name), Some(uid), Some(gid)) = (
            text(account, "uid"),
            id(account, "uidNumber"),
            id(account, "gidNumber"),
        ) else {
            continue;
        };
        let user = User {
            domain: domain.name.clone(),
            name,
            uid,
            gid,
            gecos: text(account, "gecos")
                .or_else(|| text(account, "cn"))
                .unwrap_or_default(),
            home: text(account, "homeDirectory").unwrap_or_default(),
            shell: text(account, "loginShell").unwrap_or_default(),
            display_name: text(account, "displayName"),
            identity: identity(domain, account)?,
        };
        users.push((dn_key(&account.dn), user));
    }
    Ok(users)
}

fn groups(domain: &Domain, entries: &[Entry]) -> Result<Vec<Staged>> {
    let mut staged = Vec::new();
    for entry in entries {
        let group = match (text(entry, "cn"), id(entry, "gidNumber")) {
            (Some(name), Some(gid)) => Some(Group {
                domain: domain.name.clone(),
                name,
                gid,
                members: Vec::new(),
                identity: identity(domain, entry)?,
            }),
            _ => None,
        };
        staged.push(Staged {
            dn: dn_key(&entry.dn),
            group,
            members: texts(entry, "member")
                .iter()
                .map(|member| Member::Dn(dn_key(member)))
                .collect(),
            primaries_of: None,
        });
    }
    Ok(staged)
}

fn id(entry: &Entry, name: &str) -> Option<u32> {
    number(entry, name).filter(|id| *id != 0)
}

fn identity(domain: &Domain, entry: &Entry) -> Result<Identity> {
    let sid = match text(entry, "ipaNTSecurityIdentifier") {
        None => None,
        Some(value) => Some(value.parse::<Sid>().map_err(|_| Error::Mapping {
            domain: domain.name.clone(),
            entry: entry.dn.clone(),
            reason: format!("its ipaNTSecurityIdentifier {value:?} is not a SID"),
        })?),
    };
    Ok(Identity::Ipa {
        unique_id: text(entry, "ipaUniqueID"),
        sid,
    })
}

#[cfg(test)]
mod tests {
    use super::{Mark, changed, continues, decode_mark, encode_mark, groups, users};
    use crate::config::Config;
    use crate::store::Member;
    use truenas_ldap::client::{Attribute, Entry};

    fn entry(dn: &str, attributes: &[(&str, &str)]) -> Entry {
        Entry {
            dn: dn.to_owned(),
            attributes: attributes
                .iter()
                .map(|(name, value)| Attribute {
                    name: (*name).to_owned(),
                    values: vec![value.as_bytes().to_vec()],
                })
                .collect(),
        }
    }

    #[test]
    fn no_entry_with_an_id_of_0_is_served() {
        let config = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        let domain = &config.domains[0];
        let accounts = [
            entry(
                "uid=a,dc=x",
                &[("uid", "a"), ("uidNumber", "1001"), ("gidNumber", "1001")],
            ),
            entry(
                "uid=b,dc=x",
                &[("uid", "b"), ("uidNumber", "0"), ("gidNumber", "1001")],
            ),
            entry(
                "uid=c,dc=x",
                &[("uid", "c"), ("uidNumber", "1002"), ("gidNumber", "0")],
            ),
        ];
        let found = users(domain, &accounts).unwrap();
        let names: Vec<(&str, &str)> = found
            .iter()
            .map(|(dn, user)| (dn.as_str(), user.name.as_str()))
            .collect();
        assert_eq!(names, [("uid=a,dc=x", "a")]);
        let staged = groups(
            domain,
            &[entry(
                "cn=g,dc=x",
                &[("cn", "g"), ("gidNumber", "0"), ("member", "uid=a,dc=x")],
            )],
        )
        .unwrap();
        assert_eq!(staged.len(), 1);
        assert!(staged[0].group.is_none());
        assert_eq!(staged[0].members, [Member::Dn("uid=a,dc=x".to_owned())]);
    }

    /// The store's layout in the crate doc.
    #[test]
    fn marks_and_what_a_read_of_changes_asks_for() {
        let mark = Mark {
            server: "ipa".to_owned(),
            usn: 300,
        };
        let expected = [0, 0, 0, 3, b'i', b'p', b'a', 0, 0, 0, 0, 0, 0, 0, 1, 44];
        assert_eq!(encode_mark(&mark).unwrap(), expected);
        assert_eq!(decode_mark(&expected).unwrap(), mark);
        let at = |server: &str, usn: u64| {
            encode_mark(&Mark {
                server: server.to_owned(),
                usn,
            })
            .unwrap()
        };
        let held = at("server1.ipa.example", 300);
        assert!(continues(&held, &at("server1.ipa.example", 300)));
        assert!(continues(&held, &at("server1.ipa.example", 512)));
        assert!(!continues(&held, &at("server2.ipa.example", 512)));
        assert!(!continues(&held, &at("server1.ipa.example", 299)));
        assert!(!continues(&held, &[]));
        assert_eq!(
            changed("(objectClass=posixAccount)", Some(300)),
            "(&(objectClass=posixAccount)(entryUSN>=301))"
        );
        assert_eq!(
            changed("(objectClass=posixAccount)", None),
            "(objectClass=posixAccount)"
        );
    }
}
