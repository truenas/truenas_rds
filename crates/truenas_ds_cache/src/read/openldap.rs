// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use truenas_ldap::Scope;
use truenas_ldap::client::{Entry, Ldap, Loop, Query};

use truenas_xdr::Strictness;

use super::{
    Callback, Fetched, Slot, certificate_keys, dn_key, each_batch, follow_renames, into_mirror, later,
    mappings, mirrored, number, present, stream, text, texts,
};
use crate::config::{Domain, Kind, LdapSchema};
use crate::error::{Error, Result};
use crate::mirror::{Class, Mirror};
use crate::model::{Group, Identity, User, Uuid};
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
    let Kind::Ldap(settings) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not LDAP".to_owned())),
        );
    };
    let since = match since.as_deref().map(decode_mark).transpose() {
        Ok(since) => since.map(|mark| csn(mark.since)),
        Err(error) => return later(lp, done, Err(error)),
    };
    let map = &settings.map;
    let mut user_attributes = vec!["cn", "entryUUID", "entryCSN"];
    if domain.certificates {
        user_attributes.push("userCertificate;binary");
    }
    for name in [
        &map.user_name,
        &map.user_uid,
        &map.user_gid,
        &map.user_gecos,
        &map.user_home_directory,
        &map.user_shell,
    ] {
        if !user_attributes.contains(&name.as_str()) {
            user_attributes.push(name);
        }
    }
    let user_filter = changed(
        &format!("(objectClass={})", map.user_object_class),
        since.as_deref(),
    );
    let accounts = Query {
        attributes: &user_attributes,
        ..Query::new(&settings.user_base, Scope::Subtree, &user_filter)
    };
    let name: Arc<str> = Arc::from(domain.name.as_str());
    let reading = Rc::clone(&domain);
    let groups_slot = Rc::clone(&slot);
    let stamped = Rc::new(Cell::new(false));
    let seen = Rc::clone(&stamped);
    stream(
        lp,
        ldap,
        &accounts,
        |_| true,
        None,
        &slot,
        move |accounts| {
            seen.set(seen.get() || accounts.iter().any(|entry| entry.get("entryCSN").is_some()));
            Ok(mirrored(&name, Class::Account, accounts, entry_uuid_key))
        },
        into_mirror,
        Box::new(move |lp, read| {
            if let Err(error) = read {
                return done(lp, Err(error));
            }
            let groups = Groups {
                since,
                position,
                stamped,
            };
            read_groups(lp, &reading, ldap, &groups_slot, groups, done);
        }),
    );
}

struct Groups {
    since: Option<String>,
    position: Vec<u8>,
    stamped: Rc<Cell<bool>>,
}

fn read_groups(
    lp: &mut Loop,
    reading: &Rc<Domain>,
    ldap: Ldap,
    groups_slot: &Slot,
    groups: Groups,
    done: Callback<Fetched>,
) {
    let Groups {
        since,
        position,
        stamped,
    } = groups;
    let Kind::Ldap(settings) = &reading.kind else {
        unreachable!("the domain was LDAP when its read began");
    };
    let map = &settings.map;
    let mut group_attributes = vec!["cn", "entryUUID", "entryCSN"];
    for name in [&map.group_gid, &map.group_member] {
        if !group_attributes.contains(&name.as_str()) {
            group_attributes.push(name);
        }
    }
    let group_filter = changed(
        &format!("(objectClass={})", map.group_object_class),
        since.as_deref(),
    );
    let query = Query {
        attributes: &group_attributes,
        ..Query::new(&settings.group_base, Scope::Subtree, &group_filter)
    };
    let member = Rc::from(map.group_member.as_str());
    let name: Arc<str> = Arc::from(reading.name.as_str());
    let seen = Rc::clone(&stamped);
    stream(
        lp,
        ldap,
        &query,
        |_| true,
        Some(member),
        groups_slot,
        move |entries| {
            seen.set(seen.get() || entries.iter().any(|entry| entry.get("entryCSN").is_some()));
            Ok(mirrored(&name, Class::Group, entries, entry_uuid_key))
        },
        into_mirror,
        Box::new(move |lp, read| {
            let whole = since.is_none();
            let mark = if whole && !stamped.get() {
                Vec::new()
            } else {
                position
            };
            done(
                lp,
                read.map(|()| Fetched {
                    context: Vec::new(),
                    cas: Vec::new(),
                    mark,
                }),
            )
        }),
    );
}

const SKEW: u64 = 600;

fn changed(filter: &str, since: Option<&str>) -> String {
    match since {
        None => filter.to_owned(),
        Some(csn) => format!("(&{filter}(entryCSN>={csn}))"),
    }
}

fn csn(seconds: u64) -> String {
    let (year, month, day) = civil(seconds / 86_400);
    let second = seconds % 86_400;
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}.000000Z#000000#000#000000",
        second / 3600,
        second / 60 % 60,
        second % 60
    )
}

fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let of_era = shifted % 146_097;
    let year_of_era = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    (year, month, day)
}

#[derive(Serialize, Deserialize)]
struct MarkRecord<'a> {
    server: &'a str,
    since: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark {
    server: String,
    since: u64,
}

fn decode_mark(bytes: &[u8]) -> Result<Mark> {
    let record: MarkRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(Mark {
        server: record.server.to_owned(),
        since: record.since,
    })
}

pub(super) fn position(server: &str, started: u64) -> Vec<u8> {
    let record = MarkRecord {
        server,
        since: started.saturating_sub(SKEW),
    };
    truenas_xdr::to_bytes(&record).unwrap_or_default()
}

pub(super) fn continues(mark: &[u8], position: &[u8]) -> bool {
    match (decode_mark(mark), decode_mark(position)) {
        (Ok(mark), Ok(position)) => mark.server == position.server,
        _ => false,
    }
}

pub(super) fn presence(lp: &mut Loop, domain: Rc<Domain>, ldap: Ldap, slot: Slot, done: Callback<()>) {
    let Kind::Ldap(settings) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not LDAP".to_owned())),
        );
    };
    let map = &settings.map;
    let user_filter = format!("(objectClass={})", map.user_object_class);
    let group_filter = format!("(objectClass={})", map.group_object_class);
    let users = Query {
        attributes: &["entryUUID"],
        ..Query::new(&settings.user_base, Scope::Subtree, &user_filter)
    };
    let group_base = settings.group_base.clone();
    let groups_slot = Rc::clone(&slot);
    present(
        lp,
        ldap,
        &users,
        |_| true,
        &slot,
        Class::Account,
        entry_uuid_key,
        Box::new(move |lp, walked| {
            if let Err(error) = walked {
                return done(lp, Err(error));
            }
            let groups = Query {
                attributes: &["entryUUID"],
                ..Query::new(&group_base, Scope::Subtree, &group_filter)
            };
            present(
                lp,
                ldap,
                &groups,
                |_| true,
                &groups_slot,
                Class::Group,
                entry_uuid_key,
                done,
            );
        }),
    );
}

fn entry_uuid_key(entry: &Entry) -> Option<Vec<u8>> {
    text(entry, "entryUUID")
        .and_then(|text| text.parse::<Uuid>().ok())
        .map(|uuid| uuid.as_bytes().to_vec())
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
    let renamed = match &domain.kind {
        Kind::Ldap(settings) if settings.schema == LdapSchema::Rfc2307bis => {
            Some(settings.map.group_member.clone())
        }
        _ => None,
    };
    each_batch(mirror, &domain.name, Class::Group, |mut entries| {
        if let Some(member) = &renamed {
            follow_renames(mirror, &domain.name, &mut entries, member)?;
        }
        staging.add_groups(&groups(domain, &entries)?)
    })
}

fn users(domain: &Domain, accounts: &[Entry]) -> Result<Vec<(String, User)>> {
    let Kind::Ldap(settings) = &domain.kind else {
        unreachable!("the domain was LDAP when its read began");
    };
    let map = &settings.map;
    let served = |id: u32| id >= settings.min_id;
    let mut users = Vec::new();
    for account in accounts {
        let (Some(name), Some(uid), Some(gid)) = (
            text(account, &map.user_name),
            number(account, &map.user_uid),
            number(account, &map.user_gid),
        ) else {
            continue;
        };
        if !served(uid) || !served(gid) {
            continue;
        }
        let user = User {
            domain: domain.name.clone(),
            name,
            uid,
            gid,
            gecos: text(account, &map.user_gecos)
                .or_else(|| text(account, "cn"))
                .unwrap_or_default(),
            home: text(account, &map.user_home_directory).unwrap_or_default(),
            shell: text(account, &map.user_shell).unwrap_or_default(),
            display_name: None,
            identity: Identity::Ldap {
                entry_uuid: entry_uuid(domain, account)?,
            },
        };
        users.push((dn_key(&account.dn), user));
    }
    Ok(users)
}

fn groups(domain: &Domain, entries: &[Entry]) -> Result<Vec<Staged>> {
    let Kind::Ldap(settings) = &domain.kind else {
        unreachable!("the domain was LDAP when its read began");
    };
    let map = &settings.map;
    let mut staged = Vec::new();
    for entry in entries {
        let members = texts(entry, &map.group_member)
            .into_iter()
            .map(|member| match settings.schema {
                LdapSchema::Rfc2307 => Member::Name(member),
                LdapSchema::Rfc2307bis => Member::Dn(dn_key(&member)),
            })
            .collect();
        let gid = number(entry, &map.group_gid).filter(|gid| *gid >= settings.min_id);
        let group = match (text(entry, "cn"), gid) {
            (Some(name), Some(gid)) => Some(Group {
                domain: domain.name.clone(),
                name,
                gid,
                members: Vec::new(),
                identity: Identity::Ldap {
                    entry_uuid: entry_uuid(domain, entry)?,
                },
            }),
            _ => None,
        };
        staged.push(Staged {
            dn: dn_key(&entry.dn),
            group,
            members,
            primaries_of: None,
        });
    }
    Ok(staged)
}

fn entry_uuid(domain: &Domain, entry: &Entry) -> Result<Option<[u8; 16]>> {
    let Some(value) = text(entry, "entryUUID") else {
        return Ok(None);
    };
    value
        .parse::<Uuid>()
        .map(|uuid| Some(*uuid.as_bytes()))
        .map_err(|_| Error::Mapping {
            domain: domain.name.clone(),
            entry: entry.dn.clone(),
            reason: format!("its entryUUID {value:?} is not a UUID"),
        })
}

#[cfg(test)]
mod tests {
    use super::users;
    use super::{SKEW, changed, continues, csn, decode_mark, position};
    use crate::config::Config;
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
    fn min_id_holds_the_primary_gid_too() {
        let text = "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n";
        let config = Config::parse(text).unwrap();
        let domain = &config.domains[0];
        let accounts = [
            entry(
                "uid=a,dc=x",
                &[("uid", "a"), ("uidNumber", "2000"), ("gidNumber", "2000")],
            ),
            entry(
                "uid=b,dc=x",
                &[("uid", "b"), ("uidNumber", "2001"), ("gidNumber", "100")],
            ),
            entry(
                "uid=c,dc=x",
                &[("uid", "c"), ("uidNumber", "100"), ("gidNumber", "2000")],
            ),
        ];
        let found = users(domain, &accounts).unwrap();
        let names: Vec<(&str, &str)> = found
            .iter()
            .map(|(dn, user)| (dn.as_str(), user.name.as_str()))
            .collect();
        assert_eq!(names, [("uid=a,dc=x", "a")]);
    }

    #[test]
    fn the_csn_of_a_time() {
        let cases = [
            (0, "19700101000000"),
            (951_868_799, "20000229235959"),
            (951_868_800, "20000301000000"),
            (1_709_210_096, "20240229123456"),
            (4_107_456_000, "21000228000000"),
            (4_107_542_400, "21000301000000"),
            (1_797_904_200, "20261222015000"),
        ];
        for (seconds, time) in cases {
            assert_eq!(
                csn(seconds),
                format!("{time}.000000Z#000000#000#000000"),
                "{seconds}"
            );
        }
    }

    #[test]
    fn marks_and_what_a_read_of_changes_asks_for() {
        let mark = position("ldap://ldap1.ldap.example", 1_000_000);
        let decoded = decode_mark(&mark).unwrap();
        assert_eq!(decoded.since, 1_000_000 - SKEW);
        assert_eq!(SKEW, 600);
        assert!(continues(
            &mark,
            &position("ldap://ldap1.ldap.example", 2_000_000)
        ));
        assert!(!continues(
            &mark,
            &position("ldap://ldap2.ldap.example", 2_000_000)
        ));
        assert!(!continues(&mark, &[]));
        assert_eq!(
            changed("(objectClass=posixAccount)", None),
            "(objectClass=posixAccount)"
        );
        assert_eq!(
            changed("(objectClass=posixAccount)", Some("x")),
            "(&(objectClass=posixAccount)(entryCSN>=x))"
        );
    }
}
