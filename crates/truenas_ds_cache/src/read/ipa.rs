// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use truenas_ldap::client::{Entry, Ldap, Loop, Query};
use truenas_ldap::{ResultCode, Scope};
use truenas_rds_common::sid::Sid;

use truenas_xdr::Strictness;

use super::{
    Callback, Fetched, PAGE, Served, Slot, Store, aliases, attribute_keys, certificate_keys, dn_key,
    each_batch, entry_name, follow_renames, into_mirror, later, mappings, mirrored, never_served, number, of,
    present, staged, stream, text, texts,
};
use crate::certmap::{self, Rules};
use crate::config::{Domain, Kind};
use crate::error::{Error, Result};
use crate::map::sss_home;
use crate::mirror::{Class, Mirror, Mirrored, Override};
use crate::model::{Group, Identity, User};
use crate::store::{Account, Member, Staged, Staging};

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
    let base = ipa.base.clone();
    let (name, viewing) = (domain.name.clone(), Rc::clone(&slot));
    view(
        lp,
        ldap,
        name,
        viewing,
        Box::new(move |lp, viewed| {
            if let Err(error) = viewed {
                return done(lp, Err(error));
            }
            if !domain.certificates {
                let read = Read {
                    since,
                    position,
                    cas: Vec::new(),
                    context: Vec::new(),
                };
                return read_users(lp, domain, ldap, slot, read, done);
            }
            let rules_base = base.clone();
            trusted_cas(
                lp,
                ldap,
                &base,
                Box::new(move |lp, cas| match cas {
                    Ok(cas) => certmap_rules(
                        lp,
                        ldap,
                        &rules_base,
                        Box::new(move |lp, context| match context {
                            Ok(context) => {
                                let read = Read {
                                    since,
                                    position,
                                    cas,
                                    context,
                                };
                                read_users(lp, domain, ldap, slot, read, done)
                            }
                            Err(error) => done(lp, Err(error)),
                        }),
                    ),
                    Err(error) => done(lp, Err(error)),
                }),
            );
        }),
    );
}

const OVERRIDES: [&str; 9] = [
    "ipaAnchorUUID",
    "objectClass",
    "uid",
    "uidNumber",
    "gidNumber",
    "gecos",
    "homeDirectory",
    "loginShell",
    "cn",
];

fn view(lp: &mut Loop, ldap: Ldap, domain: String, slot: Slot, done: Callback<()>) {
    let (name, kept) = (domain.clone(), Rc::clone(&slot));
    staged(
        lp,
        &slot,
        "the clearing of an ID view",
        move |staging| staging.mirror().clear_view(&name),
        move |lp, cleared| match cleared {
            Ok(()) => assigned_view(lp, ldap, domain, kept, done),
            Err(error) => done(lp, Err(error)),
        },
    );
}

fn assigned_view(lp: &mut Loop, ldap: Ldap, domain: String, slot: Slot, done: Callback<()>) {
    ldap.whoami(lp, move |lp, who| {
        let bound = match who {
            Ok(who) => who.strip_prefix("dn:").map(|dn| dn.trim_start().to_owned()),
            Err(error) => return done(lp, Err(Error::Ldap(error))),
        };
        let Some(bound) = bound else {
            return done(lp, Ok(()));
        };
        let query = Query {
            attributes: &["ipaAssignedIDView"],
            ..Query::new(&bound, Scope::Base, "(objectClass=*)")
        };
        ldap.search(lp, &query, move |lp, found| {
            let view = match found {
                Ok(found) => found
                    .entries
                    .first()
                    .and_then(|entry| text(entry, "ipaAssignedIDView")),
                Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => None,
                Err(error) => return done(lp, Err(Error::Ldap(error))),
            };
            let Some(view) = view else {
                return done(lp, Ok(()));
            };
            let query = Query {
                attributes: &OVERRIDES,
                ..Query::new(&view, Scope::OneLevel, "(objectClass=ipaOverrideAnchor)")
            };
            let failed: Rc<RefCell<Option<Error>>> = Rc::default();
            let (into, pages, named) = (Rc::clone(&failed), Rc::clone(&slot), domain.clone());
            ldap.pages(
                lp,
                &query,
                PAGE,
                move |lp, found, next| {
                    if let Some(uri) = found.references.first().and_then(|uris| uris.first()) {
                        into.borrow_mut().get_or_insert(Error::Referred(uri.clone()));
                        return next.stop(lp);
                    }
                    let (page, failing, of) =
                        (overrides(&named, &found.entries), Rc::clone(&into), named.clone());
                    staged(
                        lp,
                        &pages,
                        "the store of a page of an ID view",
                        move |staging| staging.mirror().put_view(&of, &page),
                        move |lp, put| match put {
                            Ok(()) => next.more(lp),
                            Err(error) => {
                                failing.borrow_mut().get_or_insert(error);
                                next.stop(lp);
                            }
                        },
                    );
                },
                move |lp, walked| match (walked, failed.take()) {
                    (_, Some(error)) => done(lp, Err(error)),
                    (Ok(()), None) => done(lp, Ok(())),
                    (Err(error), None) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => staged(
                        lp,
                        &slot,
                        "the clearing of an ID view",
                        move |staging| staging.mirror().clear_view(&domain),
                        done,
                    ),
                    (Err(error), None) => done(lp, Err(Error::Ldap(error))),
                },
            );
        });
    });
}

fn overrides(domain: &str, entries: &[Entry]) -> Vec<Override> {
    let mut found = Vec::new();
    for entry in entries {
        let Some(anchor) = text(entry, "ipaAnchorUUID") else {
            continue;
        };
        let Some(rest) = anchor.strip_prefix(":IPA:") else {
            continue;
        };
        let Some((of, unique_id)) = rest.split_once(':') else {
            continue;
        };
        if !of.eq_ignore_ascii_case(domain) {
            continue;
        }
        let classes = texts(entry, "objectClass");
        let group = classes
            .iter()
            .any(|class| class.eq_ignore_ascii_case("ipaGroupOverride"));
        let user = classes
            .iter()
            .any(|class| class.eq_ignore_ascii_case("ipaUserOverride"));
        if group == user {
            continue;
        }
        found.push(Override {
            anchor: unique_id.to_owned(),
            group,
            name: text(entry, if group { "cn" } else { "uid" }),
            id: number(entry, if group { "gidNumber" } else { "uidNumber" }),
            gid: if group { None } else { number(entry, "gidNumber") },
            gecos: if group { None } else { text(entry, "gecos") },
            home: if group { None } else { text(entry, "homeDirectory") },
            shell: if group { None } else { text(entry, "loginShell") },
        });
    }
    found
}

fn trusted_cas(lp: &mut Loop, ldap: Ldap, base: &str, done: Callback<Vec<Vec<u8>>>) {
    let store = format!("cn=certificates,cn=ipa,cn=etc,{base}");
    let query = Query {
        attributes: &["cACertificate;binary", "ipaKeyTrust", "ipaKeyExtUsage"],
        ..Query::new(&store, Scope::OneLevel, "(objectClass=ipaCertificate)")
    };
    let single = format!("cn=CAcert,cn=ipa,cn=etc,{base}");
    ldap.search(lp, &query, move |lp, found| match found {
        Ok(found) => {
            let cas = found
                .entries
                .iter()
                .filter(|entry| trusted_for_clients(entry))
                .flat_map(ca_certificates)
                .collect();
            done(lp, Ok(cas))
        }
        Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => {
            let query = Query {
                attributes: &["cACertificate;binary"],
                ..Query::new(&single, Scope::Base, "(objectClass=*)")
            };
            ldap.search(lp, &query, move |lp, found| match found {
                Ok(found) => done(lp, Ok(found.entries.iter().flat_map(ca_certificates).collect())),
                Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => done(lp, Ok(Vec::new())),
                Err(error) => done(lp, Err(Error::Ldap(error))),
            });
        }
        Err(error) => done(lp, Err(Error::Ldap(error))),
    });
}

fn certmap_rules(lp: &mut Loop, ldap: Ldap, base: &str, done: Callback<Vec<u8>>) {
    let within = format!("cn=certmap,{base}");
    let query = Query {
        attributes: &[
            "cn",
            "ipaCertMapMatchRule",
            "ipaCertMapMapRule",
            "ipaCertMapPriority",
            "associatedDomain",
        ],
        ..Query::new(
            &within,
            Scope::Subtree,
            "(&(objectClass=ipaCertMapRule)(ipaEnabledFlag=TRUE))",
        )
    };
    ldap.search(lp, &query, move |lp, found| {
        let rules = match found {
            Ok(found) => {
                let held: Option<Vec<_>> = found
                    .entries
                    .iter()
                    .map(|entry| {
                        certmap::stored(
                            single(entry, "cn")?,
                            single(entry, "ipaCertMapPriority")?.as_deref(),
                            single(entry, "ipaCertMapMatchRule")?,
                            single(entry, "ipaCertMapMapRule")?,
                            texts(entry, "associatedDomain"),
                        )
                    })
                    .collect();
                held.map_or(Rules::Unreadable, Rules::Read)
            }
            Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => Rules::Read(Vec::new()),
            Err(error) => return done(lp, Err(Error::Ldap(error))),
        };
        match rules {
            Rules::Read(held) if held.is_empty() => done(lp, Ok(Vec::new())),
            rules => done(lp, certmap::encode(&rules)),
        }
    });
}

fn single(entry: &Entry, name: &str) -> Option<Option<String>> {
    match entry.get(name).map(|attribute| attribute.values.as_slice()) {
        None | Some([]) => Some(None),
        Some([value]) => Some(Some(std::str::from_utf8(value).ok()?.to_owned())),
        Some(_) => None,
    }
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

struct Read {
    since: Option<u64>,
    position: Vec<u8>,
    cas: Vec<Vec<u8>>,
    context: Vec<u8>,
}

fn read_users(
    lp: &mut Loop,
    domain: Rc<Domain>,
    ldap: Ldap,
    slot: Slot,
    read: Read,
    done: Callback<Fetched>,
) {
    let Read {
        since,
        position,
        cas,
        context,
    } = read;
    let Kind::Ipa(ipa) = &domain.kind else {
        unreachable!("the domain was IPA when its read began");
    };
    let base = format!("cn=accounts,{}", ipa.base);
    let groups_base = base.clone();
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
        "krbCanonicalName",
        "krbPrincipalName",
    ];
    if domain.certificates {
        attributes.extend(["userCertificate;binary", "ipaCertMapData", "mail"]);
    }
    let accounts = Query {
        attributes: &attributes,
        ..Query::new(&base, Scope::Subtree, &users_filter)
    };
    let name: Arc<str> = Arc::from(domain.name.as_str());
    let making = Arc::clone(&name);
    let store = into_mirror(&domain);
    let groups_slot = Rc::clone(&slot);
    stream(
        lp,
        ldap,
        &accounts,
        |_| true,
        None,
        &slot,
        move |accounts| Ok(mirrored(&making, Class::Account, accounts, unique_id)),
        store,
        Box::new(move |lp, read| {
            if let Err(error) = read {
                return done(lp, Err(error));
            }
            let groups = Groups {
                name,
                store,
                base: groups_base,
                since,
                position,
                cas,
                context,
            };
            read_groups(lp, groups, ldap, &groups_slot, done);
        }),
    );
}

struct Groups {
    name: Arc<str>,
    store: Store<Mirrored>,
    base: String,
    since: Option<u64>,
    position: Vec<u8>,
    cas: Vec<Vec<u8>>,
    context: Vec<u8>,
}

const GROUPS: &str = "(|(objectClass=ipaUserGroup)(objectClass=posixGroup))";

fn read_groups(lp: &mut Loop, groups: Groups, ldap: Ldap, groups_slot: &Slot, done: Callback<Fetched>) {
    let Groups {
        name,
        store,
        base,
        since,
        position,
        cas,
        context,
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
        store,
        Box::new(move |lp, read| {
            done(
                lp,
                read.map(|()| Fetched {
                    context,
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

pub(super) fn marked_server(mark: &[u8]) -> Option<String> {
    decode_mark(mark).ok().map(|mark| mark.server)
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
    let base = format!("cn=accounts,{}", ipa.base);
    let groups_base = base.clone();
    let users = Query {
        attributes: &["ipaUniqueID"],
        ..Query::new(&base, Scope::Subtree, "(objectClass=posixAccount)")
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

pub(super) fn derive(staging: &mut Staging, mirror: &Mirror, domain: &Domain, context: &[u8]) -> Result<()> {
    let referenced = match context {
        [] => Default::default(),
        context => match certmap::decode(context)? {
            Rules::Read(stored) => certmap::referenced(&certmap::parse(&stored)),
            Rules::Unreadable => Default::default(),
        },
    };
    each_batch(mirror, &domain.name, Class::Account, |accounts| {
        let keys = if domain.certificates {
            certificate_keys(
                &accounts,
                "userCertificate",
                |entry| attribute_keys(entry, &referenced),
                |entry| Some(dn_key(&entry.dn)),
            )
        } else {
            Default::default()
        };
        let anchors = accounts.iter().filter_map(|account| account.first("ipaUniqueID"));
        let views = mirror.view_of(&domain.name, Class::Account, anchors)?;
        let (users, unserved) = users(domain, &accounts, &views)?;
        let named = users
            .iter()
            .filter_map(|account| account.user.as_ref().map(|user| (&account.dn, &user.name)));
        let mapped = mappings(&keys, named);
        staging.add_accounts(&users, &unserved)?;
        staging.add_certificates(&mapped)
    })?;
    staging.index_users()?;
    each_batch(mirror, &domain.name, Class::Group, |mut entries| {
        follow_renames(mirror, &domain.name, &mut entries, "member")?;
        let anchors = entries.iter().filter_map(|entry| entry.first("ipaUniqueID"));
        let views = mirror.view_of(&domain.name, Class::Group, anchors)?;
        let (staged, unserved) = groups(domain, &entries, &views)?;
        staging.add_groups(&staged, &unserved)
    })
}

fn users(domain: &Domain, accounts: &[Entry], views: &Views) -> Result<Served<Account>> {
    let Kind::Ipa(ipa) = &domain.kind else {
        unreachable!("the domain was IPA when its read began");
    };
    let own = |given: Option<String>| given.filter(|value| ipa.unix_nss_info && !value.is_empty());
    let mut users = Vec::new();
    let mut unserved = Vec::new();
    for account in accounts {
        let view = overridden(account, views);
        let chosen = entry_name(account, "uid");
        let aliases = chosen
            .as_deref()
            .map_or_else(Vec::new, |chosen| aliases(account, "uid", chosen));
        let (Some(name), Some(uid), Some(gid)) = (
            view.and_then(|view| view.name.clone())
                .or(chosen)
                .filter(|name| !never_served(name)),
            view.and_then(|view| view.id)
                .or_else(|| number(account, "uidNumber"))
                .filter(|id| *id != 0),
            view.and_then(|view| view.gid)
                .or_else(|| number(account, "gidNumber"))
                .filter(|id| *id != 0),
        ) else {
            unserved.extend(nt_sid(account));
            continue;
        };
        let home = view
            .and_then(|view| view.home.clone())
            .or_else(|| text(account, "homeDirectory"));
        let shell = view
            .and_then(|view| view.shell.clone())
            .or_else(|| text(account, "loginShell"));
        let user = User {
            domain: domain.name.clone(),
            home: own(home).unwrap_or_else(|| sss_home(&ipa.homedir, &domain.name, &name)),
            shell: own(shell).unwrap_or_else(|| ipa.shell.clone()),
            name,
            uid,
            gid,
            gecos: view
                .and_then(|view| view.gecos.clone())
                .or_else(|| text(account, "gecos"))
                .or_else(|| text(account, "cn"))
                .unwrap_or_default(),
            display_name: text(account, "displayName"),
            principal: principal(account),
            identity: identity(domain, account)?,
        };
        users.push(Account {
            dn: dn_key(&account.dn),
            name: user.name.clone(),
            user: Some(user),
            member: true,
            primary: None,
            aliases,
        });
    }
    Ok((users, unserved))
}

fn principal(account: &Entry) -> Option<String> {
    text(account, "krbCanonicalName").or_else(|| match texts(account, "krbPrincipalName").as_slice() {
        [principal] => Some(principal.clone()),
        _ => None,
    })
}

fn nt_sid(entry: &Entry) -> Option<Sid> {
    text(entry, "ipaNTSecurityIdentifier").and_then(|value| value.parse().ok())
}

type Views = HashMap<String, Override>;

fn overridden<'v>(entry: &Entry, views: &'v Views) -> Option<&'v Override> {
    if views.is_empty() {
        return None;
    }
    views.get(&entry.first("ipaUniqueID")?.to_ascii_lowercase())
}

fn groups(domain: &Domain, entries: &[Entry], views: &Views) -> Result<Served<Staged>> {
    let mut staged = Vec::new();
    let mut unserved = Vec::new();
    for entry in entries {
        let view = overridden(entry, views);
        let chosen = entry_name(entry, "cn");
        let aliases = chosen
            .as_deref()
            .map_or_else(Vec::new, |chosen| aliases(entry, "cn", chosen));
        let name = view
            .and_then(|view| view.name.clone())
            .or(chosen)
            .filter(|name| !never_served(name));
        let gid = view
            .and_then(|view| view.id)
            .or_else(|| number(entry, "gidNumber"))
            .filter(|id| *id != 0);
        let group = match (name, gid) {
            (Some(name), Some(gid)) => Some(Group {
                domain: domain.name.clone(),
                name,
                gid,
                members: Vec::new(),
                identity: identity(domain, entry)?,
            }),
            _ => None,
        };
        if group.is_none() {
            unserved.extend(nt_sid(entry));
        }
        staged.push(Staged {
            dn: dn_key(&entry.dn),
            group,
            members: texts(entry, "member")
                .iter()
                .map(|member| Member::Dn(dn_key(member)))
                .collect(),
            primaries_of: None,
            aliases,
        });
    }
    Ok((staged, unserved))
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
    use std::borrow::Cow;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use truenas_ldap::client::{Attribute, Entry, Ldap, Loop, Resolver, Url};
    use truenas_ldap::{
        ExtendedResponse, LdapResult, Message, Op, PagedResults, PartialAttribute, ResultCode, Scope,
        SearchResultEntry,
    };
    use truenas_testkit::event_loop::{new_loop, turn_until, wait};

    use super::{
        Mark, Views, certmap_rules, changed, continues, decode_mark, encode_mark, groups, overrides,
        trusted_cas, users, view,
    };
    use truenas_rds_common::sid::Sid;

    use std::cell::RefCell;
    use std::rc::Rc;

    use crate::certmap::{self, Rules, Stored};
    use crate::config::Config;
    use crate::mirror::{Class, Mirror, Override};
    use crate::read::tests::entry_of;
    use crate::store::{Member, Staging};

    fn views(overrides: &[&Override], group: bool) -> Views {
        let mut views = Views::new();
        for view in overrides.iter().filter(|view| view.group == group) {
            views
                .entry(view.anchor.to_ascii_lowercase())
                .or_insert_with(|| (*view).clone());
        }
        views
    }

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
                &[
                    ("uid", "b"),
                    ("uidNumber", "0"),
                    ("gidNumber", "1001"),
                    ("ipaNTSecurityIdentifier", "S-1-5-21-4-5-6-1002"),
                ],
            ),
            entry(
                "uid=c,dc=x",
                &[("uid", "c"), ("uidNumber", "1002"), ("gidNumber", "0")],
            ),
        ];
        let (found, unserved) = users(domain, &accounts, &views(&[], false)).unwrap();
        assert_eq!(unserved, ["S-1-5-21-4-5-6-1002".parse::<Sid>().unwrap()]);
        let names: Vec<(&str, &str)> = found
            .iter()
            .map(|account| (account.dn.as_str(), account.name.as_str()))
            .collect();
        assert_eq!(names, [("uid=a,dc=x", "a")]);
        let (staged, unserved) = groups(
            domain,
            &[entry(
                "cn=g,dc=x",
                &[
                    ("cn", "g"),
                    ("gidNumber", "0"),
                    ("member", "uid=a,dc=x"),
                    ("ipaNTSecurityIdentifier", "S-1-5-21-4-5-6-1003"),
                ],
            )],
            &views(&[], true),
        )
        .unwrap();
        assert_eq!(unserved, ["S-1-5-21-4-5-6-1003".parse::<Sid>().unwrap()]);
        assert_eq!(staged.len(), 1);
        assert!(staged[0].group.is_none());
        assert_eq!(staged[0].members, [Member::Dn("uid=a,dc=x".to_owned())]);
    }

    /// The readers in the crate doc: a FreeIPA user and a group named `root` are passed over as one with an
    /// id of 0 is, by the name that an ID view gives where it gives one, and an alias of that name is
    /// dropped.
    #[test]
    fn nothing_named_root_is_served() {
        let config = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        let domain = &config.domains[0];
        let account = |dn: &str, names: &[&str], unique_id: &str, sid: &str| {
            entry_of(
                dn,
                &[
                    ("uid", names),
                    ("uidNumber", &["5000"]),
                    ("gidNumber", &["5000"]),
                    ("ipaUniqueID", &[unique_id]),
                    ("ipaNTSecurityIdentifier", &[sid]),
                ],
            )
        };
        let accounts = [
            account("uid=root,dc=x", &["root"], "u1", "S-1-5-21-4-5-6-1001"),
            account("uid=carol,dc=x", &["root", "carol"], "u2", "S-1-5-21-4-5-6-1002"),
            account("uid=dave,dc=x", &["dave"], "u3", "S-1-5-21-4-5-6-1003"),
        ];
        let renamed = Override {
            anchor: "u3".to_owned(),
            name: Some("root".to_owned()),
            ..Override::default()
        };
        let (found, unserved) = users(domain, &accounts, &views(&[&renamed], false)).unwrap();
        let sid = |text: &str| text.parse::<Sid>().unwrap();
        assert_eq!(unserved, [sid("S-1-5-21-4-5-6-1001"), sid("S-1-5-21-4-5-6-1003")]);
        let named: Vec<(&str, &[String])> = found
            .iter()
            .map(|account| (account.name.as_str(), &account.aliases[..]))
            .collect();
        assert_eq!(named, [("carol", &[][..])]);
        let (staged, unserved) = groups(
            domain,
            &[
                entry_of(
                    "cn=root,dc=x",
                    &[
                        ("cn", &["root"]),
                        ("gidNumber", &["5000"]),
                        ("member", &["uid=carol,dc=x"]),
                        ("ipaNTSecurityIdentifier", &["S-1-5-21-4-5-6-1004"]),
                    ],
                ),
                entry_of(
                    "cn=ops,dc=x",
                    &[("cn", &["root", "ops"]), ("gidNumber", &["5001"])],
                ),
            ],
            &views(&[], true),
        )
        .unwrap();
        assert_eq!(unserved, [sid("S-1-5-21-4-5-6-1004")]);
        assert!(staged[0].group.is_none());
        assert_eq!(staged[0].members, [Member::Dn("uid=carol,dc=x".to_owned())]);
        let named = staged[1].group.as_ref().map(|group| group.name.as_str());
        assert_eq!(named, Some("ops"));
        assert!(staged[1].aliases.is_empty(), "{:?}", staged[1].aliases);
    }

    /// `config::Ipa`: a user has the home and the shell of its domain, `/var/empty` and `/usr/sbin/nologin`
    /// unless set. Under `unix_nss_info` it has the directory's own, an ID view's before the entry's, where
    /// the directory gives one that is not empty.
    #[test]
    fn a_users_home_and_shell_are_the_domains_unless_it_takes_the_directorys() {
        let accounts = [
            entry_of(
                "uid=alice,dc=x",
                &[
                    ("uid", &["alice"]),
                    ("uidNumber", &["2001"]),
                    ("gidNumber", &["2001"]),
                    ("homeDirectory", &["/home/alice"]),
                    ("loginShell", &["/bin/bash"]),
                    ("ipaUniqueID", &["u1"]),
                ],
            ),
            entry_of(
                "uid=bob,dc=x",
                &[
                    ("uid", &["bob"]),
                    ("uidNumber", &["2002"]),
                    ("gidNumber", &["2002"]),
                    ("homeDirectory", &[""]),
                    ("ipaUniqueID", &["u2"]),
                ],
            ),
            entry_of(
                "uid=carol,dc=x",
                &[
                    ("uid", &["carol"]),
                    ("uidNumber", &["2003"]),
                    ("gidNumber", &["2003"]),
                    ("homeDirectory", &["/home/carol"]),
                    ("loginShell", &["/bin/bash"]),
                    ("ipaUniqueID", &["u3"]),
                ],
            ),
        ];
        let viewed = Override {
            anchor: "u3".to_owned(),
            home: Some("/home/viewed".to_owned()),
            shell: Some("/bin/zsh".to_owned()),
            ..Override::default()
        };
        let served = |settings: &str| {
            let text = format!("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n{settings}");
            let config = Config::parse(&text).unwrap();
            let (found, _) = users(&config.domains[0], &accounts, &views(&[&viewed], false)).unwrap();
            found
                .into_iter()
                .map(|account| {
                    let user = account.user.unwrap();
                    (user.name, user.home, user.shell)
                })
                .collect::<Vec<_>>()
        };
        let user = |name: &str, home: &str, shell: &str| (name.to_owned(), home.to_owned(), shell.to_owned());
        assert_eq!(
            served(""),
            [
                user("alice", "/var/empty", "/usr/sbin/nologin"),
                user("bob", "/var/empty", "/usr/sbin/nologin"),
                user("carol", "/var/empty", "/usr/sbin/nologin"),
            ]
        );
        assert_eq!(
            served("homedir = /mnt/tank/homes/%d/%u\nshell = /bin/sh\n"),
            [
                user("alice", "/mnt/tank/homes/ipa.example/alice", "/bin/sh"),
                user("bob", "/mnt/tank/homes/ipa.example/bob", "/bin/sh"),
                user("carol", "/mnt/tank/homes/ipa.example/carol", "/bin/sh"),
            ]
        );
        assert_eq!(
            served("homedir = /mnt/tank/homes/%d/%u\nunix_nss_info = yes\n"),
            [
                user("alice", "/home/alice", "/bin/bash"),
                user("bob", "/mnt/tank/homes/ipa.example/bob", "/usr/sbin/nologin"),
                user("carol", "/home/viewed", "/bin/zsh"),
            ]
        );
    }

    /// The `id_override` record in the crate doc: an override of the host's view holds `:IPA:`, the domain
    /// and the entry's `ipaUniqueID` in its `ipaAnchorUUID`, and one of another domain or of an AD entry,
    /// `:SID:`, is passed over.
    #[test]
    fn the_overrides_of_a_view() {
        let user = (
            "objectClass",
            &["top", "ipaOverrideAnchor", "ipaUserOverride"][..],
        );
        let group = (
            "objectClass",
            &["top", "ipaOverrideAnchor", "ipaGroupOverride"][..],
        );
        let entries = [
            entry_of(
                "ipaanchoruuid=a",
                &[
                    ("ipaAnchorUUID", &[":IPA:IPA.example:u1"]),
                    user,
                    ("uidNumber", &["5001"]),
                    ("gidNumber", &["5002"]),
                    ("loginShell", &["/bin/zsh"]),
                    ("homeDirectory", &["/home/viewed"]),
                    ("gecos", &["Viewed"]),
                    ("uid", &["renamed"]),
                ],
            ),
            entry_of(
                "ipaanchoruuid=b",
                &[
                    ("ipaAnchorUUID", &[":IPA:ipa.example:g1"]),
                    group,
                    ("gidNumber", &["6001"]),
                    ("cn", &["staff"]),
                ],
            ),
            entry_of(
                "ipaanchoruuid=c",
                &[("ipaAnchorUUID", &[":SID:S-1-5-21-1-2-3-1104"]), user],
            ),
            entry_of(
                "ipaanchoruuid=d",
                &[("ipaAnchorUUID", &[":IPA:other.example:u1"]), user],
            ),
        ];
        assert_eq!(
            overrides("ipa.example", &entries),
            [
                Override {
                    anchor: "u1".to_owned(),
                    group: false,
                    name: Some("renamed".to_owned()),
                    id: Some(5001),
                    gid: Some(5002),
                    gecos: Some("Viewed".to_owned()),
                    home: Some("/home/viewed".to_owned()),
                    shell: Some("/bin/zsh".to_owned()),
                },
                Override {
                    anchor: "g1".to_owned(),
                    group: true,
                    name: Some("staff".to_owned()),
                    id: Some(6001),
                    ..Override::default()
                },
            ]
        );
    }

    /// The `id_override` record in the crate doc: an override replaces what it gives of the entry whose
    /// `ipaUniqueID` it names, and the rest is the directory's.
    #[test]
    fn a_view_applied() {
        let text = "[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\nunix_nss_info = yes\n";
        let config = Config::parse(text).unwrap();
        let domain = &config.domains[0];
        let accounts = [
            entry_of(
                "uid=a,dc=x",
                &[
                    ("uid", &["a"]),
                    ("uidNumber", &["1001"]),
                    ("gidNumber", &["1001"]),
                    ("loginShell", &["/bin/sh"]),
                    ("cn", &["A"]),
                    ("ipaUniqueID", &["u1"]),
                ],
            ),
            entry_of(
                "uid=b,dc=x",
                &[
                    ("uid", &["b"]),
                    ("uidNumber", &["1002"]),
                    ("gidNumber", &["1002"]),
                    ("ipaUniqueID", &["u2"]),
                ],
            ),
        ];
        let overrides = [
            Override {
                anchor: "U1".to_owned(),
                name: Some("renamed".to_owned()),
                id: Some(5001),
                shell: Some("/bin/zsh".to_owned()),
                ..Override::default()
            },
            Override {
                anchor: "u2".to_owned(),
                group: true,
                id: Some(7),
                ..Override::default()
            },
            Override {
                anchor: "g1".to_owned(),
                group: true,
                name: Some("staff".to_owned()),
                id: Some(6001),
                ..Override::default()
            },
        ];
        let (found, _) = users(domain, &accounts, &views(&overrides.each_ref(), false)).unwrap();
        let shown: Vec<(&str, u32, u32, &str, &str)> = found
            .iter()
            .filter_map(|account| account.user.as_ref())
            .map(|user| {
                (
                    user.name.as_str(),
                    user.uid,
                    user.gid,
                    user.shell.as_str(),
                    user.gecos.as_str(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("renamed", 5001, 1001, "/bin/zsh", "A"),
                ("b", 1002, 1002, "/usr/sbin/nologin", "")
            ]
        );
        let (staged, _) = groups(
            domain,
            &[
                entry_of(
                    "cn=g,dc=x",
                    &[("cn", &["g"]), ("gidNumber", &["1500"]), ("ipaUniqueID", &["g1"])],
                ),
                entry_of(
                    "cn=h,dc=x",
                    &[("cn", &["h"]), ("gidNumber", &["1501"]), ("ipaUniqueID", &["u1"])],
                ),
            ],
            &views(&overrides.each_ref(), true),
        )
        .unwrap();
        let named: Vec<(&str, u32)> = staged
            .iter()
            .filter_map(|staged| staged.group.as_ref())
            .map(|group| (group.name.as_str(), group.gid))
            .collect();
        assert_eq!(named, [("staff", 6001), ("h", 1501)]);
    }

    /// RFC 4512 §2.3.1, under which an entry's RDN holds one of the entry's own values of each attribute that
    /// it names: of a FreeIPA user's several values of `uid` and a group's several values of `cn`, the one in
    /// the RDN is the entry's name.
    #[test]
    fn of_several_names_the_one_in_the_rdn() {
        let config = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        let domain = &config.domains[0];
        let account = entry_of(
            "uid=jsmith,cn=users,cn=accounts,dc=x",
            &[
                ("uid", &["jdoe", "jsmith"]),
                ("uidNumber", &["2000"]),
                ("gidNumber", &["2000"]),
            ],
        );
        let (found, _) = users(domain, &[account], &views(&[], false)).unwrap();
        let names: Vec<&str> = found.iter().map(|account| account.name.as_str()).collect();
        assert_eq!(names, ["jsmith"]);
        let group = entry_of(
            "cn=admins,cn=groups,cn=accounts,dc=x",
            &[("cn", &["staff", "admins"]), ("gidNumber", &["3000"])],
        );
        let (staged, _) = groups(domain, &[group], &views(&[], true)).unwrap();
        let named = staged[0].group.as_ref().map(|group| group.name.as_str());
        assert_eq!(named, Some("admins"));
    }

    /// RFC 4512 §2.3.1 and the readers in the crate doc: the values of a FreeIPA user's `uid` or a group's
    /// `cn` other than the one in its RDN are its aliases, and an ID view's name for the entry changes none
    /// of them.
    #[test]
    fn the_other_values_of_a_name_are_aliases() {
        let config = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        let domain = &config.domains[0];
        let account = |unique_id: &str| {
            entry_of(
                "uid=jsmith,cn=users,cn=accounts,dc=x",
                &[
                    ("uid", &["jdoe", "jsmith"]),
                    ("uidNumber", &["2000"]),
                    ("gidNumber", &["2000"]),
                    ("ipaUniqueID", &[unique_id]),
                ],
            )
        };
        let renamed = Override {
            anchor: "u1".to_owned(),
            name: Some("renamed".to_owned()),
            ..Override::default()
        };
        let (found, _) = users(
            domain,
            &[account("u1"), account("u2")],
            &views(&[&renamed], false),
        )
        .unwrap();
        let named: Vec<(&str, &[String])> = found
            .iter()
            .map(|account| (account.name.as_str(), &account.aliases[..]))
            .collect();
        let jdoe = ["jdoe".to_owned()];
        assert_eq!(named, [("renamed", &jdoe[..]), ("jsmith", &jdoe[..])]);
        let group = entry_of(
            "cn=admins,cn=groups,cn=accounts,dc=x",
            &[("cn", &["staff", "admins"]), ("gidNumber", &["3000"])],
        );
        let (staged, _) = groups(domain, &[group], &views(&[], true)).unwrap();
        assert_eq!(staged[0].aliases, ["staff"]);
    }

    /// The `krbCanonicalName` and `krbPrincipalName` of FreeIPA's schema: a user's principal is its canonical
    /// name where it has one, or else its one principal name, and it has none where it has several principal
    /// names and no canonical one, since a server may give them in any order.
    #[test]
    fn a_users_principal() {
        let config = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        let account = |uid: &str, principals: &[(&str, &[&str])]| {
            let ids = [
                ("uid", &[uid][..]),
                ("uidNumber", &["2000"]),
                ("gidNumber", &["2000"]),
            ];
            entry_of(&format!("uid={uid},dc=x"), &[&ids[..], principals].concat())
        };
        let accounts = [
            account(
                "a",
                &[
                    ("krbCanonicalName", &["a@IPA.EXAMPLE"]),
                    ("krbPrincipalName", &["alias@IPA.EXAMPLE", "a@IPA.EXAMPLE"]),
                ],
            ),
            account("b", &[("krbPrincipalName", &["b@IPA.EXAMPLE"])]),
            account(
                "c",
                &[("krbPrincipalName", &["c@IPA.EXAMPLE", "cee@IPA.EXAMPLE"])],
            ),
            account("d", &[]),
        ];
        let (found, _) = users(&config.domains[0], &accounts, &views(&[], false)).unwrap();
        let principals: Vec<Option<&str>> = found
            .iter()
            .filter_map(|account| account.user.as_ref())
            .map(|user| user.principal.as_deref())
            .collect();
        assert_eq!(
            principals,
            [Some("a@IPA.EXAMPLE"), Some("b@IPA.EXAMPLE"), None, None]
        );
    }

    fn found<'a>(dn: &'a str, attributes: &[(&'a str, &[&'a str])]) -> Op<'a> {
        Op::SearchResultEntry(SearchResultEntry {
            dn: Cow::Borrowed(dn),
            attributes: attributes
                .iter()
                .map(|(name, values)| PartialAttribute {
                    name: Cow::Borrowed(*name),
                    values: values
                        .iter()
                        .map(|value| Cow::Borrowed(value.as_bytes()))
                        .collect(),
                })
                .collect(),
        })
    }

    /// RFC 2696 §3: the overrides of the host's view go into the mirror a page at a time, once the view that
    /// it held is cleared, and RFC 4511 §4.1.9 and Appendix A.1, `noSuchObject` for a view that is gone,
    /// which holds no overrides. RFC 4532 §2.2: the host's entry is searched from the DN of the "Who am I?"
    /// answer, which follows `dn:` at once or after a space.
    #[test]
    fn the_overrides_of_a_view_come_a_page_at_a_time() {
        let Some(mut lp) = new_loop() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let staging = Staging::begin(dir.path()).unwrap();
        let mirror = staging.mirror().clone();
        let old = Override {
            anchor: "old".to_owned(),
            id: Some(1),
            ..Override::default()
        };
        mirror.put_view("ipa.example", &[old]).unwrap();
        let slot = Rc::new(RefCell::new(Some(staging)));
        let held = |mirror: &Mirror, class: Class, anchor: &str| {
            let found = mirror.view_of("ipa.example", class, [anchor]).unwrap();
            found.get(anchor).cloned()
        };
        let watched = mirror.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            let user = ["ipaOverrideAnchor", "ipaUserOverride"];
            let group = ["ipaOverrideAnchor", "ipaGroupOverride"];
            let (mut views, mut asked) = (["cn=v,dc=x", "cn=gone,dc=x"].into_iter(), Vec::new());
            let mut whoami = [&b"dn:fqdn=h.ipa.example,dc=x"[..], b"dn: fqdn=h.ipa.example,dc=x"].into_iter();
            while let Some(bytes) = truenas_testkit::ber_message(&mut stream) {
                let message = Message::decode(&bytes).unwrap();
                let done = |code, cookie: Option<&'static [u8]>| Message {
                    id: message.id,
                    op: Op::SearchResultDone(LdapResult::new(code)),
                    controls: cookie
                        .map(|cookie| {
                            PagedResults {
                                size: 0,
                                cookie: Cow::Borrowed(cookie),
                            }
                            .control(false)
                        })
                        .into_iter()
                        .collect(),
                };
                let answer = |op| Message {
                    id: message.id,
                    op,
                    controls: Vec::new(),
                };
                let out = match &message.op {
                    Op::ExtendedRequest(_) => vec![answer(Op::ExtendedResponse(ExtendedResponse {
                        result: LdapResult::new(ResultCode::SUCCESS),
                        name: None,
                        value: Some(Cow::Borrowed(whoami.next().unwrap())),
                    }))],
                    Op::SearchRequest(request) if request.scope == Scope::Base => {
                        assert_eq!(request.base.as_ref(), "fqdn=h.ipa.example,dc=x");
                        vec![
                            answer(found(
                                "fqdn=h.ipa.example,dc=x",
                                &[("ipaAssignedIDView", &[views.next().unwrap()])],
                            )),
                            done(ResultCode::SUCCESS, None),
                        ]
                    }
                    Op::SearchRequest(request) => {
                        let cookie = PagedResults::find(&message.controls).unwrap().unwrap().cookie;
                        let page = (
                            held(&watched, Class::Account, "u1").is_some(),
                            held(&watched, Class::Account, "old").is_some(),
                        );
                        asked.push((request.base.to_string(), cookie.to_vec(), page));
                        match (request.base.as_ref(), &cookie[..]) {
                            ("cn=gone,dc=x", _) => vec![done(ResultCode::NO_SUCH_OBJECT, None)],
                            (_, b"") => vec![
                                answer(found(
                                    "ipaanchoruuid=a,cn=v,dc=x",
                                    &[
                                        ("ipaAnchorUUID", &[":IPA:ipa.example:u1"]),
                                        ("objectClass", &user),
                                        ("uidNumber", &["5001"]),
                                    ],
                                )),
                                done(ResultCode::SUCCESS, Some(b"1")),
                            ],
                            _ => vec![
                                answer(found(
                                    "ipaanchoruuid=b,cn=v,dc=x",
                                    &[
                                        ("ipaAnchorUUID", &[":IPA:ipa.example:g1"]),
                                        ("objectClass", &group),
                                        ("gidNumber", &["6001"]),
                                        ("cn", &["staff"]),
                                    ],
                                )),
                                done(ResultCode::SUCCESS, Some(b"")),
                            ],
                        }
                    }
                    _ => break,
                };
                for message in out {
                    stream.write_all(&message.encode()).unwrap();
                }
            }
            asked
        });
        let url: Url = format!("ldap://127.0.0.1:{port}").parse().unwrap();
        let ldap: Ldap = wait(&mut lp, |lp, answer| {
            Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, move |lp, ldap| {
                answer(lp, ldap.unwrap())
            });
        });
        let read = |lp: &mut Loop| {
            wait(lp, |lp, answer| {
                view(
                    lp,
                    ldap,
                    "ipa.example".to_owned(),
                    Rc::clone(&slot),
                    Box::new(move |lp, viewed| answer(lp, viewed)),
                )
            })
        };
        read(&mut lp).unwrap();
        let u1 = Override {
            anchor: "u1".to_owned(),
            id: Some(5001),
            ..Override::default()
        };
        let g1 = Override {
            anchor: "g1".to_owned(),
            group: true,
            name: Some("staff".to_owned()),
            id: Some(6001),
            ..Override::default()
        };
        assert_eq!(held(&mirror, Class::Account, "u1"), Some(u1));
        assert_eq!(held(&mirror, Class::Group, "g1"), Some(g1));
        assert_eq!(held(&mirror, Class::Account, "old"), None);
        read(&mut lp).unwrap();
        assert_eq!(held(&mirror, Class::Account, "u1"), None);
        assert_eq!(held(&mirror, Class::Group, "g1"), None);
        ldap.unbind(&mut lp);
        turn_until(&mut lp, Duration::from_secs(60), || server.is_finished());
        let asked = server.join().unwrap();
        let asked: Vec<(&str, &[u8], (bool, bool))> = asked
            .iter()
            .map(|(base, cookie, page)| (base.as_str(), &cookie[..], *page))
            .collect();
        assert_eq!(
            asked,
            [
                ("cn=v,dc=x", &b""[..], (false, false)),
                ("cn=v,dc=x", &b"1"[..], (true, false)),
                ("cn=gone,dc=x", &b""[..], (false, false))
            ]
        );
    }

    /// `Cache::trusted_cas` of a FreeIPA domain: the CAs of the certificate store that are trusted for client
    /// authentication, and the CA of `cn=CAcert` only where the store is not there, which is `noSuchObject`
    /// of RFC 4511 §4.1.9 and Appendix A.1.
    #[test]
    fn the_cas_trusted_for_logon() {
        let Some(mut lp) = new_loop() else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            let mut asked = Vec::new();
            while let Some(bytes) = truenas_testkit::ber_message(&mut stream) {
                let message = Message::decode(&bytes).unwrap();
                let Op::SearchRequest(request) = &message.op else {
                    break;
                };
                let base = request.base.to_string();
                let answer = |op| Message {
                    id: message.id,
                    op,
                    controls: Vec::new(),
                };
                let done = |code| answer(Op::SearchResultDone(LdapResult::new(code)));
                let held = |usage: &'static str, der: &'static str| {
                    answer(found(
                        "cn=ca,cn=certificates,cn=ipa,cn=etc,dc=x",
                        &[
                            ("ipaKeyTrust", &["trusted"]),
                            ("ipaKeyExtUsage", &[usage]),
                            ("cACertificate;binary", &[der]),
                        ],
                    ))
                };
                let out = match base.as_str() {
                    "cn=certificates,cn=ipa,cn=etc,dc=a" => {
                        vec![
                            held("1.3.6.1.5.5.7.3.1", "for servers"),
                            done(ResultCode::SUCCESS),
                        ]
                    }
                    "cn=certificates,cn=ipa,cn=etc,dc=b" => vec![done(ResultCode::NO_SUCH_OBJECT)],
                    "cn=certificates,cn=ipa,cn=etc,dc=c" => {
                        vec![
                            held("1.3.6.1.5.5.7.3.2", "for clients"),
                            done(ResultCode::SUCCESS),
                        ]
                    }
                    _ => vec![
                        answer(found(&base, &[("cACertificate;binary", &["the CA"])])),
                        done(ResultCode::SUCCESS),
                    ],
                };
                asked.push(base.clone());
                for message in out {
                    stream.write_all(&message.encode()).unwrap();
                }
            }
            asked
        });
        let url: Url = format!("ldap://127.0.0.1:{port}").parse().unwrap();
        let ldap: Ldap = wait(&mut lp, |lp, answer| {
            Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, move |lp, ldap| {
                answer(lp, ldap.unwrap())
            });
        });
        let read = |lp: &mut Loop, base: &'static str| {
            wait(lp, |lp, answer| {
                trusted_cas(lp, ldap, base, Box::new(move |lp, cas| answer(lp, cas)))
            })
            .unwrap()
        };
        assert_eq!(read(&mut lp, "dc=a"), Vec::<Vec<u8>>::new());
        assert_eq!(read(&mut lp, "dc=b"), [b"the CA".to_vec()]);
        assert_eq!(read(&mut lp, "dc=c"), [b"for clients".to_vec()]);
        ldap.unbind(&mut lp);
        turn_until(&mut lp, Duration::from_secs(60), || server.is_finished());
        assert_eq!(
            server.join().unwrap(),
            [
                "cn=certificates,cn=ipa,cn=etc,dc=a",
                "cn=certificates,cn=ipa,cn=etc,dc=b",
                "cn=CAcert,cn=ipa,cn=etc,dc=b",
                "cn=certificates,cn=ipa,cn=etc,dc=c",
            ]
        );
    }

    /// sssd reads an entry's `cn`, priority, matching rule and mapping rule as attributes of one value. Where
    /// an entry gives two it keeps the rules that it had, which the cache cannot know, so the rules are
    /// unreadable. A rule without a priority has the lowest, as sss-certmap(5) says under PRIORITY, and
    /// `noSuchObject` of RFC 4511 §4.1.9 and Appendix A.1 is a domain without rules.
    #[test]
    fn the_certificate_mapping_rules_of_a_domain() {
        let Some(mut lp) = new_loop() else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            let mut asked = Vec::new();
            while let Some(bytes) = truenas_testkit::ber_message(&mut stream) {
                let message = Message::decode(&bytes).unwrap();
                let Op::SearchRequest(request) = &message.op else {
                    break;
                };
                let base = request.base.to_string();
                let answer = |op| Message {
                    id: message.id,
                    op,
                    controls: Vec::new(),
                };
                let done = |code| answer(Op::SearchResultDone(LdapResult::new(code)));
                let rule = |attributes: &[(&'static str, &[&'static str])]| {
                    answer(found("cn=r,cn=certmaprules,cn=certmap,dc=x", attributes))
                };
                let out = match base.as_str() {
                    "cn=certmap,dc=a" => vec![
                        rule(&[
                            ("cn", &["first"]),
                            ("ipaCertMapPriority", &["7"]),
                            ("ipaCertMapMatchRule", &["<ISSUER>CN=CA"]),
                            ("ipaCertMapMapRule", &["(mail={subject_rfc822_name})"]),
                            ("associatedDomain", &["ipa.example", "ad.example"]),
                        ]),
                        rule(&[("cn", &["second"])]),
                        done(ResultCode::SUCCESS),
                    ],
                    "cn=certmap,dc=b" => vec![done(ResultCode::NO_SUCH_OBJECT)],
                    "cn=certmap,dc=c" => vec![done(ResultCode::SUCCESS)],
                    "cn=certmap,dc=d" => {
                        vec![rule(&[("cn", &["first", "alias"])]), done(ResultCode::SUCCESS)]
                    }
                    "cn=certmap,dc=e" => vec![
                        rule(&[("cn", &["first"]), ("ipaCertMapPriority", &["1", "2"])]),
                        done(ResultCode::SUCCESS),
                    ],
                    "cn=certmap,dc=f" => vec![
                        rule(&[
                            ("cn", &["first"]),
                            ("ipaCertMapMatchRule", &["<ISSUER>CN=CA", "<ISSUER>CN=B"]),
                        ]),
                        done(ResultCode::SUCCESS),
                    ],
                    "cn=certmap,dc=g" => vec![
                        rule(&[("cn", &["first"]), ("ipaCertMapMapRule", &["(uid=a)", "(uid=b)"])]),
                        done(ResultCode::SUCCESS),
                    ],
                    _ => vec![rule(&[("ipaCertMapPriority", &["1"])]), done(ResultCode::SUCCESS)],
                };
                asked.push(base.clone());
                for message in out {
                    stream.write_all(&message.encode()).unwrap();
                }
            }
            asked
        });
        let url: Url = format!("ldap://127.0.0.1:{port}").parse().unwrap();
        let ldap: Ldap = wait(&mut lp, |lp, answer| {
            Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, move |lp, ldap| {
                answer(lp, ldap.unwrap())
            });
        });
        let read = |lp: &mut Loop, base: &'static str| {
            wait(lp, |lp, answer| {
                certmap_rules(lp, ldap, base, Box::new(move |lp, rules| answer(lp, rules)))
            })
            .unwrap()
        };
        let rules = |lp: &mut Loop, base: &'static str| certmap::decode(&read(lp, base)).unwrap();
        assert_eq!(
            rules(&mut lp, "dc=a"),
            Rules::Read(vec![
                Stored {
                    name: "first".to_owned(),
                    priority: 7,
                    matching: Some("<ISSUER>CN=CA".to_owned()),
                    mapping: Some("(mail={subject_rfc822_name})".to_owned()),
                    domains: vec!["ipa.example".to_owned(), "ad.example".to_owned()],
                },
                Stored {
                    name: "second".to_owned(),
                    priority: u32::MAX,
                    matching: None,
                    mapping: None,
                    domains: Vec::new(),
                },
            ])
        );
        assert_eq!(read(&mut lp, "dc=b"), Vec::<u8>::new());
        assert_eq!(read(&mut lp, "dc=c"), Vec::<u8>::new());
        for base in ["dc=d", "dc=e", "dc=f", "dc=g", "dc=h"] {
            assert_eq!(rules(&mut lp, base), Rules::Unreadable, "{base}");
        }
        ldap.unbind(&mut lp);
        turn_until(&mut lp, Duration::from_secs(60), || server.is_finished());
        assert_eq!(
            server.join().unwrap(),
            ["a", "b", "c", "d", "e", "f", "g", "h"].map(|domain| format!("cn=certmap,dc={domain}"))
        );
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
