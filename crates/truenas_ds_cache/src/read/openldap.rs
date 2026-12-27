// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use truenas_ldap::client::{Entry, Ldap, Loop, Query};
use truenas_ldap::{Scope, syntax};

use truenas_xdr::Strictness;

use super::{
    Callback, Fetched, Slot, aliases, certificate_keys, dn_key, each_batch, entry_name, follow_renames,
    follows_renames, into_mirror, later, mappings, mirrored, never_served, number, present, seconds, stream,
    text, texts,
};
use crate::config::{Domain, Kind, LdapSchema};
use crate::error::{Error, Result};
use crate::map::sss_home;
use crate::mirror::{Class, Mirror};
use crate::model::{Group, Identity, User, Uuid};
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
    let Kind::Ldap(settings) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not LDAP".to_owned())),
        );
    };
    let held = match since.as_deref().map(decode_mark).transpose() {
        Ok(held) => held,
        Err(error) => return later(lp, done, Err(error)),
    };
    let since = held.as_ref().map(|mark| csn(mark.since));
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
    let store = into_mirror(&domain);
    let reading = Rc::clone(&domain);
    let groups_slot = Rc::clone(&slot);
    let newest = Rc::new(Cell::new(None));
    let seen = Rc::clone(&newest);
    stream(
        lp,
        ldap,
        &accounts,
        |_| true,
        None,
        &slot,
        move |accounts| {
            seen.set(seen.get().max(newest_csn(&accounts)));
            Ok(mirrored(&name, Class::Account, accounts, entry_uuid_key))
        },
        store,
        Box::new(move |lp, read| {
            if let Err(error) = read {
                return done(lp, Err(error));
            }
            let groups = Groups {
                since,
                held,
                position,
                newest,
            };
            read_groups(lp, &reading, ldap, &groups_slot, groups, done);
        }),
    );
}

struct Groups {
    since: Option<String>,
    held: Option<Mark>,
    position: Vec<u8>,
    newest: Rc<Cell<Option<u64>>>,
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
        held,
        position,
        newest,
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
    let seen = Rc::clone(&newest);
    stream(
        lp,
        ldap,
        &query,
        |_| true,
        Some(member),
        groups_slot,
        move |entries| {
            seen.set(seen.get().max(newest_csn(&entries)));
            Ok(mirrored(&name, Class::Group, entries, entry_uuid_key))
        },
        into_mirror(reading),
        Box::new(move |lp, read| {
            let mark = next_mark(&position, held.as_ref(), newest.get(), seconds(SystemTime::now()));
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

fn newest_csn(entries: &[Entry]) -> Option<u64> {
    entries
        .iter()
        .filter_map(|entry| entry.get("entryCSN"))
        .flat_map(|attribute| &attribute.values)
        .filter_map(|csn| std::str::from_utf8(csn).ok().and_then(csn_time))
        .max()
}

fn csn_time(csn: &str) -> Option<u64> {
    let time = csn.split('#').next()?;
    u64::try_from(syntax::unix_time(time.as_bytes())?).ok()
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

fn encode_mark(mark: &Mark) -> Vec<u8> {
    let record = MarkRecord {
        server: &mark.server,
        since: mark.since,
    };
    truenas_xdr::to_bytes(&record).unwrap_or_default()
}

pub(super) fn position(server: &str, started: u64) -> Vec<u8> {
    encode_mark(&Mark {
        server: server.to_owned(),
        since: started,
    })
}

fn next_mark(position: &[u8], held: Option<&Mark>, newest: Option<u64>, now: u64) -> Vec<u8> {
    let Ok(started) = decode_mark(position) else {
        return Vec::new();
    };
    let since = match (newest, held) {
        (Some(newest), _) => {
            let began = newest.saturating_sub(now.saturating_sub(started.since));
            began.min(started.since).saturating_sub(SKEW)
        }
        (None, Some(held)) => held.since,
        (None, None) => return Vec::new(),
    };
    encode_mark(&Mark {
        server: started.server,
        since,
    })
}

pub(super) fn marked_server(mark: &[u8]) -> Option<String> {
    decode_mark(mark).ok().map(|mark| mark.server)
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
            certificate_keys(
                &accounts,
                "userCertificate",
                |_| Vec::new(),
                |entry| Some(dn_key(&entry.dn)),
            )
        } else {
            Default::default()
        };
        let users = users(domain, &accounts)?;
        let named = users
            .iter()
            .filter_map(|account| account.user.as_ref().map(|user| (&account.dn, &user.name)));
        let mapped = mappings(&keys, named);
        staging.add_accounts(&users, &[])?;
        staging.add_certificates(&mapped)
    })?;
    staging.index_users()?;
    let renamed = match &domain.kind {
        Kind::Ldap(settings) if follows_renames(domain) => Some(settings.map.group_member.clone()),
        _ => None,
    };
    each_batch(mirror, &domain.name, Class::Group, |mut entries| {
        if let Some(member) = &renamed {
            follow_renames(mirror, &domain.name, &mut entries, member)?;
        }
        staging.add_groups(&groups(domain, &entries)?, &[])
    })
}

fn users(domain: &Domain, accounts: &[Entry]) -> Result<Vec<Account>> {
    let Kind::Ldap(settings) = &domain.kind else {
        unreachable!("the domain was LDAP when its read began");
    };
    let map = &settings.map;
    let served = |id: u32| id >= settings.min_id;
    let own = |given: Option<String>| given.filter(|value| settings.unix_nss_info && !value.is_empty());
    let mut users = Vec::new();
    for account in accounts {
        let (Some(name), Some(uid), Some(gid)) = (
            entry_name(account, &map.user_name).filter(|name| !never_served(name)),
            number(account, &map.user_uid),
            number(account, &map.user_gid),
        ) else {
            continue;
        };
        if !served(uid) || !served(gid) {
            continue;
        }
        let aliases = aliases(account, &map.user_name, &name);
        let user = User {
            domain: domain.name.clone(),
            home: own(text(account, &map.user_home_directory))
                .unwrap_or_else(|| sss_home(&settings.homedir, &domain.name, &name)),
            shell: own(text(account, &map.user_shell)).unwrap_or_else(|| settings.shell.clone()),
            name,
            uid,
            gid,
            gecos: text(account, &map.user_gecos)
                .or_else(|| text(account, "cn"))
                .unwrap_or_default(),
            display_name: None,
            principal: None,
            identity: Identity::Ldap {
                entry_uuid: entry_uuid(domain, account)?,
            },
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
            .filter_map(|member| match settings.schema {
                LdapSchema::Rfc2307 => Some(member).filter(|name| !never_served(name)).map(Member::Name),
                LdapSchema::Rfc2307bis => Some(Member::Dn(dn_key(&member))),
            })
            .collect();
        let gid = number(entry, &map.group_gid).filter(|gid| *gid >= settings.min_id);
        let name = entry_name(entry, "cn");
        let aliases = name
            .as_deref()
            .map_or_else(Vec::new, |name| aliases(entry, "cn", name));
        let group = match (name.filter(|name| !never_served(name)), gid) {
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
            aliases,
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
    use super::{Mark, SKEW, changed, continues, csn, csn_time, decode_mark, next_mark, position};
    use super::{groups, users};
    use crate::config::Config;
    use crate::read::tests::entry_of;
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
            .map(|account| (account.dn.as_str(), account.name.as_str()))
            .collect();
        assert_eq!(names, [("uid=a,dc=x", "a")]);
    }

    /// RFC 4512 §2.3.1, under which an entry's RDN holds one of the entry's own values of each attribute that
    /// it names: of several names, the one in the RDN is the entry's, the first where the RDN names another
    /// attribute, and none where the RDN holds another value.
    #[test]
    fn of_several_names_the_one_in_the_rdn() {
        let text = "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n";
        let config = Config::parse(text).unwrap();
        let domain = &config.domains[0];
        let ids = [("uidNumber", &["2000"][..]), ("gidNumber", &["2000"][..])];
        let account = |dn: &str, names: &[&str]| entry_of(dn, &[[("uid", names)].as_slice(), &ids].concat());
        let accounts = [
            account("uid=jsmith,ou=people,dc=x", &["jdoe", "jsmith"]),
            account("UID=JRoe,ou=people,dc=x", &["jroe2", "jroe"]),
            account("cn=Ann Lee,ou=people,dc=x", &["alee", "ann"]),
            account("uid=gone,ou=people,dc=x", &["kept", "other"]),
        ];
        let found = users(domain, &accounts).unwrap();
        let names: Vec<(&str, &str)> = found
            .iter()
            .map(|account| (account.dn.as_str(), account.name.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("uid=jsmith,ou=people,dc=x", "jsmith"),
                ("uid=jroe,ou=people,dc=x", "jroe"),
                ("cn=ann lee,ou=people,dc=x", "alee"),
            ]
        );
        let staged = groups(
            domain,
            &[entry_of(
                "cn=admins,ou=groups,dc=x",
                &[("cn", &["staff", "admins"]), ("gidNumber", &["3000"])],
            )],
        )
        .unwrap();
        let named = staged[0].group.as_ref().map(|group| group.name.as_str());
        assert_eq!(named, Some("admins"));
    }

    /// RFC 4512 §2.3.1 and the readers in the crate doc: the values of a user's or a group's name other than
    /// the one in its RDN are its aliases.
    #[test]
    fn the_other_values_of_a_name_are_aliases() {
        let text = "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n";
        let config = Config::parse(text).unwrap();
        let domain = &config.domains[0];
        let account = entry_of(
            "uid=jsmith,ou=people,dc=x",
            &[
                ("uid", &["jdoe", "jsmith", "js"]),
                ("uidNumber", &["2000"]),
                ("gidNumber", &["2000"]),
            ],
        );
        let found = users(domain, &[account]).unwrap();
        assert_eq!(found[0].aliases, ["jdoe", "js"]);
        let staged = groups(
            domain,
            &[entry_of(
                "cn=admins,ou=groups,dc=x",
                &[("cn", &["staff", "admins"]), ("gidNumber", &["3000"])],
            )],
        )
        .unwrap();
        assert_eq!(staged[0].aliases, ["staff"]);
    }

    /// The readers in the crate doc: a user and a group named `root` are passed over, an alias of that name
    /// is dropped, and so is a member that a group of RFC 2307 gives by that name. A name is matched exactly.
    #[test]
    fn nothing_named_root_is_served() {
        let text = "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n\
                    schema = rfc2307\n";
        let config = Config::parse(text).unwrap();
        let domain = &config.domains[0];
        let ids = [("uidNumber", &["5000"][..]), ("gidNumber", &["5000"][..])];
        let account = |dn: &str, names: &[&str]| entry_of(dn, &[[("uid", names)].as_slice(), &ids].concat());
        let found = users(
            domain,
            &[
                account("uid=root,dc=x", &["root"]),
                account("uid=Root,dc=x", &["Root"]),
                account("uid=carol,dc=x", &["root", "carol", "cee"]),
            ],
        )
        .unwrap();
        let named: Vec<(&str, &[String])> = found
            .iter()
            .map(|account| (account.name.as_str(), &account.aliases[..]))
            .collect();
        let cee = ["cee".to_owned()];
        assert_eq!(named, [("Root", &[][..]), ("carol", &cee[..])]);
        let staged = groups(
            domain,
            &[
                entry_of(
                    "cn=root,dc=x",
                    &[
                        ("cn", &["root"]),
                        ("gidNumber", &["5000"]),
                        ("memberUid", &["carol"]),
                    ],
                ),
                entry_of(
                    "cn=ops,dc=x",
                    &[
                        ("cn", &["root", "ops"]),
                        ("gidNumber", &["5001"]),
                        ("memberUid", &["root", "carol", "Root"]),
                    ],
                ),
            ],
        )
        .unwrap();
        assert!(staged[0].group.is_none());
        assert_eq!(staged[0].members, [Member::Name("carol".to_owned())]);
        let named = staged[1].group.as_ref().map(|group| group.name.as_str());
        assert_eq!(named, Some("ops"));
        assert!(staged[1].aliases.is_empty(), "{:?}", staged[1].aliases);
        assert_eq!(
            staged[1].members,
            [Member::Name("carol".to_owned()), Member::Name("Root".to_owned())]
        );
    }

    /// `config::Ldap`: a user has the home and the shell of its domain, `/var/empty` and `/usr/sbin/nologin`
    /// unless set, and under `unix_nss_info` the directory's own where it gives one that is not empty, from
    /// the attributes that the domain names.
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
                    ("unixHome", &["/srv/alice"]),
                ],
            ),
            entry_of(
                "uid=bob,dc=x",
                &[
                    ("uid", &["bob"]),
                    ("uidNumber", &["2002"]),
                    ("gidNumber", &["2002"]),
                    ("loginShell", &[""]),
                ],
            ),
        ];
        let served = |settings: &str| {
            let text = format!(
                "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n\
                 {settings}"
            );
            let config = Config::parse(&text).unwrap();
            users(&config.domains[0], &accounts)
                .unwrap()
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
            ]
        );
        assert_eq!(
            served("homedir = /mnt/tank/people/%d/%u\nshell = /bin/sh\n"),
            [
                user("alice", "/mnt/tank/people/ldap.example/alice", "/bin/sh"),
                user("bob", "/mnt/tank/people/ldap.example/bob", "/bin/sh"),
            ]
        );
        assert_eq!(
            served("shell = /bin/sh\nunix_nss_info = yes\n"),
            [
                user("alice", "/home/alice", "/bin/bash"),
                user("bob", "/var/empty", "/bin/sh"),
            ]
        );
        assert_eq!(
            served("unix_nss_info = yes\nuser_home_directory = unixHome\n"),
            [
                user("alice", "/srv/alice", "/bin/bash"),
                user("bob", "/var/empty", "/usr/sbin/nologin"),
            ]
        );
    }

    /// RFC 4514 §3, which lets a reader take forms other than the ones it writes: an entry whose RDN a server
    /// wrote with an escape that its value does not need is named by its RDN's value of several names.
    #[test]
    fn an_rdn_as_a_server_escapes_it() {
        let text = "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n";
        let config = Config::parse(text).unwrap();
        let ids = [("uidNumber", &["2000"][..]), ("gidNumber", &["2000"][..])];
        let account = entry_of(
            r"uid=who\?,ou=people,dc=x",
            &[[("uid", &["first", "who?"][..])].as_slice(), &ids].concat(),
        );
        let found = users(&config.domains[0], &[account]).unwrap();
        let names: Vec<&str> = found.iter().map(|account| account.name.as_str()).collect();
        assert_eq!(names, ["who?"]);
    }

    /// `config::LdapSchema`: a member is a user's name under RFC 2307 and a DN under RFC 2307bis, which is
    /// lowered as the staging keys DNs.
    #[test]
    fn the_members_of_each_schema() {
        for (schema, attribute, value, member) in [
            (
                "rfc2307bis",
                "member",
                "uid=A,dc=x",
                Member::Dn("uid=a,dc=x".to_owned()),
            ),
            ("rfc2307", "memberUid", "a", Member::Name("a".to_owned())),
        ] {
            let text = format!(
                "[cache]\npath = /c\n[domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n\
                 schema = {schema}\n"
            );
            let config = Config::parse(&text).unwrap();
            let mut group = entry("cn=g,dc=x", &[("cn", "g"), ("gidNumber", "2000")]);
            group.attributes.push(Attribute {
                name: attribute.to_owned(),
                values: vec![value.as_bytes().to_vec()],
            });
            let staged = groups(&config.domains[0], &[group]).unwrap();
            assert_eq!(staged[0].members, [member], "{schema}");
        }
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
            assert_eq!(
                csn_time(&format!("{time}.000000Z#000000#000#000000")),
                Some(seconds),
                "{time}"
            );
        }
        assert_eq!(
            csn_time("20240229123456.123456Z#000001#001#000000"),
            Some(1_709_210_096)
        );
        for refused in [
            "2024022912345",
            "20241301000000.000000Z",
            "2024-02-29 12:34:56",
            "",
        ] {
            assert_eq!(csn_time(refused), None, "{refused}");
        }
    }

    /// The `ldap_mark` record in the crate doc: the next read asks from ten minutes before the last read
    /// began by the server's clock, which the newest `entryCSN` that it saw, less the time that it took,
    /// tells, or by the cache's clock where that is earlier.
    #[test]
    fn a_mark_follows_the_servers_clock() {
        let server = "ldap://ldap1.ldap.example";
        let started = position(server, 1_000_000);
        let since = |held: Option<u64>, newest: Option<u64>| {
            let held = held.map(|since| Mark {
                server: server.to_owned(),
                since,
            });
            let mark = next_mark(&started, held.as_ref(), newest, 1_000_030);
            (!mark.is_empty()).then(|| decode_mark(&mark).unwrap())
        };
        let at = |since: u64| {
            Some(Mark {
                server: server.to_owned(),
                since,
            })
        };
        assert_eq!(since(None, Some(999_030)), at(998_400));
        assert_eq!(since(None, Some(1_001_030)), at(999_400));
        assert_eq!(since(Some(500_000), Some(999_030)), at(998_400));
        assert_eq!(since(Some(500_000), None), at(500_000));
        assert_eq!(since(None, None), None);
    }

    #[test]
    fn marks_and_what_a_read_of_changes_asks_for() {
        let mark = position("ldap://ldap1.ldap.example", 1_000_000);
        let decoded = decode_mark(&mark).unwrap();
        assert_eq!(decoded.since, 1_000_000);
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
