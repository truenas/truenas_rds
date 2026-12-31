// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::{File, TryLockError};
use std::iter;
use std::path::Path;
use std::sync::Arc;

use openssl::sha::sha256;
use serde::{Deserialize, Serialize};
use truenas_mdb::{Db, Env, EnvOptions, MdbCode, ReadTxn};
use truenas_rds_common::sid::Sid;
use truenas_xdr::{Bounded, FixedOpaque, Strictness, VarOpaqueCow, VarOpaqueRef, XdrUnion};

use crate::build::PassedOver;
use crate::certificate::{self, Mapped, Mapping};
use crate::certmap::{self, Chosen, Found, Rules};
use crate::error::{Error, Result};
use crate::gid_sets::{self, GidSets};
use crate::map::fold;
use crate::mirror::{Mirror, State, resume};
use crate::model::{Group, Identity, User, Uuid};

const VERSION: u32 = 1;

fn version_record() -> [u8; 16] {
    let (major, minor, update) = char::UNICODE_VERSION;
    let parts = [VERSION, u32::from(major), u32::from(minor), u32::from(update)];
    let mut record = [0; 16];
    for (bytes, part) in record.as_chunks_mut::<4>().0.iter_mut().zip(parts) {
        *bytes = part.to_be_bytes();
    }
    record
}

const LMDB_KEY_MAX: usize = 511;

const RUN_PREFIX: usize = 5;

const KEY_MAX: usize = LMDB_KEY_MAX - RUN_PREFIX;

const DIGEST_LEN: usize = 32;

const STEM: usize = KEY_MAX - 1 - DIGEST_LEN;

const FOLDED_LEN: usize = 2 * DIGEST_LEN;

const DS_AD: u32 = 1;
const DS_IPA: u32 = 2;
const DS_LDAP: u32 = 3;

const SID_LEN: usize = 68;

const USERS: &str = "users";
const UIDS: &str = "uids";
const USER_SIDS: &str = "user_sids";
const USER_UUIDS: &str = "user_uuids";
const GROUPS: &str = "groups";
const GIDS: &str = "gids";
const GROUP_SIDS: &str = "group_sids";
const GROUP_UUIDS: &str = "group_uuids";
const USER_HISTORY: &str = "user_history";
const GROUP_HISTORY: &str = "group_history";
const UNSERVED: &str = "unserved_sids";
const USERS_FOLDED: &str = "users_folded";
const GROUPS_FOLDED: &str = "groups_folded";
const CERTIFICATES: &str = "certificates";
const MEMBERSHIPS: &str = "memberships";
const GID_SETS: &str = "gid_sets";
const META: &str = "meta";
const META_VERSION: &[u8] = b"version";
const META_GENERATION: &[u8] = b"generation";
const META_DOMAINS: &[u8] = b"domains";
const META_CAS: &[u8] = b"cas\0";
const META_CERTMAP: &[u8] = b"certmap\0";
const STAGE_USERS: &str = "stage.users";
const STAGE_GROUPS: &str = "stage.groups";
const STAGE_NODES: &str = "stage.nodes";
const STAGE_MEMBERS: &str = "stage.members";
const STAGE_RUNS: &str = "stage.runs";
const STAGE_DOMAIN_RUNS: &str = "stage.domain_runs";
const STAGE_PRIMARIES: &str = "stage.primaries";
const STAGE_LINKS: &str = "stage.links";

const LOCK: &str = "build.lock";

const FLATTEN_BATCH: usize = 1000;

const RUN_BYTES: usize = 8 << 20;

const MEMBER_BYTES: usize = 32 << 20;

fn options() -> EnvOptions {
    EnvOptions {
        map_size: 8 << 30,
        max_dbs: 48,
        ..EnvOptions::default()
    }
}

/// How a lookup by name matches case. An entry named exactly as asked is the answer under each.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Case {
    /// As the daemon of the entry's domain matches. In an Active Directory domain, winbindd matches a name
    /// whatever its case. In a FreeIPA or generic LDAP domain, sssd matches it exactly, as its default
    /// `case_sensitive` has it for those providers.
    #[default]
    Daemon,
    /// Exactly.
    Sensitive,
    /// Whatever its case, in every domain.
    Insensitive,
}

/// How a lookup by name found its entry, in the form of the name that found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameMatch {
    /// The entry's name or one of its aliases is the name asked for.
    Exact,
    /// The entry's name differs from the name asked for in ASCII case alone.
    AsciiCase,
    /// The entry was found through the fold, by a name that differs from its own beyond ASCII case or by an
    /// alias. A DC may hold two names that fold alike as two accounts, so such a match of an Active
    /// Directory entry is answered only once a DC of its domain resolves the name asked for to the entry's
    /// SID.
    Folded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Naming {
    pub(crate) domain: String,
    pub(crate) kind: NamingKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NamingKind {
    Ad {
        netbios: String,
        realm: String,
        bare: bool,
    },
    Ipa,
    Ldap,
}

#[derive(XdrUnion)]
#[repr(i32)]
enum NamingRecord<'a> {
    Ad {
        netbios: &'a str,
        realm: &'a str,
        bare: bool,
    } = 1,
    Ipa = 2,
    Ldap = 3,
}

#[derive(Serialize, Deserialize)]
struct DomainRecord<'a> {
    domain: &'a str,
    #[serde(borrow)]
    naming: NamingRecord<'a>,
}

#[derive(XdrUnion)]
#[repr(i32)]
enum IdentityRecord<'a> {
    Ad {
        object_sid: Bounded<VarOpaqueCow<'a>, SID_LEN>,
        object_guid: FixedOpaque<16>,
        sid_history: Vec<Bounded<VarOpaqueCow<'a>, SID_LEN>>,
    } = 1,
    Ipa {
        unique_id: Option<&'a str>,
        nt_sid: Option<Bounded<VarOpaqueCow<'a>, SID_LEN>>,
    } = 2,
    Ldap {
        entry_uuid: Option<FixedOpaque<16>>,
    } = 3,
}

#[derive(Serialize, Deserialize)]
struct UserRecord<'a> {
    domain: &'a str,
    name: &'a str,
    uid: u32,
    gid: u32,
    gecos: &'a str,
    home: &'a str,
    shell: &'a str,
    #[serde(borrow)]
    display_name: Option<&'a str>,
    #[serde(borrow)]
    principal: Option<&'a str>,
    #[serde(borrow)]
    identity: IdentityRecord<'a>,
}

#[derive(Serialize, Deserialize)]
struct GroupRecord<'a> {
    domain: &'a str,
    name: &'a str,
    gid: u32,
    #[serde(borrow)]
    members: Vec<&'a str>,
    #[serde(borrow)]
    identity: IdentityRecord<'a>,
}

struct Generation {
    users: Db,
    uids: Db,
    user_sids: Db,
    user_uuids: Db,
    groups: Db,
    gids: Db,
    group_sids: Db,
    group_uuids: Db,
    users_folded: Db,
    groups_folded: Db,
    certificates: Db,
    user_history: Db,
    group_history: Db,
    unserved: Db,
    memberships: Db,
    gid_sets: Db,
}

impl Generation {
    fn open(env: &Env, generation: u32, create: bool) -> truenas_mdb::Result<Generation> {
        let db = |name: &str| {
            let name = format!("{name}.{generation}");
            if create {
                Db::create(env, &name)
            } else {
                Db::open(env, &name)
            }
        };
        Ok(Generation {
            users: db(USERS)?,
            uids: db(UIDS)?,
            user_sids: db(USER_SIDS)?,
            user_uuids: db(USER_UUIDS)?,
            groups: db(GROUPS)?,
            gids: db(GIDS)?,
            group_sids: db(GROUP_SIDS)?,
            group_uuids: db(GROUP_UUIDS)?,
            users_folded: db(USERS_FOLDED)?,
            groups_folded: db(GROUPS_FOLDED)?,
            certificates: db(CERTIFICATES)?,
            user_history: db(USER_HISTORY)?,
            group_history: db(GROUP_HISTORY)?,
            unserved: db(UNSERVED)?,
            memberships: db(MEMBERSHIPS)?,
            gid_sets: db(GID_SETS)?,
        })
    }

    fn all(&self) -> [&Db; 16] {
        [
            &self.users,
            &self.uids,
            &self.user_sids,
            &self.user_uuids,
            &self.groups,
            &self.gids,
            &self.group_sids,
            &self.group_uuids,
            &self.users_folded,
            &self.groups_folded,
            &self.certificates,
            &self.user_history,
            &self.group_history,
            &self.unserved,
            &self.memberships,
            &self.gid_sets,
        ]
    }
}

struct Stage {
    users: Db,
    groups: Db,
    nodes: Db,
    members: Db,
    runs: Db,
    domain_runs: Db,
    primaries: Db,
    links: Db,
}

impl Stage {
    fn all(&self) -> [&Db; 8] {
        [
            &self.users,
            &self.groups,
            &self.nodes,
            &self.members,
            &self.runs,
            &self.domain_runs,
            &self.primaries,
            &self.links,
        ]
    }

    fn domain(&self) -> [&Db; 6] {
        [
            &self.users,
            &self.groups,
            &self.nodes,
            &self.members,
            &self.domain_runs,
            &self.primaries,
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Index {
    Users,
    Uids,
    UserSids,
    UserUuids,
    UsersFolded,
    Groups,
    Gids,
    GroupSids,
    GroupUuids,
    GroupsFolded,
    UserDns,
    GroupDns,
    Primaries,
    Certificates,
    UserHistory,
    GroupHistory,
    Unserved,
    UserAliases,
    GroupAliases,
}

impl Index {
    fn shared(self) -> &'static str {
        match self {
            Index::Users | Index::UsersFolded | Index::Groups | Index::GroupsFolded => "name",
            Index::Uids => "uid",
            Index::Gids => "gid",
            Index::UserSids
            | Index::GroupSids
            | Index::UserHistory
            | Index::GroupHistory
            | Index::Unserved => "SID",
            Index::UserUuids | Index::GroupUuids => "UUID",
            Index::UserDns | Index::GroupDns | Index::Primaries => "DN",
            Index::Certificates => "certificate",
            Index::UserAliases | Index::GroupAliases => "alias",
        }
    }

    fn of_domain(self) -> bool {
        matches!(self, Index::UserDns | Index::GroupDns | Index::Primaries)
    }

    fn of_groups(self) -> bool {
        matches!(
            self,
            Index::Groups
                | Index::Gids
                | Index::GroupSids
                | Index::GroupUuids
                | Index::GroupsFolded
                | Index::GroupHistory
                | Index::GroupAliases
        )
    }

    fn keeps_first(self) -> bool {
        matches!(
            self,
            Index::UserDns
                | Index::GroupDns
                | Index::Primaries
                | Index::Certificates
                | Index::Unserved
                | Index::UserAliases
                | Index::GroupAliases
        )
    }

    fn named<'a>(self, key: &'a [u8], value: &'a [u8]) -> &'a [u8] {
        match self {
            Index::Users | Index::Groups => key,
            Index::UsersFolded | Index::GroupsFolded => value.get(size_of::<u32>()..).unwrap_or_default(),
            _ => value,
        }
    }
}

struct Record {
    index: Index,
    key: Vec<u8>,
    value: Vec<u8>,
    of: usize,
}

#[derive(Default)]
struct Batch {
    records: Vec<Record>,
}

impl Batch {
    fn add(&mut self, of: usize, index: Index, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        self.records.push(Record {
            index,
            key: key.into(),
            value: value.into(),
            of,
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Member {
    Dn(String),
    Name(String),
}

#[derive(Serialize, Deserialize)]
struct MembersRecord<'a> {
    #[serde(borrow)]
    names: Vec<VarOpaqueRef<'a>>,
    #[serde(borrow)]
    others: Vec<VarOpaqueRef<'a>>,
}

#[derive(Serialize, Deserialize)]
struct AliasRecord<'a> {
    #[serde(borrow)]
    held: VarOpaqueRef<'a>,
    alias: &'a str,
}

#[derive(Clone, Debug)]
pub(crate) struct Account {
    pub dn: String,
    pub name: String,
    pub user: Option<User>,
    pub member: bool,
    pub primary: Option<u32>,
    pub aliases: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct Staged {
    pub dn: String,
    pub group: Option<Group>,
    pub members: Vec<Member>,
    pub primaries_of: Option<u32>,
    pub aliases: Vec<String>,
}

/// The CAs that a domain trusts for logon and its certificate mapping rules, as its read kept them.
pub(crate) struct Trusted {
    pub(crate) domain: String,
    pub(crate) cas: Vec<Vec<u8>>,
    pub(crate) rules: Vec<u8>,
}

pub(crate) struct Staging {
    env: Env,
    meta: Db,
    generation: Generation,
    building: u32,
    stage: Stage,
    runs: [Vec<u32>; 19],
    run: u32,
    node: u32,
    users: usize,
    groups: usize,
    chunk: usize,
    flatten: usize,
    held: usize,
    mirror: Mirror,
    changed: usize,
    domain_sids: Vec<(Sid, String)>,
    passed_over: Vec<PassedOver>,
    unmirrored: Vec<(Arc<str>, PassedOver)>,
    sharing: Sharing,
    _lock: File,
}

#[derive(Default)]
struct Sharing {
    users: HashSet<Vec<u8>>,
    groups: HashSet<Vec<u8>>,
    reported: HashSet<(String, bool, String)>,
    passed_over: Vec<(String, PassedOver)>,
}

impl Sharing {
    fn of(&self, group: bool) -> &HashSet<Vec<u8>> {
        if group { &self.groups } else { &self.users }
    }

    fn of_mut(&mut self, group: bool) -> &mut HashSet<Vec<u8>> {
        if group { &mut self.groups } else { &mut self.users }
    }

    fn pass_over(
        &mut self,
        group: bool,
        key: &[u8],
        entry: Option<(String, String)>,
        reason: String,
    ) -> bool {
        let fresh = self.of_mut(group).insert(key.to_vec());
        if let Some((domain, name)) = entry
            && self.reported.insert((domain.clone(), group, name.clone()))
        {
            self.passed_over
                .push((domain, PassedOver { entry: name, reason }));
        }
        fresh
    }
}

impl std::fmt::Debug for Staging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Staging")
            .field("path", &self.env.path())
            .finish_non_exhaustive()
    }
}

impl Staging {
    pub(crate) fn begin(path: &Path) -> Result<Staging> {
        let env = Env::open_with(path, &options())?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path.join(LOCK))
            .map_err(Error::Lock)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::Building(path.to_owned())),
            Err(TryLockError::Error(err)) => return Err(Error::Lock(err)),
        }
        let meta = Db::create(&env, META)?;
        let (version, live) = env.read(|txn| {
            let version = txn.get(&meta, META_VERSION)?.map(<[u8]>::to_vec);
            let live = txn.get(&meta, META_GENERATION)?.map(<[u8]>::to_vec);
            Ok((version, live))
        })?;
        let current = version.as_deref() == Some(&version_record()[..]);
        if version.is_some() && !current {
            clear_all(&env)?;
        }
        let building = match live.as_deref() {
            Some(bytes) if current => match truenas_xdr::from_bytes_with::<u32>(bytes, Strictness::Strict)? {
                0 => 1,
                _ => 0,
            },
            _ => 0,
        };
        let generation = Generation::open(&env, building, true)?;
        let mirror = Mirror::open(&env)?;
        let stage = Stage {
            users: Db::create(&env, STAGE_USERS)?,
            groups: Db::create(&env, STAGE_GROUPS)?,
            nodes: Db::create(&env, STAGE_NODES)?,
            members: Db::create(&env, STAGE_MEMBERS)?,
            runs: Db::create(&env, STAGE_RUNS)?,
            domain_runs: Db::create(&env, STAGE_DOMAIN_RUNS)?,
            primaries: Db::create(&env, STAGE_PRIMARIES)?,
            links: Db::create(&env, STAGE_LINKS)?,
        };
        Ok(Staging {
            env,
            meta,
            generation,
            building,
            stage,
            runs: Default::default(),
            run: 0,
            node: 0,
            users: 0,
            groups: 0,
            chunk: RUN_BYTES,
            flatten: FLATTEN_BATCH,
            held: MEMBER_BYTES,
            mirror,
            changed: 0,
            domain_sids: Vec::new(),
            passed_over: Vec::new(),
            unmirrored: Vec::new(),
            sharing: Sharing::default(),
            _lock: lock,
        })
    }

    pub(crate) fn prepare(&mut self) -> Result<()> {
        self.env.write(|txn| {
            for db in self.generation.all().into_iter().chain(self.stage.all()) {
                txn.clear(db)?;
            }
            Ok(())
        })?;
        self.domain_sids.clear();
        Ok(())
    }

    pub(crate) fn claim_domain_sid(&mut self, domain: &str, sid: &Sid) -> Result<()> {
        if let Some((_, other)) = self.domain_sids.iter().find(|(held, _)| held == sid) {
            return Err(Error::Mapping {
                domain: domain.to_owned(),
                entry: "the naming context".to_owned(),
                reason: format!("its SID {sid} is the SID of {other} too"),
            });
        }
        self.domain_sids.push((sid.clone(), domain.to_owned()));
        Ok(())
    }

    pub(crate) fn add_changed(&mut self, changed: usize) {
        self.changed += changed;
    }

    pub(crate) fn take_changed(&mut self) -> usize {
        std::mem::take(&mut self.changed)
    }

    pub(crate) fn mirror(&self) -> &Mirror {
        &self.mirror
    }

    pub(crate) fn take_passed_over(&mut self) -> Vec<PassedOver> {
        std::mem::take(&mut self.passed_over)
    }

    pub(crate) fn take_shared(&mut self) -> Vec<(String, PassedOver)> {
        std::mem::take(&mut self.sharing.passed_over)
    }

    pub(crate) fn add_unmirrored(&mut self, passed_over: Vec<(Arc<str>, PassedOver)>) {
        self.unmirrored.extend(passed_over);
    }

    pub(crate) fn unmirrored(&self, domain: &str) -> Vec<PassedOver> {
        self.unmirrored
            .iter()
            .filter(|(of, _)| **of == *domain)
            .map(|(_, passed)| passed.clone())
            .collect()
    }

    pub(crate) fn take_unmirrored(&mut self) -> Vec<(Arc<str>, PassedOver)> {
        std::mem::take(&mut self.unmirrored)
    }

    #[cfg(test)]
    pub(crate) fn add_users(&mut self, users: &[(String, User)], unserved: &[Sid]) -> Result<()> {
        let accounts: Vec<Account> = users
            .iter()
            .map(|(dn, user)| Account {
                dn: dn.clone(),
                name: user.name.clone(),
                user: Some(user.clone()),
                member: true,
                primary: None,
                aliases: Vec::new(),
            })
            .collect();
        self.add_accounts(&accounts, unserved)
    }

    pub(crate) fn add_accounts(&mut self, accounts: &[Account], unserved: &[Sid]) -> Result<()> {
        let mut batch = Batch::default();
        let mut served = 0;
        for (of, account) in accounts.iter().enumerate() {
            let texts = account.user.iter().flat_map(user_texts);
            if let Some(field) = nul([("name", account.name.as_str())].into_iter().chain(texts)) {
                self.passed_over.push(PassedOver {
                    entry: account.name.clone(),
                    reason: format!("its {field} holds a NUL"),
                });
                continue;
            }
            if account.member {
                batch.add(
                    of,
                    Index::UserDns,
                    key_of(account.dn.as_bytes()),
                    account.name.as_bytes(),
                );
            }
            if let Some(rid) = account.primary {
                let rid = rid.to_be_bytes();
                let key = [
                    &rid[..],
                    &key_within(account.name.as_bytes(), KEY_MAX - rid.len()),
                ]
                .concat();
                batch.add(of, Index::Primaries, key, account.name.as_bytes());
            }
            let Some(user) = &account.user else {
                continue;
            };
            served += 1;
            let key = name_key(&user.name).into_owned();
            batch.add(of, Index::Users, key.clone(), encode_user(user)?);
            batch.add(of, Index::Uids, user.uid.to_be_bytes(), key.clone());
            if let Some(sid) = user.identity.sid() {
                batch.add(of, Index::UserSids, sid.to_bytes(), key.clone());
            }
            for sid in user.identity.history() {
                batch.add(of, Index::UserHistory, sid.to_bytes(), key.clone());
            }
            if let Some(uuid) = user.identity.uuid() {
                batch.add(of, Index::UserUuids, *uuid.as_bytes(), key.clone());
            }
            batch.add(
                of,
                Index::UsersFolded,
                folded_key(&user.name),
                folded_value(&user.name, &user.identity),
            );
            let held = folded_value(&user.name, &user.identity);
            for alias in &account.aliases {
                if let Some((key, record)) = self.alias(&user.name, &key, &held, alias)? {
                    batch.add(of, Index::UserAliases, key, record);
                }
            }
        }
        for sid in unserved {
            batch.add(0, Index::Unserved, sid.to_bytes(), Vec::new());
        }
        let named = |of: usize| match &accounts[of].user {
            Some(user) => (user.domain.clone(), user.name.clone()),
            None => (String::new(), accounts[of].name.clone()),
        };
        self.add_runs(batch, &named)?;
        self.users += served;
        Ok(())
    }

    fn alias(
        &mut self,
        name: &str,
        key: &[u8],
        held: &[u8],
        alias: &str,
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        if alias.is_empty() || alias == name {
            return Ok(None);
        }
        if alias.contains('\0') {
            self.passed_over.push(PassedOver {
                entry: name.to_owned(),
                reason: format!("its alias {alias:?} holds a NUL"),
            });
            return Ok(None);
        }
        let record = truenas_xdr::to_bytes(&AliasRecord {
            held: VarOpaqueRef(held),
            alias,
        })?;
        Ok(Some(([&folded_key(alias)[..], &sha256(key)].concat(), record)))
    }

    pub(crate) fn index_users(&mut self) -> Result<()> {
        for (index, into) in [
            (Index::UserDns, &self.stage.users),
            (Index::Primaries, &self.stage.primaries),
        ] {
            let runs = std::mem::take(&mut self.runs[index as usize]);
            merge(
                &self.env,
                &self.stage.domain_runs,
                index,
                &runs,
                into,
                None,
                self.chunk,
            )?;
        }
        Ok(())
    }

    pub(crate) fn add_groups(&mut self, groups: &[Staged], unserved: &[Sid]) -> Result<()> {
        let first = self.node;
        let next = u32::try_from(groups.len())
            .ok()
            .and_then(|count| first.checked_add(count))
            .ok_or(Error::Record("more groups than a domain's nodes number"))?;
        let mut batch = Batch::default();
        let mut records = Vec::new();
        for (of, (at, staged)) in (first..).zip(groups).enumerate() {
            let node = at.to_be_bytes();
            batch.add(of, Index::GroupDns, key_of(staged.dn.as_bytes()), node);
            let entry = staged.group.as_ref().map_or(&staged.dn, |group| &group.name);
            for member in &staged.members {
                if let Member::Name(name) = member
                    && name.contains('\0')
                {
                    self.passed_over.push(PassedOver {
                        entry: entry.clone(),
                        reason: format!("its member {name:?} holds a NUL"),
                    });
                }
            }
            let Some(group) = &staged.group else {
                continue;
            };
            if let Some(field) = nul(group_texts(group)) {
                self.passed_over.push(PassedOver {
                    entry: group.name.clone(),
                    reason: format!("its {field} holds a NUL"),
                });
                continue;
            }
            let key = name_key(&group.name).into_owned();
            records.push((node, encode_group(group)?));
            batch.add(of, Index::Gids, group.gid.to_be_bytes(), key.clone());
            if let Some(sid) = group.identity.sid() {
                batch.add(of, Index::GroupSids, sid.to_bytes(), key.clone());
            }
            for sid in group.identity.history() {
                batch.add(of, Index::GroupHistory, sid.to_bytes(), key.clone());
            }
            if let Some(uuid) = group.identity.uuid() {
                batch.add(of, Index::GroupUuids, *uuid.as_bytes(), key.clone());
            }
            batch.add(
                of,
                Index::GroupsFolded,
                folded_key(&group.name),
                folded_value(&group.name, &group.identity),
            );
            let held = folded_value(&group.name, &group.identity);
            for alias in &staged.aliases {
                if let Some((key, record)) = self.alias(&group.name, &key, &held, alias)? {
                    batch.add(of, Index::GroupAliases, key, record);
                }
            }
        }
        let stage = &self.stage;
        self.env.write(|txn| {
            for (at, staged) in (first..).zip(groups) {
                let members = {
                    let mut names = Vec::new();
                    let mut others = Vec::new();
                    for member in &staged.members {
                        match member {
                            Member::Dn(text) | Member::Name(text) if text.is_empty() => {}
                            Member::Name(name) if name.contains('\0') => {}
                            Member::Name(name) => names.push(VarOpaqueRef(name.as_bytes())),
                            Member::Dn(dn) => match txn.get(&stage.users, key_of(dn.as_bytes()))? {
                                Some(name) => names.push(VarOpaqueRef(name)),
                                None => others.push(VarOpaqueRef(dn.as_bytes())),
                            },
                        }
                    }
                    if let Some(rid) = staged.primaries_of {
                        let prefix = rid.to_be_bytes();
                        let mut cursor = txn.cursor(&stage.primaries)?;
                        let mut at = cursor.seek(prefix)?;
                        while let Some((key, name)) = at {
                            if !key.starts_with(&prefix) {
                                break;
                            }
                            names.push(VarOpaqueRef(name));
                            at = cursor.next()?;
                        }
                    }
                    truenas_xdr::to_bytes(&MembersRecord { names, others })
                };
                match members {
                    Ok(members) => txn.put_append(&stage.members, at.to_be_bytes(), members)?,
                    Err(err) => return Ok(Err(Error::from(err))),
                }
            }
            for (node, record) in &records {
                txn.put_append(&stage.nodes, node, record)?;
            }
            Ok(Ok(()))
        })??;
        for sid in unserved {
            batch.add(0, Index::Unserved, sid.to_bytes(), Vec::new());
        }
        let named = |of: usize| match &groups[of].group {
            Some(group) => (group.domain.clone(), group.name.clone()),
            None => (String::new(), groups[of].dn.clone()),
        };
        self.add_runs(batch, &named)?;
        self.node = next;
        self.groups += records.len();
        Ok(())
    }

    pub(crate) fn end_domain(&mut self) -> Result<(usize, usize)> {
        let runs = std::mem::take(&mut self.runs[Index::GroupDns as usize]);
        merge(
            &self.env,
            &self.stage.domain_runs,
            Index::GroupDns,
            &runs,
            &self.stage.groups,
            None,
            self.chunk,
        )?;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let stage = &self.stage;
            let batch = self.env.read(|txn| {
                let mut cursor = txn.cursor(&stage.nodes)?;
                let mut at = resume(&mut cursor, &[], after.as_deref())?;
                let mut batch = Batch::default();
                let mut named = Vec::new();
                let mut last = None;
                let mut weight = 0;
                while let Some((node, record)) = at {
                    if batch.records.len() == self.flatten || weight >= self.chunk {
                        break;
                    }
                    let written = match with_members(txn, stage, node, record) {
                        Ok(written) => written,
                        Err(err) => return Ok(Err(err)),
                    };
                    weight += written.key.len() + written.record.len();
                    batch.add(named.len(), Index::Groups, written.key, written.record);
                    named.push(written.named);
                    last = Some(node.to_vec());
                    at = cursor.next()?;
                }
                Ok(Ok((batch, named, last)))
            })??;
            let (batch, named, last) = batch;
            let Some(last) = last else {
                break;
            };
            after = Some(last);
            self.add_runs(batch, &|of| named[of].clone())?;
        }
        self.env.write(|txn| {
            for db in self.stage.domain() {
                txn.clear(db)?;
            }
            Ok(())
        })?;
        self.node = 0;
        let counts = (self.users, self.groups);
        (self.users, self.groups) = (0, 0);
        Ok(counts)
    }

    pub(crate) fn finish(&mut self) -> Result<()> {
        let clashes = self.merge_generation()?;
        if self.share(&clashes)? {
            self.env.write(|txn| {
                for db in self.generation.all() {
                    txn.clear(db)?;
                }
                Ok(())
            })?;
            self.merge_generation()?;
        }
        self.index_members()?;
        self.merge_aliases(Index::UserAliases, Index::UsersFolded)?;
        self.merge_aliases(Index::GroupAliases, Index::GroupsFolded)?;
        self.env.write(|txn| {
            txn.clear(&self.stage.runs)?;
            txn.clear(&self.stage.links)
        })?;
        for runs in &mut self.runs {
            runs.clear();
        }
        Ok(())
    }

    fn merge_generation(&self) -> Result<Vec<Clash>> {
        let db = &self.generation;
        let order = [
            (Index::Users, &db.users),
            (Index::Uids, &db.uids),
            (Index::UserSids, &db.user_sids),
            (Index::UserUuids, &db.user_uuids),
            (Index::UsersFolded, &db.users_folded),
            (Index::Groups, &db.groups),
            (Index::Gids, &db.gids),
            (Index::GroupSids, &db.group_sids),
            (Index::GroupUuids, &db.group_uuids),
            (Index::GroupsFolded, &db.groups_folded),
            (Index::Certificates, &db.certificates),
            (Index::UserHistory, &db.user_history),
            (Index::GroupHistory, &db.group_history),
            (Index::Unserved, &db.unserved),
        ];
        let mut clashes = Vec::new();
        for (index, into) in order {
            let sieve = Sieve {
                index,
                sharing: &self.sharing,
            };
            let runs = &self.runs[index as usize];
            clashes.extend(merge(
                &self.env,
                &self.stage.runs,
                index,
                runs,
                into,
                Some(&sieve),
                self.chunk,
            )?);
        }
        Ok(clashes)
    }

    fn index_members(&self) -> Result<()> {
        let mut sets = GidSets::new(self.held);
        let mut after = None;
        loop {
            after = self.add_members(&mut sets, after.as_deref())?;
            self.stage_links(&mut sets)?;
            if after.is_some() {
                continue;
            }
            self.write_sets(&mut sets)?;
            if !sets.next_range() {
                return Ok(());
            }
        }
    }

    fn add_members(&self, sets: &mut GidSets, after: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        self.env.read(|txn| {
            let mut cursor = txn.cursor(&self.generation.groups)?;
            let mut at = resume(&mut cursor, &[], after)?;
            while let Some((key, record)) = at {
                let added = truenas_xdr::from_bytes_with::<GroupRecord<'_>>(record, Strictness::Strict)
                    .map_err(Error::from)
                    .and_then(|group| {
                        let members = group.members.iter().filter(|name| !name.is_empty());
                        sets.add(group.gid, members.map(|name| name_key(name)))
                    });
                if let Err(err) = added {
                    return Ok(Err(err));
                }
                if sets.links_full() {
                    return Ok(Ok(Some(key.to_vec())));
                }
                at = cursor.next()?;
            }
            Ok(Ok(None))
        })?
    }

    fn stage_links(&self, sets: &mut GidSets) -> Result<()> {
        let (first, links) = sets.take_parts();
        self.env.write(|txn| {
            for (at, part) in (first as u32..).zip(links.chunks(gid_sets::PART)) {
                let links = part.as_flattened().as_flattened();
                txn.put_append(&self.stage.links, at.to_be_bytes(), links)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn write_sets(&self, sets: &mut GidSets) -> Result<()> {
        let members = sets.take_members();
        let mut numbers: Vec<u32> = members.iter().map(|(_, set)| *set).collect();
        numbers.sort_unstable();
        numbers.dedup();
        let mut left = &numbers[..];
        while !left.is_empty() {
            let records = self.env.read(|txn| {
                let mut parts = Vec::new();
                let mut cursor = txn.cursor(&self.stage.links)?;
                let mut at = cursor.first()?;
                while let Some((_, part)) = at {
                    parts.push(part.as_chunks().0.as_chunks().0);
                    at = cursor.next()?;
                }
                let mut records = Vec::new();
                let mut weight = 0;
                for set in left {
                    let gids = gid_sets::gids(&parts, *set);
                    let record = match gids.and_then(|gids| Ok(truenas_xdr::to_bytes(&gids)?)) {
                        Ok(record) => record,
                        Err(err) => return Ok(Err(err)),
                    };
                    weight += record.len();
                    records.push(record);
                    if weight > sets.batch() {
                        break;
                    }
                }
                Ok(Ok(records))
            })??;
            let (written, later) = left.split_at(records.len());
            self.env.write(|txn| {
                for (set, record) in written.iter().zip(&records) {
                    txn.put_append(&self.generation.gid_sets, set.to_be_bytes(), record)?;
                }
                Ok(())
            })?;
            left = later;
        }
        for members in members.chunks(sets.batch() / gid_sets::ENTRY + 1) {
            self.env.write(|txn| {
                for (member, set) in members {
                    txn.put_append(&self.generation.memberships, member, set.to_be_bytes())?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn merge_aliases(&mut self, aliases: Index, names: Index) -> Result<()> {
        if self.runs[aliases as usize].is_empty() {
            return Ok(());
        }
        let group = aliases.of_groups();
        let (folded, served) = if group {
            (&self.generation.groups_folded, &self.generation.groups)
        } else {
            (&self.generation.users_folded, &self.generation.users)
        };
        let sources: Vec<(Index, u32)> = [aliases, names]
            .into_iter()
            .flat_map(|index| self.runs[index as usize].iter().map(move |run| (index, *run)))
            .collect();
        let passed = self.sharing.of(group);
        let mut taken: Vec<Option<Vec<u8>>> = vec![None; sources.len()];
        let mut reported = Vec::new();
        loop {
            let chunk = self.env.read(|txn| {
                let mut cursors = Vec::with_capacity(sources.len());
                let mut heads = BinaryHeap::new();
                for (at, (index, run)) in sources.iter().enumerate() {
                    let mut prefix = vec![*index as u8];
                    prefix.extend_from_slice(&run.to_be_bytes());
                    let mut cursor = txn.cursor(&self.stage.runs)?;
                    let mut found = match &taken[at] {
                        None => cursor.seek(&prefix)?,
                        Some(key) => {
                            let at = [&prefix[..], key].concat();
                            match cursor.seek(&at)? {
                                Some((held, _)) if held == &at[..] => cursor.next()?,
                                found => found,
                            }
                        }
                    };
                    if found.is_some_and(|(key, _)| !key.starts_with(&prefix)) {
                        found = None;
                    }
                    if let Some((key, value)) = found {
                        heads.push(Reverse((&key[prefix.len()..], at, value)));
                    }
                    cursors.push((cursor, prefix));
                }
                let named = |key: &[u8]| -> Option<(String, String)> {
                    let record = txn.get(served, key).ok().flatten()?;
                    let (head, _) =
                        truenas_xdr::from_prefix_with::<Head<'_>>(record, Strictness::Lenient).ok()?;
                    Some((head.domain.to_owned(), head.name.to_owned()))
                };
                let label = |key: &[u8]| {
                    named(key).map_or_else(|| String::from_utf8_lossy(key).into_owned(), |(_, name)| name)
                };
                let mut kept = Vec::new();
                let mut dropped = Vec::new();
                let mut weight = 0;
                while weight < self.chunk {
                    let Some(&Reverse((first, _, _))) = heads.peek() else {
                        break;
                    };
                    let stem = first[..first.len().min(FOLDED_LEN)].to_vec();
                    let mut holders: Vec<Vec<u8>> = Vec::new();
                    let mut given: Vec<(Vec<u8>, String)> = Vec::new();
                    while let Some(&Reverse((key, at, value))) = heads.peek()
                        && key.starts_with(&stem)
                    {
                        heads.pop();
                        taken[at] = Some(key.to_vec());
                        let (cursor, prefix) = &mut cursors[at];
                        if let Some((next, value)) = cursor.next()?
                            && next.starts_with(prefix)
                        {
                            heads.push(Reverse((&next[prefix.len()..], at, value)));
                        }
                        weight += key.len() + value.len();
                        if sources[at].0 == names {
                            holders.push(value.get(size_of::<u32>()..).unwrap_or_default().to_vec());
                            continue;
                        }
                        let record: AliasRecord<'_> =
                            match truenas_xdr::from_bytes_with(value, Strictness::Strict) {
                                Ok(record) => record,
                                Err(err) => return Ok(Err(Error::from(err))),
                            };
                        given.push((record.held.0.to_vec(), record.alias.to_owned()));
                    }
                    let entry = |held: &[u8]| held.get(size_of::<u32>()..).unwrap_or_default().to_vec();
                    for (held, alias) in &given {
                        let own = entry(held);
                        if passed.contains(&own) {
                            continue;
                        }
                        let named_other = holders.iter().find(|name| **name != own);
                        let aliased_other = given
                            .iter()
                            .map(|(held, _)| entry(held))
                            .find(|other| *other != own);
                        let reason = match (named_other, aliased_other) {
                            (Some(other), _) => {
                                format!("its alias {alias:?} is also the name of {}", label(other))
                            }
                            (None, Some(other)) => {
                                format!("its alias {alias:?} is also an alias of {}", label(&other))
                            }
                            (None, None) if holders.is_empty() => {
                                kept.push((stem.clone(), held.clone()));
                                continue;
                            }
                            (None, None) => continue,
                        };
                        if let Some((domain, name)) = named(&own) {
                            dropped.push((domain, PassedOver { entry: name, reason }));
                        }
                    }
                }
                Ok(Ok((kept, dropped, heads.is_empty())))
            })??;
            let (kept, dropped, ended) = chunk;
            if !kept.is_empty() {
                self.env.write(|txn| {
                    for (key, value) in &kept {
                        txn.put(folded, key, value)?;
                    }
                    Ok(())
                })?;
            }
            reported.extend(dropped);
            if ended {
                break;
            }
        }
        self.sharing.passed_over.extend(reported);
        Ok(())
    }

    fn share(&mut self, clashes: &[Clash]) -> Result<bool> {
        if clashes.is_empty() {
            return Ok(false);
        }
        let generation = &self.generation;
        let named = self.env.read(|txn| {
            Ok(clashes
                .iter()
                .map(|clash| {
                    let side = |value: &[u8]| Side::of(txn, generation, clash, value);
                    (clash.index, side(&clash.first), side(&clash.second))
                })
                .collect::<Vec<_>>())
        })?;
        let mut fresh = false;
        for (index, first, second) in named {
            for (side, other) in [(&first, &second), (&second, &first)] {
                let reason = format!("its {} is also that of {}", index.shared(), other.label());
                fresh |= self
                    .sharing
                    .pass_over(index.of_groups(), &side.key, side.entry.clone(), reason);
            }
        }
        Ok(fresh)
    }

    pub(crate) fn counts(&self) -> Result<HashMap<String, (usize, usize)>> {
        let mut counts: HashMap<String, (usize, usize)> = HashMap::new();
        for (db, group) in [(&self.generation.users, false), (&self.generation.groups, true)] {
            let mut after: Option<Vec<u8>> = None;
            loop {
                after = self.env.read(|txn| {
                    let mut cursor = txn.cursor(db)?;
                    let mut at = resume(&mut cursor, &[], after.as_deref())?;
                    let (mut seen, mut last) = (0, None);
                    while let Some((key, record)) = at {
                        if seen == self.flatten {
                            break;
                        }
                        let head = truenas_xdr::from_prefix_with::<Head<'_>>(record, Strictness::Lenient);
                        let domain = head.map_or("", |(head, _)| head.domain);
                        let held = match counts.get_mut(domain) {
                            Some(held) => held,
                            None => counts.entry(domain.to_owned()).or_default(),
                        };
                        if group {
                            held.1 += 1;
                        } else {
                            held.0 += 1;
                        }
                        seen += 1;
                        last = Some(key);
                        at = cursor.next()?;
                    }
                    Ok(last.map(<[u8]>::to_vec))
                })?;
                if after.is_none() {
                    break;
                }
            }
        }
        Ok(counts)
    }

    pub(crate) fn sample(&self, domain: &str, held: usize, count: usize) -> Result<Vec<User>> {
        if count == 0 || held == 0 {
            return Ok(Vec::new());
        }
        let step = (held / count).max(1);
        self.env.read(|txn| {
            let mut cursor = txn.cursor(&self.generation.users)?;
            let mut at = cursor.first()?;
            let mut seen = 0;
            let mut sample = Vec::new();
            while let Some((_, value)) = at {
                if sample.len() == count {
                    break;
                }
                let user = match decode_user(value) {
                    Ok(user) => user,
                    Err(err) => return Ok(Err(err)),
                };
                if user.domain == domain {
                    if seen % step == 0 {
                        sample.push(user.into());
                    }
                    seen += 1;
                }
                at = cursor.next()?;
            }
            Ok(Ok(sample))
        })?
    }

    pub(crate) fn add_certificates(&mut self, certificates: &[(Vec<u8>, String)]) -> Result<()> {
        let mut batch = Batch::default();
        for (of, (key, name)) in certificates.iter().enumerate() {
            let held = name_key(name);
            batch.add(
                of,
                Index::Certificates,
                certificate_key(key, &held),
                held.into_owned(),
            );
        }
        self.add_runs(batch, &|of| (String::new(), certificates[of].1.clone()))
    }

    pub(crate) fn commit(
        self,
        domains: &[Naming],
        trusted: &[Trusted],
        states: &[(String, State)],
    ) -> Result<()> {
        let domains = encode_domains(domains)?;
        let generation = truenas_xdr::to_bytes(&self.building)?;
        let other = Generation::open(&self.env, 1 - self.building, true)?;
        let mut records = Vec::with_capacity(trusted.len());
        for read in trusted {
            let held: Vec<VarOpaqueRef<'_>> = read.cas.iter().map(|ca| VarOpaqueRef(ca)).collect();
            records.push((
                [META_CAS, read.domain.as_bytes()].concat(),
                truenas_xdr::to_bytes(&held)?,
            ));
            if !read.rules.is_empty() {
                records.push((
                    [META_CERTMAP, read.domain.as_bytes()].concat(),
                    read.rules.clone(),
                ));
            }
        }
        let states = states
            .iter()
            .map(|(domain, state)| crate::mirror::state_record(domain, state))
            .collect::<Result<Vec<_>>>()?;
        self.env.write(|txn| {
            txn.put(&self.meta, META_VERSION, version_record())?;
            txn.put(&self.meta, META_GENERATION, &generation)?;
            txn.put(&self.meta, META_DOMAINS, &domains)?;
            let mut stale = Vec::new();
            for prefix in [META_CAS, META_CERTMAP] {
                let mut cursor = txn.cursor(&self.meta)?;
                let mut at = cursor.seek(prefix)?;
                while let Some((key, _)) = at {
                    if !key.starts_with(prefix) {
                        break;
                    }
                    stale.push(key.to_vec());
                    at = cursor.next()?;
                }
            }
            for key in stale {
                txn.del(&self.meta, key)?;
            }
            for (key, value) in &records {
                txn.put(&self.meta, key, value)?;
            }
            for db in other.all() {
                txn.clear(db)?;
            }
            self.mirror.derived(txn, &states)
        })?;
        Ok(())
    }

    fn add_runs(&mut self, mut batch: Batch, named: &dyn Fn(usize) -> (String, String)) -> Result<()> {
        batch
            .records
            .sort_unstable_by(|a, b| (a.index as u8, &a.key, a.of).cmp(&(b.index as u8, &b.key, b.of)));
        let mut records: Vec<Record> = Vec::with_capacity(batch.records.len());
        for record in batch.records {
            if let Some(first) = records.last()
                && first.index == record.index
                && first.key == record.key
            {
                if !record.index.keeps_first() && record.of != first.of {
                    let (ours, theirs) = (named(record.of), named(first.of));
                    let (what, group) = (record.index.shared(), record.index.of_groups());
                    for (entry, other) in [(theirs.clone(), &ours.1), (ours.clone(), &theirs.1)] {
                        let key = name_key(&entry.1).into_owned();
                        let reason = format!("its {what} is also that of {other}");
                        self.sharing.pass_over(group, &key, Some(entry), reason);
                    }
                }
                continue;
            }
            records.push(record);
        }
        let run = self.run;
        self.run = run
            .checked_add(1)
            .ok_or(Error::Record("more runs than a build numbers"))?;
        let stage = &self.stage;
        self.env.write(|txn| {
            for record in &records {
                let db = if record.index.of_domain() {
                    &stage.domain_runs
                } else {
                    &stage.runs
                };
                let mut key = vec![record.index as u8];
                key.extend_from_slice(&run.to_be_bytes());
                key.extend_from_slice(&record.key);
                txn.put(db, key, &record.value)?;
            }
            Ok(())
        })?;
        let mut indexes: Vec<Index> = records.iter().map(|record| record.index).collect();
        indexes.dedup();
        for index in indexes {
            self.runs[index as usize].push(run);
        }
        Ok(())
    }
}

struct Clash {
    index: Index,
    key: Vec<u8>,
    first: Vec<u8>,
    second: Vec<u8>,
}

struct Side {
    key: Vec<u8>,
    entry: Option<(String, String)>,
}

impl Side {
    fn of(txn: &ReadTxn<'_>, generation: &Generation, clash: &Clash, value: &[u8]) -> Side {
        let key = clash.index.named(&clash.key, value);
        let record = match clash.index {
            Index::Users | Index::Groups => Some(value),
            index => {
                let db = if index.of_groups() {
                    &generation.groups
                } else {
                    &generation.users
                };
                txn.get(db, key).ok().flatten()
            }
        };
        let entry = record
            .and_then(|record| truenas_xdr::from_prefix_with::<Head<'_>>(record, Strictness::Lenient).ok())
            .map(|(head, _)| (head.domain.to_owned(), head.name.to_owned()));
        Side {
            key: key.to_vec(),
            entry,
        }
    }

    fn label(&self) -> String {
        self.entry.as_ref().map_or_else(
            || String::from_utf8_lossy(&self.key).into_owned(),
            |(_, name)| name.clone(),
        )
    }
}

struct Sieve<'s> {
    index: Index,
    sharing: &'s Sharing,
}

impl Sieve<'_> {
    fn kept<'v>(&self, key: &[u8], value: &'v [u8]) -> Result<Option<Cow<'v, [u8]>>> {
        if self.index == Index::Unserved {
            return Ok(Some(Cow::Borrowed(value)));
        }
        if self
            .sharing
            .of(self.index.of_groups())
            .contains(self.index.named(key, value))
        {
            return Ok(None);
        }
        if self.index != Index::Groups || self.sharing.users.is_empty() {
            return Ok(Some(Cow::Borrowed(value)));
        }
        let group: GroupRecord<'_> = truenas_xdr::from_bytes_with(value, Strictness::Strict)?;
        let passed_over = |name: &&str| self.sharing.users.contains(&*name_key(name));
        if !group.members.iter().any(passed_over) {
            return Ok(Some(Cow::Borrowed(value)));
        }
        let members = group
            .members
            .iter()
            .copied()
            .filter(|name| !passed_over(name))
            .collect();
        Ok(Some(Cow::Owned(truenas_xdr::to_bytes(&GroupRecord {
            members,
            ..group
        })?)))
    }
}

#[derive(Deserialize)]
struct Head<'a> {
    domain: &'a str,
    name: &'a str,
}

fn merge(
    env: &Env,
    db: &Db,
    index: Index,
    runs: &[u32],
    into: &Db,
    sieve: Option<&Sieve<'_>>,
    limit: usize,
) -> Result<Vec<Clash>> {
    let mut taken: Vec<Option<Vec<u8>>> = vec![None; runs.len()];
    let mut first: Option<(Vec<u8>, Vec<u8>)> = None;
    let mut clashes = Vec::new();
    loop {
        let merged = env.read(|txn| {
            let mut cursors = Vec::with_capacity(runs.len());
            let mut heads = BinaryHeap::new();
            for (at, run) in runs.iter().enumerate() {
                let mut prefix = vec![index as u8];
                prefix.extend_from_slice(&run.to_be_bytes());
                let mut cursor = txn.cursor(db)?;
                let mut found = match &taken[at] {
                    None => cursor.seek(&prefix)?,
                    Some(key) => {
                        let at = [&prefix[..], key].concat();
                        match cursor.seek(&at)? {
                            Some((held, _)) if held == &at[..] => cursor.next()?,
                            found => found,
                        }
                    }
                };
                if found.is_some_and(|(key, _)| !key.starts_with(&prefix)) {
                    found = None;
                }
                if let Some((key, value)) = found {
                    heads.push(Reverse((&key[prefix.len()..], at, value)));
                }
                cursors.push((cursor, prefix));
            }
            let mut chunk = Vec::new();
            let mut weight = 0;
            while weight < limit {
                let Some(Reverse((key, at, value))) = heads.pop() else {
                    break;
                };
                taken[at] = Some(key.to_vec());
                let (cursor, prefix) = &mut cursors[at];
                if let Some((next, value)) = cursor.next()?
                    && next.starts_with(prefix)
                {
                    heads.push(Reverse((&next[prefix.len()..], at, value)));
                }
                if let Some((held, value_first)) = &first
                    && held == key
                {
                    if sieve.is_some() && !index.keeps_first() {
                        clashes.push(Clash {
                            index,
                            key: key.to_vec(),
                            first: value_first.clone(),
                            second: value.to_vec(),
                        });
                    }
                    continue;
                }
                first = Some((key.to_vec(), value.to_vec()));
                let value = match sieve.map(|sieve| sieve.kept(key, value)) {
                    None => Cow::Borrowed(value),
                    Some(Ok(Some(value))) => value,
                    Some(Ok(None)) => continue,
                    Some(Err(error)) => return Ok(Err(error)),
                };
                weight += key.len() + value.len();
                chunk.push((key.to_vec(), value.into_owned()));
            }
            Ok(Ok((chunk, heads.is_empty())))
        })?;
        let (chunk, ended) = merged?;
        if !chunk.is_empty() {
            env.write(|txn| {
                for (key, value) in &chunk {
                    txn.put_append(into, key, value)?;
                }
                Ok(())
            })?;
        }
        if ended {
            return Ok(clashes);
        }
    }
}

fn clear_all(env: &Env) -> Result<()> {
    let main = Db::main(env)?;
    let names = env.read(|txn| {
        let mut cursor = txn.cursor(&main)?;
        let mut names = Vec::new();
        let mut at = cursor.first()?;
        while let Some((name, _)) = at {
            names.push(String::from_utf8_lossy(name).into_owned());
            at = cursor.next()?;
        }
        Ok(names)
    })?;
    let dbs = names
        .iter()
        .map(|name| Db::open(env, name))
        .collect::<truenas_mdb::Result<Vec<_>>>()?;
    env.write(|txn| {
        for db in &dbs {
            txn.clear(db)?;
        }
        Ok(())
    })?;
    Ok(())
}

struct Written {
    key: Vec<u8>,
    record: Vec<u8>,
    named: (String, String),
}

fn with_members(txn: &ReadTxn<'_>, stage: &Stage, node: &[u8], record: &[u8]) -> Result<Written> {
    let mut names = BTreeSet::new();
    let mut seen = HashSet::from([node.to_vec()]);
    let mut todo = vec![node.to_vec()];
    while let Some(at) = todo.pop() {
        let Some(bytes) = txn.get(&stage.members, &at)? else {
            continue;
        };
        let members: MembersRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
        names.extend(members.names.into_iter().map(|VarOpaqueRef(name)| name));
        for VarOpaqueRef(dn) in members.others {
            if let Some(inner) = txn.get(&stage.groups, key_of(dn))?
                && seen.insert(inner.to_vec())
            {
                todo.push(inner.to_vec());
            }
        }
    }
    let group: GroupRecord<'_> = truenas_xdr::from_bytes_with(record, Strictness::Strict)?;
    let mut members = Vec::with_capacity(names.len());
    for name in names {
        match std::str::from_utf8(name) {
            Ok(name) if !name.contains('\0') => members.push(name),
            _ => {
                return Err(Error::Mapping {
                    domain: group.domain.to_owned(),
                    entry: group.name.to_owned(),
                    reason: "its member holds a NUL or is not UTF-8".to_owned(),
                });
            }
        }
    }
    Ok(Written {
        key: name_key(group.name).into_owned(),
        named: (group.domain.to_owned(), group.name.to_owned()),
        record: truenas_xdr::to_bytes(&GroupRecord { members, ..group })?,
    })
}

#[cfg(test)]
pub(crate) fn write(path: &Path, users: &[User], groups: &[Group], domains: &[Naming]) -> Result<()> {
    let mut staging = Staging::begin(path)?;
    let users: Vec<(String, User)> = users
        .iter()
        .enumerate()
        .map(|(at, user)| (format!("uid={at}"), user.clone()))
        .collect();
    staging.add_users(&users, &[])?;
    staging.index_users()?;
    let groups: Vec<Staged> = groups
        .iter()
        .enumerate()
        .map(|(at, group)| Staged {
            dn: format!("cn={at}"),
            group: Some(Group {
                members: Vec::new(),
                ..group.clone()
            }),
            members: group.members.iter().cloned().map(Member::Name).collect(),
            primaries_of: None,
            aliases: Vec::new(),
        })
        .collect();
    staging.add_groups(&groups, &[])?;
    staging.end_domain()?;
    staging.finish()?;
    staging.commit(domains, &[], &[])
}

fn folded_value(name: &str, identity: &Identity) -> Vec<u8> {
    let mut value = kind(identity).to_be_bytes().to_vec();
    value.extend_from_slice(&name_key(name));
    value
}

fn name_key(name: &str) -> Cow<'_, [u8]> {
    key_of(name.as_bytes())
}

fn certificate_key(key: &[u8], held: &[u8]) -> Vec<u8> {
    [sha256(key), sha256(held)].concat()
}

fn key_of(bytes: &[u8]) -> Cow<'_, [u8]> {
    key_within(bytes, KEY_MAX)
}

fn key_within(bytes: &[u8], max: usize) -> Cow<'_, [u8]> {
    if bytes.len() <= max {
        return Cow::Borrowed(bytes);
    }
    let mut key = bytes[..max - 1 - DIGEST_LEN].to_vec();
    key.push(0xff);
    key.extend_from_slice(&sha256(bytes));
    Cow::Owned(key)
}

fn folded_key(name: &str) -> Vec<u8> {
    [sha256(fold(name).as_bytes()), sha256(name.as_bytes())].concat()
}

fn kind(identity: &Identity) -> u32 {
    match identity {
        Identity::Ad { .. } => DS_AD,
        Identity::Ipa { .. } => DS_IPA,
        Identity::Ldap { .. } => DS_LDAP,
    }
}

trait Named {
    fn name(&self) -> &str;
    fn domain(&self) -> &str;
}

impl Named for User<&str> {
    fn name(&self) -> &str {
        self.name
    }

    fn domain(&self) -> &str {
        self.domain
    }
}

impl Named for Group<&str> {
    fn name(&self) -> &str {
        self.name
    }

    fn domain(&self) -> &str {
        self.domain
    }
}

/// Where a page of a listing starts and how much of it to give.
#[derive(Clone, Copy, Debug, Default)]
pub struct Page<'a> {
    /// The name after which the page starts, which is the last name of the page before.
    pub after: Option<&'a str>,
    /// The start that every name of the page has.
    pub prefix: &'a str,
    /// How many entries the page holds at most.
    pub limit: usize,
}

/// The users and groups of the last build that was kept. Each read checks the store's version in the
/// snapshot that it reads. A version other than this crate's is [`Error::Stale`], and so is a store that a
/// build of such a version has cleared.
pub struct Cache {
    env: Env,
    meta: Db,
    generations: [Generation; 2],
}

impl std::fmt::Debug for Cache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cache").field("path", &self.env.path()).finish()
    }
}

impl Cache {
    /// Open the cache at `path`. A path where no build was kept, or a cache of another version, is
    /// [`Error::Record`], and is left as it was.
    pub fn open(path: &Path) -> Result<Cache> {
        if !path.join("data.mdb").is_file() {
            return Err(Error::Record("no build has been kept here"));
        }
        let missing = |err| match err {
            truenas_mdb::Error::Mdb(MdbCode::NotFound) => Error::Record("no build has been kept here"),
            err => err.into(),
        };
        let env = Env::open_with(path, &options())?;
        let meta = Db::open(&env, META).map_err(missing)?;
        let (version, live) = env.read(|txn| {
            let version = txn.get(&meta, META_VERSION)?.map(<[u8]>::to_vec);
            Ok((version, txn.get(&meta, META_GENERATION)?.is_some()))
        })?;
        if version.is_some() && version.as_deref() != Some(&version_record()[..]) {
            return Err(Error::Record("the cache was written by another version"));
        }
        if !live {
            return Err(Error::Record("no build has been kept here"));
        }
        let generations = [
            Generation::open(&env, 0, false).map_err(missing)?,
            Generation::open(&env, 1, false).map_err(missing)?,
        ];
        Ok(Cache {
            env,
            meta,
            generations,
        })
    }

    fn live(&self, txn: &ReadTxn<'_>) -> Result<&Generation> {
        let stale = || Err(Error::Stale(self.env.path().to_owned()));
        let version = txn.get(&self.meta, META_VERSION)?;
        if version.is_some_and(|version| version != version_record()) {
            return stale();
        }
        match txn.get(&self.meta, META_GENERATION)? {
            Some(bytes) => match truenas_xdr::from_bytes_with::<u32>(bytes, Strictness::Strict)? {
                generation @ (0 | 1) => Ok(&self.generations[generation as usize]),
                _ => Err(Error::Record("a generation that is neither 0 nor 1")),
            },
            None => stale(),
        }
    }

    /// Read from one snapshot of the store, so that all that `read` asks of it is answered from one build. A
    /// thread has one read of a cache under way at a time, so `read` asks the snapshot and not the cache.
    pub fn read<T, E: From<Error>>(
        &self,
        read: impl FnOnce(&Snapshot<'_>) -> std::result::Result<T, E>,
    ) -> std::result::Result<T, E> {
        let done = self.env.read(|txn| {
            Ok(match self.live(txn) {
                Ok(generation) => read(&Snapshot {
                    cache: self,
                    txn,
                    generation,
                }),
                Err(err) => Err(err.into()),
            })
        });
        done.unwrap_or_else(|err| Err(Error::from(err).into()))
    }

    /// The DNS names of the domains that the last build read whole, in the order of the configuration, and
    /// then those of the trusted domains that it read.
    pub fn domains(&self) -> Result<Vec<String>> {
        self.read(|snapshot| snapshot.domains())
    }

    fn namings(&self, txn: &ReadTxn<'_>) -> Result<Vec<Naming>> {
        let bytes = txn
            .get(&self.meta, META_DOMAINS)?
            .ok_or(Error::Record("the domains are missing"))?;
        decode_domains(bytes)
    }

    /// The user named `name`, its case matched as `case` says, or the user that another form of the name
    /// stands for, as the module's documentation says. Several users whose names differ from it in case
    /// alone, where none has the name exactly, are [`Error::Ambiguous`].
    pub fn user_by_name(&self, name: &str, case: Case) -> Result<Option<User>> {
        Ok(self.user_by_name_matched(name, case)?.map(|(user, _)| user))
    }

    /// The user that [`user_by_name`](Cache::user_by_name) finds, and how its name matched.
    pub fn user_by_name_matched(&self, name: &str, case: Case) -> Result<Option<(User, NameMatch)>> {
        self.read(|snapshot| {
            let found = snapshot.user_by_name_matched(name, case)?;
            Ok(found.map(|(user, matched)| (user.into(), matched)))
        })
    }

    /// The user whose uid is `uid`.
    pub fn user_by_uid(&self, uid: u32) -> Result<Option<User>> {
        self.read(|snapshot| Ok(snapshot.user_by_uid(uid)?.map(User::from)))
    }

    /// The user whose SID is `sid`, or else the user whose history holds it, as a DC resolves a SID of an
    /// account's history to the account, [MS-LSAT] 3.1.1.1.7. [`Identity::sid`] tells the two apart. A SID
    /// that a group or an object that the build read and does not serve holds as its own is no user's.
    pub fn user_by_sid(&self, sid: &Sid) -> Result<Option<User>> {
        self.read(|snapshot| Ok(snapshot.user_by_sid(sid)?.map(User::from)))
    }

    /// The user whose UUID is `uuid`, as [`Identity::uuid`] gives an entry's. An Active Directory user is
    /// found by its `objectGUID`, which [`Uuid::from_guid`] reads as a DC gives it.
    pub fn user_by_uuid(&self, uuid: &Uuid) -> Result<Option<User>> {
        self.read(|snapshot| Ok(snapshot.user_by_uuid(uuid)?.map(User::from)))
    }

    /// The user that the client certificate `der` maps to, and by which [`Mapping`], among the domains that
    /// read certificates. A certificate maps where an Active Directory user's `altSecurityIdentities` names
    /// its issuer and serial number, its subject key identifier, or its issuer and the SID that it carries,
    /// which is the user's own, or else where it carries the SID of an Active Directory user. Where neither
    /// gives a user, it maps to the user that it is published on. In a FreeIPA domain that holds certificate
    /// mapping rules, those rules map it as sss-certmap(5) defines them, in place of a published certificate.
    /// A rule that the cache cannot evaluate as sssd does, where it might decide, maps the certificate to no
    /// one in any domain, and so does a domain whose rules did not read, since the user that the domain might
    /// give it and a user of another domain are two users. A certificate without the key usage extension
    /// allows digital signatures, and one without the extended key usage extension does not allow client
    /// authentication. A certificate that does not allow both is [`Error::Certificate`]. A certificate that
    /// `altSecurityIdentities` gives to two users maps to no one, and so does one published on two users that
    /// nothing else maps, one that carries two SIDs, in its SAN URIs and the SID extension that its CA
    /// writes, and one whose SID is not that of the user that it otherwise maps to. An Active Directory user
    /// is mapped only from a certificate that one of the domain's [trusted CAs](Cache::trusted_cas) issued
    /// itself, as the CA's name and key identifier and the certificate's signature show. The chain is not
    /// otherwise checked, so the server must check it against the trusted CAs of the domain of the user that
    /// it maps to.
    pub fn user_by_certificate(&self, der: &[u8]) -> Result<Option<Mapped>> {
        let presented = certificate::presented(der)?;
        if presented.sids.len() > 1 {
            return Ok(None);
        }
        self.env.read(|txn| {
            let find = || -> Result<Option<Mapped>> {
                let generation = self.live(txn)?;
                let namings = self.namings(txn)?;
                let ad = |domain: &str| {
                    namings
                        .iter()
                        .any(|naming| naming.domain == domain && matches!(naming.kind, NamingKind::Ad { .. }))
                };
                let user = |held: &[u8]| -> Result<Option<User>> {
                    let user = txn.get(&generation.users, held)?.map(decode_user);
                    Ok(user.transpose()?.map(User::from))
                };
                let holders = |key: &[u8]| -> Result<Vec<Vec<u8>>> {
                    let prefix = sha256(key);
                    let mut cursor = txn.cursor(&generation.certificates)?;
                    let mut at = cursor.seek(prefix)?;
                    let mut held: Vec<Vec<u8>> = Vec::new();
                    while let Some((found, value)) = at {
                        if !found.starts_with(&prefix) {
                            break;
                        }
                        if !held.iter().any(|known| known.as_slice() == value) {
                            held.push(value.to_vec());
                        }
                        at = cursor.next()?;
                    }
                    Ok(held)
                };
                let mut ruled = Vec::new();
                for (domain, rules) in self.certmaps(txn)? {
                    match rules {
                        Rules::Unreadable => return Ok(None),
                        Rules::Read(stored) => {
                            let rules = certmap::parse(&stored);
                            if !rules.is_empty() {
                                ruled.push((domain, rules));
                            }
                        }
                    }
                }
                let in_ruled = |user: &User| ruled.iter().any(|(domain, _)| *domain == user.domain);
                let mut strong: Option<(Vec<u8>, Mapping)> = None;
                let mut published = Vec::new();
                for key in &presented.keys {
                    let by = certificate::mapping_of(key);
                    if by == Mapping::Published {
                        for held in holders(key)? {
                            if user(&held)?.is_some_and(|user| !in_ruled(&user)) {
                                published.push(held);
                            }
                        }
                        continue;
                    }
                    for held in holders(key)? {
                        match &strong {
                            Some((first, _)) if *first != held => return Ok(None),
                            Some(_) => {}
                            None => strong = Some((held, by)),
                        }
                    }
                }
                let mut mapped = match strong {
                    Some((held, by)) => user(&held)?.map(|user| Mapped { user, by }),
                    None => None,
                };
                if mapped.is_none()
                    && let Some(sid) = presented.sids.first()
                    && let Some(held) = txn.get(&generation.user_sids, sid.to_bytes())?
                    && let Some(user) = user(held)?
                    && ad(&user.domain)
                    && txn.contains_key(&self.meta, [META_CAS, user.domain.as_bytes()].concat())?
                {
                    mapped = Some(Mapped {
                        user,
                        by: Mapping::Sid,
                    });
                }
                if mapped.is_none()
                    && let [held] = published.as_slice()
                {
                    mapped = user(held)?.map(|user| Mapped {
                        user,
                        by: Mapping::Published,
                    });
                }
                if !ruled.is_empty() {
                    let content = certmap::content(der);
                    let mut chosen_users = std::collections::BTreeSet::new();
                    for (domain, rules) in &ruled {
                        let text = match certmap::chosen(rules, &content, domain) {
                            Chosen::Nobody => continue,
                            Chosen::Unknown => return Ok(None),
                            Chosen::Filter(text) => text,
                        };
                        let Ok(filter) = truenas_ldap::Filter::parse(&text) else {
                            continue;
                        };
                        let mut within = |key: &[u8]| -> Result<std::collections::BTreeSet<Vec<u8>>> {
                            let mut found = std::collections::BTreeSet::new();
                            for held in holders(key)? {
                                if user(&held)?.is_some_and(|user| user.domain == *domain && user.uid != 0) {
                                    found.insert(held);
                                }
                            }
                            Ok(found)
                        };
                        match certmap::evaluate(&filter, &mut within)? {
                            Found::Unknown => return Ok(None),
                            Found::Users(found) => chosen_users.extend(found),
                        }
                    }
                    if chosen_users.len() > 1 {
                        return Ok(None);
                    }
                    if let Some(held) = chosen_users.first()
                        && let Some(found) = user(held)?
                    {
                        match &mapped {
                            Some(mapped) if mapped.user != found => return Ok(None),
                            Some(_) => {}
                            None => {
                                mapped = Some(Mapped {
                                    user: found,
                                    by: Mapping::Rule,
                                })
                            }
                        }
                    }
                }
                let Some(mapped) = mapped else {
                    return Ok(None);
                };
                let sid = mapped.user.identity.sid();
                if !presented.sids.is_empty() && !sid.is_some_and(|sid| presented.sids.contains(sid)) {
                    return Ok(None);
                }
                if ad(&mapped.user.domain)
                    && !self
                        .cas_in(txn, &mapped.user.domain)?
                        .is_some_and(|cas| certificate::issued_by(&presented.certificate, &cas))
                {
                    return Ok(None);
                }
                Ok(Some(mapped))
            };
            Ok(find())
        })?
    }

    fn certmaps(&self, txn: &ReadTxn<'_>) -> Result<Vec<(String, Rules)>> {
        let mut held = Vec::new();
        let mut cursor = txn.cursor(&self.meta)?;
        let mut at = cursor.seek(META_CERTMAP)?;
        while let Some((key, value)) = at {
            let Some(domain) = key.strip_prefix(META_CERTMAP) else {
                break;
            };
            let domain = String::from_utf8(domain.to_vec()).map_err(|_| {
                Error::Record("a certificate mapping record of a domain whose name is no text")
            })?;
            held.push((domain, certmap::decode(value)?));
            at = cursor.next()?;
        }
        Ok(held)
    }

    /// The CAs, each its DER, that the directory of `domain` trusts for logon, as the last build read them,
    /// or `None` where the domain reads no certificates. In Active Directory they are the CAs of the forest's
    /// NTAuth store, and the CA that issued a user's certificate must be one of them itself, so a chain that
    /// reaches one of them through another CA does not suffice.
    pub fn trusted_cas(&self, domain: &str) -> Result<Option<Vec<Vec<u8>>>> {
        self.read(|snapshot| {
            let cas = self.cas_in(snapshot.txn, domain)?;
            Ok(cas.map(|cas| cas.into_iter().map(<[u8]>::to_vec).collect()))
        })
    }

    fn cas_in<'t>(&self, txn: &'t ReadTxn<'_>, domain: &str) -> Result<Option<Vec<&'t [u8]>>> {
        let Some(bytes) = txn.get(&self.meta, [META_CAS, domain.as_bytes()].concat())? else {
            return Ok(None);
        };
        let held: Vec<VarOpaqueRef<'t>> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
        Ok(Some(held.into_iter().map(|ca| ca.0).collect()))
    }

    /// The group named `name`, its case matched as `case` says, or the group that another form of the name
    /// stands for, as the module's documentation says. Several groups whose names differ from it in case
    /// alone, where none has the name exactly, are [`Error::Ambiguous`].
    pub fn group_by_name(&self, name: &str, case: Case) -> Result<Option<Group>> {
        Ok(self.group_by_name_matched(name, case)?.map(|(group, _)| group))
    }

    /// The group that [`group_by_name`](Cache::group_by_name) finds, and how its name matched.
    pub fn group_by_name_matched(&self, name: &str, case: Case) -> Result<Option<(Group, NameMatch)>> {
        self.read(|snapshot| {
            let found = snapshot.group_by_name_matched(name, case)?;
            Ok(found.map(|(group, matched)| (group.into(), matched)))
        })
    }

    /// The group whose gid is `gid`.
    pub fn group_by_gid(&self, gid: u32) -> Result<Option<Group>> {
        self.read(|snapshot| Ok(snapshot.group_by_gid(gid)?.map(Group::from)))
    }

    /// The group whose SID is `sid`, or else the group whose history holds it, as for
    /// [`user_by_sid`](Cache::user_by_sid). A SID that a user or an object that the build read and does not
    /// serve holds as its own is no group's.
    pub fn group_by_sid(&self, sid: &Sid) -> Result<Option<Group>> {
        self.read(|snapshot| Ok(snapshot.group_by_sid(sid)?.map(Group::from)))
    }

    /// The group whose UUID is `uuid`, as [`Identity::uuid`] gives an entry's. An Active Directory group is
    /// found by its `objectGUID`, which [`Uuid::from_guid`] reads as a DC gives it.
    pub fn group_by_uuid(&self, uuid: &Uuid) -> Result<Option<Group>> {
        self.read(|snapshot| Ok(snapshot.group_by_uuid(uuid)?.map(Group::from)))
    }

    /// The gids of the groups that list `member` among their members, in rising order. A group lists a user
    /// by the user's name as the cache serves it, and `member` must be that name exactly. The groups of a
    /// user need not include its primary group. A name that no group lists has no gids.
    pub fn gids_of(&self, member: &str) -> Result<Vec<u32>> {
        self.read(|snapshot| snapshot.gids_of(member))
    }

    /// A page of the users, in the order of their names.
    pub fn users(&self, page: &Page<'_>) -> Result<Vec<User>> {
        self.read(|snapshot| snapshot.users(page)?.map(|user| Ok(user?.into())).collect())
    }

    /// A page of the groups, in the order of their names.
    pub fn groups(&self, page: &Page<'_>) -> Result<Vec<Group>> {
        self.read(|snapshot| snapshot.groups(page)?.map(|group| Ok(group?.into())).collect())
    }
}

/// One snapshot of the store, which [`Cache::read`] gives. Its functions answer as those of [`Cache`] do, and
/// the texts of an entry borrow from the store.
pub struct Snapshot<'t> {
    cache: &'t Cache,
    txn: &'t ReadTxn<'t>,
    generation: &'t Generation,
}

impl std::fmt::Debug for Snapshot<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("cache", &self.cache)
            .finish_non_exhaustive()
    }
}

impl<'t> Snapshot<'t> {
    /// As [`Cache::domains`].
    pub fn domains(&self) -> Result<Vec<String>> {
        let namings = self.cache.namings(self.txn)?;
        Ok(namings.into_iter().map(|naming| naming.domain).collect())
    }

    /// As [`Cache::user_by_name_matched`].
    pub fn user_by_name_matched(&self, name: &str, case: Case) -> Result<Option<(User<&'t str>, NameMatch)>> {
        let g = self.generation;
        self.by_any_name((&g.users, &g.users_folded), name, case, decode_user, true)
    }

    /// As [`Cache::user_by_uid`].
    pub fn user_by_uid(&self, uid: u32) -> Result<Option<User<&'t str>>> {
        let g = self.generation;
        self.by_key((&g.users, &g.uids), &uid.to_be_bytes(), decode_user)
    }

    /// As [`Cache::user_by_sid`].
    pub fn user_by_sid(&self, sid: &Sid) -> Result<Option<User<&'t str>>> {
        let g = self.generation;
        self.by_sid(
            (&g.users, &g.user_sids, &g.group_sids, &g.user_history),
            sid,
            decode_user,
        )
    }

    /// As [`Cache::user_by_uuid`].
    pub fn user_by_uuid(&self, uuid: &Uuid) -> Result<Option<User<&'t str>>> {
        let g = self.generation;
        self.by_key((&g.users, &g.user_uuids), uuid.as_bytes(), decode_user)
    }

    /// As [`Cache::group_by_name_matched`].
    pub fn group_by_name_matched(
        &self,
        name: &str,
        case: Case,
    ) -> Result<Option<(Group<&'t str>, NameMatch)>> {
        let g = self.generation;
        self.by_any_name((&g.groups, &g.groups_folded), name, case, decode_group, false)
    }

    /// As [`Cache::group_by_gid`].
    pub fn group_by_gid(&self, gid: u32) -> Result<Option<Group<&'t str>>> {
        let g = self.generation;
        self.by_key((&g.groups, &g.gids), &gid.to_be_bytes(), decode_group)
    }

    /// As [`Cache::group_by_sid`].
    pub fn group_by_sid(&self, sid: &Sid) -> Result<Option<Group<&'t str>>> {
        let g = self.generation;
        self.by_sid(
            (&g.groups, &g.group_sids, &g.user_sids, &g.group_history),
            sid,
            decode_group,
        )
    }

    /// As [`Cache::group_by_uuid`].
    pub fn group_by_uuid(&self, uuid: &Uuid) -> Result<Option<Group<&'t str>>> {
        let g = self.generation;
        self.by_key((&g.groups, &g.group_uuids), uuid.as_bytes(), decode_group)
    }

    /// As [`Cache::gids_of`].
    pub fn gids_of(&self, member: &str) -> Result<Vec<u32>> {
        if member.is_empty() {
            return Ok(Vec::new());
        }
        let g = self.generation;
        let Some(set) = self.txn.get(&g.memberships, name_key(member))? else {
            return Ok(Vec::new());
        };
        let gids = self
            .txn
            .get(&g.gid_sets, set)?
            .ok_or(Error::Record("a member whose gid set is missing"))?;
        Ok(truenas_xdr::from_bytes_with(gids, Strictness::Strict)?)
    }

    /// The users of a page, as [`Cache::users`]. Each is read as the iterator comes to it, and the iterator
    /// ends behind the first error that it gives.
    pub fn users<'p>(
        &self,
        page: &Page<'p>,
    ) -> Result<impl Iterator<Item = Result<User<&'t str>>> + use<'t, 'p>> {
        self.page(&self.generation.users, page, decode_user)
    }

    /// The groups of a page, as [`Cache::groups`]. Each is read as the iterator comes to it, and the iterator
    /// ends behind the first error that it gives.
    pub fn groups<'p>(
        &self,
        page: &Page<'p>,
    ) -> Result<impl Iterator<Item = Result<Group<&'t str>>> + use<'t, 'p>> {
        self.page(&self.generation.groups, page, decode_group)
    }

    fn by_any_name<T: Named>(
        &self,
        dbs: (&Db, &Db),
        name: &str,
        case: Case,
        decode: fn(&'t [u8]) -> Result<T>,
        users: bool,
    ) -> Result<Option<(T, NameMatch)>> {
        if let Some(found) = by_name(self.txn, dbs, name, case, decode)? {
            return Ok(Some(found));
        }
        if !name.contains(['\\', '@']) {
            return Ok(None);
        }
        for (domain, kept) in forms(&self.cache.namings(self.txn)?, name, users) {
            if let Some(found) = by_name(self.txn, dbs, &kept, case, decode)?
                && found.0.domain() == domain
            {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }

    fn by_sid<T>(
        &self,
        (db, index, other, then): (&Db, &Db, &Db, &Db),
        sid: &Sid,
        decode: fn(&'t [u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        let (txn, key) = (self.txn, sid.to_bytes());
        let name = match txn.get(index, &key)? {
            Some(name) => Some(name),
            None if txn.contains_key(other, &key)? => None,
            None if txn.contains_key(&self.generation.unserved, &key)? => None,
            None => txn.get(then, &key)?,
        };
        self.named(db, name, decode)
    }

    fn by_key<T>(
        &self,
        (db, index): (&Db, &Db),
        key: &[u8],
        decode: fn(&'t [u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        self.named(db, self.txn.get(index, key)?, decode)
    }

    fn named<T>(&self, db: &Db, name: Option<&[u8]>, decode: fn(&'t [u8]) -> Result<T>) -> Result<Option<T>> {
        match name {
            Some(name) => self.txn.get(db, name)?.map(decode).transpose(),
            None => Ok(None),
        }
    }

    fn page<'p, T: Named>(
        &self,
        db: &Db,
        page: &Page<'p>,
        decode: fn(&'t [u8]) -> Result<T>,
    ) -> Result<impl Iterator<Item = Result<T>> + use<'t, 'p, T>> {
        let Page { after, prefix, limit } = *page;
        let stem = &prefix.as_bytes()[..prefix.len().min(STEM)];
        let after = after
            .filter(|after| after.as_bytes() >= prefix.as_bytes())
            .map(name_key);
        let mut cursor = self.txn.cursor(db)?;
        let mut first = Some(resume(&mut cursor, stem, after.as_deref())?);
        let mut ended = false;
        let entries = iter::from_fn(move || {
            if ended {
                return None;
            }
            let found = match first.take() {
                Some(first) => Ok(first),
                None => cursor.next(),
            };
            let entry = match found {
                Ok(Some((key, value))) if key.starts_with(stem) => Some(decode(value)),
                Ok(_) => None,
                Err(err) => Some(Err(err.into())),
            };
            ended = !matches!(entry, Some(Ok(_)));
            entry
        });
        let within = move |entry: &Result<T>| match entry {
            Ok(entry) => entry.name().starts_with(prefix),
            Err(_) => true,
        };
        Ok(entries.filter(within).take(limit))
    }
}

fn nul<'t>(texts: impl IntoIterator<Item = (&'static str, &'t str)>) -> Option<&'static str> {
    texts
        .into_iter()
        .find(|(_, text)| text.contains('\0'))
        .map(|(field, _)| field)
}

fn refuse_nul<'t>(
    domain: &str,
    entry: &str,
    texts: impl IntoIterator<Item = (&'static str, &'t str)>,
) -> Result<()> {
    match nul(texts) {
        None => Ok(()),
        Some(field) => Err(Error::Mapping {
            domain: domain.to_owned(),
            entry: entry.to_owned(),
            reason: format!("its {field} holds a NUL"),
        }),
    }
}

fn user_texts(user: &User) -> impl Iterator<Item = (&'static str, &str)> {
    [
        ("domain", user.domain.as_str()),
        ("name", user.name.as_str()),
        ("GECOS", user.gecos.as_str()),
        ("home", user.home.as_str()),
        ("shell", user.shell.as_str()),
    ]
    .into_iter()
    .chain(user.display_name.as_deref().map(|name| ("display name", name)))
    .chain(
        user.principal
            .as_deref()
            .map(|principal| ("principal", principal)),
    )
    .chain(unique_id(&user.identity).map(|id| ("ipaUniqueID", id)))
}

fn group_texts(group: &Group) -> impl Iterator<Item = (&'static str, &str)> {
    [("domain", group.domain.as_str()), ("name", group.name.as_str())]
        .into_iter()
        .chain(unique_id(&group.identity).map(|id| ("ipaUniqueID", id)))
}

fn unique_id(identity: &Identity) -> Option<&str> {
    match identity {
        Identity::Ipa { unique_id, .. } => unique_id.as_deref(),
        Identity::Ad { .. } | Identity::Ldap { .. } => None,
    }
}

fn sid_record(sid: &Sid) -> Bounded<VarOpaqueCow<'static>, SID_LEN> {
    Bounded(VarOpaqueCow(Cow::Owned(sid.to_bytes())))
}

fn sid_of(record: &Bounded<VarOpaqueCow<'_>, SID_LEN>) -> Result<Sid> {
    Sid::from_bytes(&record.0.0).map_err(|_| Error::Record("a SID that does not decode"))
}

fn identity_record(identity: &Identity) -> IdentityRecord<'_> {
    match identity {
        Identity::Ad { sid, guid, history } => IdentityRecord::Ad {
            object_sid: sid_record(sid),
            object_guid: FixedOpaque(*guid),
            sid_history: history.iter().map(sid_record).collect(),
        },
        Identity::Ipa { unique_id, sid } => IdentityRecord::Ipa {
            unique_id: unique_id.as_deref(),
            nt_sid: sid.as_ref().map(sid_record),
        },
        Identity::Ldap { entry_uuid } => IdentityRecord::Ldap {
            entry_uuid: entry_uuid.map(FixedOpaque),
        },
    }
}

fn identity(record: &IdentityRecord<'_>) -> Result<Identity> {
    Ok(match record {
        IdentityRecord::Ad {
            object_sid,
            object_guid,
            sid_history,
        } => Identity::Ad {
            sid: sid_of(object_sid)?,
            guid: object_guid.0,
            history: sid_history.iter().map(sid_of).collect::<Result<_>>()?,
        },
        IdentityRecord::Ipa { unique_id, nt_sid } => Identity::Ipa {
            unique_id: unique_id.map(str::to_owned),
            sid: nt_sid.as_ref().map(sid_of).transpose()?,
        },
        IdentityRecord::Ldap { entry_uuid } => Identity::Ldap {
            entry_uuid: entry_uuid.map(|uuid| uuid.0),
        },
    })
}

fn encode_user(user: &User) -> Result<Vec<u8>> {
    Ok(truenas_xdr::to_bytes(&UserRecord {
        domain: &user.domain,
        name: &user.name,
        uid: user.uid,
        gid: user.gid,
        gecos: &user.gecos,
        home: &user.home,
        shell: &user.shell,
        display_name: user.display_name.as_deref(),
        principal: user.principal.as_deref(),
        identity: identity_record(&user.identity),
    })?)
}

fn encode_group(group: &Group) -> Result<Vec<u8>> {
    Ok(truenas_xdr::to_bytes(&GroupRecord {
        domain: &group.domain,
        name: &group.name,
        gid: group.gid,
        members: group.members.iter().map(String::as_str).collect(),
        identity: identity_record(&group.identity),
    })?)
}

fn folded_record(value: &[u8]) -> Result<(&[u8], &[u8])> {
    value
        .split_at_checked(size_of::<u32>())
        .ok_or(Error::Record("a folded name that is cut off"))
}

fn by_name<'t, T: Named>(
    txn: &'t ReadTxn<'_>,
    (db, folded): (&Db, &Db),
    name: &str,
    case: Case,
    decode: fn(&'t [u8]) -> Result<T>,
) -> Result<Option<(T, NameMatch)>> {
    if name.is_empty() {
        return Ok(None);
    }
    if let Some(bytes) = txn.get(db, name_key(name))? {
        return decode(bytes).map(|found| Some((found, NameMatch::Exact)));
    }
    let wanted = folded_key(name);
    if let Some(value) = txn.get(folded, &wanted)? {
        let (_, key) = folded_record(value)?;
        let bytes = txn
            .get(db, key)?
            .ok_or(Error::Record("an alias whose entry is missing"))?;
        return decode(bytes).map(|found| Some((found, NameMatch::Exact)));
    }
    if case == Case::Sensitive {
        return Ok(None);
    }
    let start = &wanted[..DIGEST_LEN];
    let mut matches = Vec::new();
    let mut cursor = txn.cursor(folded)?;
    let mut at = cursor.seek(start)?;
    while let Some((key, value)) = at {
        if !key.starts_with(start) {
            break;
        }
        let (kind, key) = folded_record(value)?;
        if (case == Case::Insensitive || kind == DS_AD.to_be_bytes()) && !matches.contains(&key) {
            matches.push(key);
        }
        at = cursor.next()?;
    }
    let mut found = Vec::with_capacity(matches.len());
    for key in matches {
        let bytes = txn
            .get(db, key)?
            .ok_or(Error::Record("a folded name whose entry is missing"))?;
        found.push(decode(bytes)?);
    }
    match found.len() {
        0 | 1 => Ok(found.pop().map(|found| {
            let matched = if found.name().eq_ignore_ascii_case(name) {
                NameMatch::AsciiCase
            } else {
                NameMatch::Folded
            };
            (found, matched)
        })),
        _ => {
            let mut matches: Vec<String> = found.iter().map(|entry| entry.name().to_owned()).collect();
            matches.sort_unstable();
            Err(Error::Ambiguous {
                name: name.to_owned(),
                matches,
            })
        }
    }
}

fn forms(namings: &[Naming], name: &str, users: bool) -> Vec<(String, String)> {
    let mut forms = Vec::new();
    for naming in namings {
        let domain = naming.domain.as_str();
        match &naming.kind {
            NamingKind::Ad { netbios, realm, bare } => {
                let kept = |account: &str| {
                    if *bare {
                        account.to_owned()
                    } else {
                        format!("{netbios}\\{account}")
                    }
                };
                if let Some((prefix, account)) = name.split_once('\\')
                    && (prefix.eq_ignore_ascii_case(netbios) || prefix.eq_ignore_ascii_case(domain))
                {
                    forms.push((domain.to_owned(), kept(account)));
                }
                if users
                    && let Some((account, namespace)) = name.split_once('@')
                    && (namespace.eq_ignore_ascii_case(domain) || namespace.eq_ignore_ascii_case(realm))
                {
                    forms.push((domain.to_owned(), kept(account)));
                }
            }
            NamingKind::Ipa | NamingKind::Ldap => {
                if let Some((bare, suffix)) = name.rsplit_once('@')
                    && suffix.eq_ignore_ascii_case(domain)
                {
                    forms.push((domain.to_owned(), bare.to_owned()));
                }
                if naming.kind == NamingKind::Ipa
                    && let Some((prefix, bare)) = name.split_once('\\')
                    && prefix.eq_ignore_ascii_case(domain)
                {
                    forms.push((domain.to_owned(), bare.to_owned()));
                }
            }
        }
    }
    forms
}

fn encode_domains(domains: &[Naming]) -> Result<Vec<u8>> {
    let mut records = Vec::with_capacity(domains.len());
    for naming in domains {
        let domain = naming.domain.as_str();
        refuse_nul(domain, domain, [("name", domain)])?;
        let kind = match &naming.kind {
            NamingKind::Ad { netbios, realm, bare } => {
                refuse_nul(
                    domain,
                    domain,
                    [("NetBIOS name", netbios.as_str()), ("realm", realm.as_str())],
                )?;
                NamingRecord::Ad {
                    netbios,
                    realm,
                    bare: *bare,
                }
            }
            NamingKind::Ipa => NamingRecord::Ipa,
            NamingKind::Ldap => NamingRecord::Ldap,
        };
        records.push(DomainRecord { domain, naming: kind });
    }
    Ok(truenas_xdr::to_bytes(&records)?)
}

fn decode_domains(bytes: &[u8]) -> Result<Vec<Naming>> {
    let records: Vec<DomainRecord<'_>> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(records
        .into_iter()
        .map(|record| Naming {
            domain: record.domain.to_owned(),
            kind: match record.naming {
                NamingRecord::Ad { netbios, realm, bare } => NamingKind::Ad {
                    netbios: netbios.to_owned(),
                    realm: realm.to_owned(),
                    bare,
                },
                NamingRecord::Ipa => NamingKind::Ipa,
                NamingRecord::Ldap => NamingKind::Ldap,
            },
        })
        .collect())
}

fn decode_user(bytes: &[u8]) -> Result<User<&str>> {
    let record: UserRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(User {
        domain: record.domain,
        name: record.name,
        uid: record.uid,
        gid: record.gid,
        gecos: record.gecos,
        home: record.home,
        shell: record.shell,
        display_name: record.display_name,
        principal: record.principal,
        identity: identity(&record.identity)?,
    })
}

fn decode_group(bytes: &[u8]) -> Result<Group<&str>> {
    let record: GroupRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(Group {
        domain: record.domain,
        name: record.name,
        gid: record.gid,
        members: record.members,
        identity: identity(&record.identity)?,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use truenas_mdb::{Db, Env};
    use truenas_rds_common::sid::Sid;

    use super::{
        Account, Cache, Case, GROUPS_FOLDED, META, META_GENERATION, META_VERSION, Member, NameMatch, Naming,
        NamingKind, Page, Staged, Staging, USERS, USERS_FOLDED, VERSION, decode_group, decode_user,
        encode_group, encode_user, options, write,
    };
    use crate::error::Error;
    use crate::mirror::State;
    use crate::model::{Group, Identity, User, Uuid};
    use openssl::sha::sha256;

    fn sid(text: &str) -> Sid {
        text.parse().unwrap()
    }

    fn user(name: &str, uid: u32, sid_text: Option<&str>) -> User {
        User {
            domain: "d".to_owned(),
            name: name.to_owned(),
            uid,
            gid: 100,
            gecos: String::new(),
            home: format!("/home/{name}"),
            shell: "/bin/sh".to_owned(),
            display_name: None,
            principal: None,
            identity: Identity::Ipa {
                unique_id: None,
                sid: sid_text.map(sid),
            },
        }
    }

    fn group(name: &str, gid: u32) -> Group {
        Group {
            domain: "d".to_owned(),
            name: name.to_owned(),
            gid,
            members: vec!["a1".to_owned()],
            identity: Identity::Ipa {
                unique_id: None,
                sid: Some(sid(&format!("S-1-5-21-1-{gid}"))),
            },
        }
    }

    fn ad(name: &str, uid: u32) -> User {
        User {
            identity: Identity::Ad {
                sid: sid(&format!("S-1-5-21-1-{uid}")),
                guid: u128::from(uid).to_be_bytes(),
                history: Vec::new(),
            },
            ..user(name, uid, None)
        }
    }

    fn ldap(name: &str, uid: u32) -> User {
        User {
            identity: Identity::Ldap { entry_uuid: None },
            ..user(name, uid, None)
        }
    }

    fn naming(domain: &str) -> Naming {
        Naming {
            domain: domain.to_owned(),
            kind: NamingKind::Ldap,
        }
    }

    fn names(users: Vec<User>) -> Vec<String> {
        users.into_iter().map(|user| user.name).collect()
    }

    fn ad_user() -> User {
        User {
            domain: "d".to_owned(),
            name: "D\\u".to_owned(),
            uid: 0x0102_0304,
            gid: 5,
            gecos: String::new(),
            home: "/h".to_owned(),
            shell: "/s".to_owned(),
            display_name: None,
            principal: None,
            identity: Identity::Ad {
                sid: sid("S-1-5-32-544"),
                guid: [
                    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
                    0x1f,
                ],
                history: Vec::new(),
            },
        }
    }

    /// [MS-DTYP] 2.3.4.3.
    #[test]
    fn found_by_uuid() {
        // RFC 4122 §3 and [MS-DTYP] 2.3.4.2.
        let example = "f81d4fae-7dec-11d0-a765-00a0c91e6bf6";
        let packet = [
            0xae, 0x4f, 0x1d, 0xf8, 0xec, 0x7d, 0xd0, 0x11, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e, 0x6b, 0xf6,
        ];
        let uuid = |text: &str| text.parse::<Uuid>().unwrap();
        let (ipa, ldap, kept) = (
            "00000000-0000-4000-8000-000000000002",
            "00000000-0000-4000-8000-000000000004",
            "00000000-0000-4000-8000-000000000010",
        );
        let unique_id = |text: &str| Identity::Ipa {
            unique_id: Some(text.to_owned()),
            sid: None,
        };
        let entry_uuid = |text: &str| Identity::Ldap {
            entry_uuid: Some(*uuid(text).as_bytes()),
        };
        let users = [
            User {
                identity: Identity::Ad {
                    sid: sid("S-1-5-21-1-1104"),
                    guid: packet,
                    history: Vec::new(),
                },
                ..user("a", 1, None)
            },
            User {
                identity: unique_id(ipa),
                ..user("i", 2, None)
            },
            User {
                identity: unique_id("autogenerate"),
                ..user("n", 3, None)
            },
            User {
                identity: entry_uuid(ldap),
                ..user("l", 4, None)
            },
        ];
        let groups = [Group {
            identity: entry_uuid(kept),
            ..group("g", 10)
        }];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &users, &groups, &[naming("d")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let user_named = |text: &str| cache.user_by_uuid(&uuid(text)).unwrap().map(|user| user.name);
        assert_eq!(user_named(example).as_deref(), Some("a"));
        assert_eq!(user_named(ipa).as_deref(), Some("i"));
        assert_eq!(user_named(ldap).as_deref(), Some("l"));
        assert_eq!(cache.user_by_uuid(&Uuid::from_bytes(packet)).unwrap(), None);
        let group = cache.group_by_uuid(&uuid(kept)).unwrap();
        assert_eq!(group.map(|group| group.name).as_deref(), Some("g"));
        assert_eq!(cache.group_by_uuid(&uuid(example)).unwrap(), None);
        assert_eq!(user_named(kept), None);
        assert!(cache.user_by_name("n", Case::Sensitive).unwrap().is_some());

        for apart in [false, true] {
            let path = dir.path().join(format!("shared-{apart}"));
            let mut staging = finest(&path);
            let shared = |name: &str, uid: u32| {
                let user = User {
                    identity: entry_uuid(ldap),
                    ..user(name, uid, None)
                };
                by_dn(&format!("uid={name}"), user)
            };
            let (first, second) = (shared("f", 7), shared("s", 8));
            if apart {
                staging.add_users(&[first], &[]).unwrap();
                staging.add_users(&[second], &[]).unwrap();
            } else {
                staging.add_users(&[first, second], &[]).unwrap();
            }
            staging.index_users().unwrap();
            staging.end_domain().unwrap();
            staging.finish().unwrap();
            assert_eq!(
                passed(&mut staging),
                owned([
                    ("d", "f", "its UUID is also that of s"),
                    ("d", "s", "its UUID is also that of f")
                ])
            );
        }
    }

    #[test]
    fn lookups_and_pages() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let users = [
            user("a3", 3, None),
            user("a1", 1, Some("S-1-5-21-1-1001")),
            user("b1", 6, None),
            user("a2", 2, None),
            user("a5", 5, None),
            user("a4", 4, None),
        ];
        write(&path, &users, &[group("g", 10)], &[naming("d"), naming("e")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(cache.domains().unwrap(), ["d", "e"]);
        assert_eq!(
            cache.user_by_name("a1", Case::Sensitive).unwrap(),
            Some(users[1].clone())
        );
        assert_eq!(cache.user_by_uid(6).unwrap(), Some(users[2].clone()));
        assert_eq!(
            cache.user_by_sid(&sid("S-1-5-21-1-1001")).unwrap(),
            Some(users[1].clone())
        );
        assert_eq!(cache.user_by_name("a6", Case::Sensitive).unwrap(), None);
        assert_eq!(cache.user_by_uid(7).unwrap(), None);
        assert_eq!(cache.user_by_sid(&sid("S-1-5-21-1-10")).unwrap(), None);
        assert_eq!(cache.group_by_gid(10).unwrap(), Some(group("g", 10)));
        assert_eq!(
            cache.group_by_sid(&sid("S-1-5-21-1-10")).unwrap(),
            Some(group("g", 10))
        );
        assert_eq!(
            cache.group_by_name("g", Case::Sensitive).unwrap(),
            Some(group("g", 10))
        );

        let page = |after, prefix, limit| Page { after, prefix, limit };
        assert_eq!(names(cache.users(&page(None, "a", 2)).unwrap()), ["a1", "a2"]);
        assert_eq!(
            names(cache.users(&page(Some("a2"), "a", 2)).unwrap()),
            ["a3", "a4"]
        );
        assert_eq!(names(cache.users(&page(Some("a4"), "a", 2)).unwrap()), ["a5"]);
        assert_eq!(
            names(cache.users(&page(Some("a5"), "a", 2)).unwrap()),
            Vec::<String>::new()
        );
        assert_eq!(names(cache.users(&page(Some("a5"), "", 9)).unwrap()), ["b1"]);
        assert_eq!(
            names(cache.users(&page(Some("a0"), "", 2)).unwrap()),
            ["a1", "a2"]
        );
        assert_eq!(names(cache.users(&page(None, "", 100)).unwrap()).len(), 6);
        assert_eq!(cache.groups(&page(None, "", 9)).unwrap(), [group("g", 10)]);
    }

    fn finest(path: &std::path::Path) -> Staging {
        let mut staging = Staging::begin(path).unwrap();
        staging.chunk = 1;
        staging.flatten = 1;
        staging.held = 1;
        staging
    }

    fn by_dn(dn: &str, user: User) -> (String, User) {
        (dn.to_owned(), user)
    }

    fn staged(dn: &str, group: Option<Group>, members: &[&str]) -> Staged {
        Staged {
            dn: dn.to_owned(),
            group: group.map(|group| Group {
                members: Vec::new(),
                ..group
            }),
            members: members.iter().map(|dn| Member::Dn((*dn).to_owned())).collect(),
            primaries_of: None,
            aliases: Vec::new(),
        }
    }

    fn all() -> Page<'static> {
        Page {
            limit: usize::MAX,
            ..Page::default()
        }
    }

    fn live(env: &Env, name: &str) -> Db {
        let meta = Db::open(env, META).unwrap();
        let generation = env
            .read(|txn| Ok(txn.get(&meta, META_GENERATION)?.unwrap().to_vec()))
            .unwrap();
        Db::open(env, &format!("{name}.{}", generation[3])).unwrap()
    }

    fn held(env: &Env, name: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        let held = live(env, name).iter().unwrap();
        held.collect::<truenas_mdb::Result<_>>().unwrap()
    }

    fn memberships(path: &std::path::Path) -> Vec<(Vec<u8>, Vec<u8>)> {
        let env = Env::open_with(path, &options()).unwrap();
        let sets: HashMap<_, _> = held(&env, super::GID_SETS).into_iter().collect();
        let members = held(&env, super::MEMBERSHIPS).into_iter();
        members
            .map(|(member, set)| (member, sets[&set].clone()))
            .collect()
    }

    fn stale<T: std::fmt::Debug>(read: crate::error::Result<T>) -> std::path::PathBuf {
        match read {
            Err(Error::Stale(path)) => path,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn members_through_nesting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let users = ["v", "w", "x", "y", "z"].map(|name| {
            by_dn(
                &format!("uid={name}"),
                user(name, name.as_bytes()[0].into(), None),
            )
        });
        staging.add_users(&users, &[]).unwrap();
        staging.index_users().unwrap();
        staging
            .add_groups(
                &[
                    staged("cn=a", Some(group("a", 1)), &["uid=x", "cn=contact", "cn=b"]),
                    staged("cn=b", Some(group("b", 2)), &["uid=y", "cn=c"]),
                    staged("cn=c", Some(group("c", 3)), &["uid=z", "uid=x", "cn=a"]),
                    staged("cn=e", None, &["uid=w"]),
                ],
                &[],
            )
            .unwrap();
        staging
            .add_groups(
                &[
                    staged("cn=e", None, &["uid=v"]),
                    staged("cn=d", Some(group("d", 4)), &["cn=e"]),
                    staged("cn=q", Some(group("q", 5)), &[]),
                ],
                &[],
            )
            .unwrap();
        assert_eq!(staging.end_domain().unwrap(), (5, 5));
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let members: Vec<(String, Vec<String>)> = cache
            .groups(&all())
            .unwrap()
            .into_iter()
            .map(|group| (group.name, group.members))
            .collect();
        let held = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            members,
            [
                ("a".to_owned(), held(&["x", "y", "z"])),
                ("b".to_owned(), held(&["x", "y", "z"])),
                ("c".to_owned(), held(&["x", "y", "z"])),
                ("d".to_owned(), held(&["w"])),
                ("q".to_owned(), held(&[])),
            ]
        );
    }

    /// The store's layout in the crate doc: `memberships` holds the number of a set for each member, and
    /// `gid_sets` holds that set as a count and the gids in rising order. They are the gids of the groups
    /// that list the member at any depth, and a name that begins another finds only its own.
    #[test]
    fn the_gids_of_a_member() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let users = [("a", 1), ("ab", 2), ("abc", 3), ("b", 4)]
            .map(|(name, uid)| by_dn(&format!("uid={name}"), user(name, uid, None)));
        staging.add_users(&users, &[]).unwrap();
        staging.index_users().unwrap();
        staging
            .add_groups(
                &[
                    staged("cn=few", Some(group("few", 256)), &["uid=abc", "uid=ab"]),
                    staged("cn=big", Some(group("big", 65_536)), &["uid=ab"]),
                    staged("cn=low", Some(group("low", 2)), &["uid=ab", "uid=a"]),
                ],
                &[],
            )
            .unwrap();
        staging
            .add_groups(
                &[
                    staged("cn=ten", Some(group("ten", 10)), &["cn=few"]),
                    staged("cn=top", Some(group("top", 16_777_216)), &["uid=b", "cn=ten"]),
                    staged("cn=none", Some(group("none", 7)), &[]),
                ],
                &[],
            )
            .unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let held = |member: &str, gids: &[[u8; 4]]| (member.as_bytes().to_vec(), gids.concat());
        assert_eq!(
            memberships(&path),
            [
                held("a", &[[0, 0, 0, 1], [0, 0, 0, 2]]),
                held(
                    "ab",
                    &[
                        [0, 0, 0, 5],
                        [0, 0, 0, 2],
                        [0, 0, 0, 10],
                        [0, 0, 1, 0],
                        [0, 1, 0, 0],
                        [1, 0, 0, 0],
                    ]
                ),
                held("abc", &[[0, 0, 0, 3], [0, 0, 0, 10], [0, 0, 1, 0], [1, 0, 0, 0]]),
                held("b", &[[0, 0, 0, 1], [1, 0, 0, 0]]),
            ]
        );
        let cache = Cache::open(&path).unwrap();
        let gids = |member: &str| cache.gids_of(member).unwrap();
        assert_eq!(gids("ab"), [2, 10, 256, 65_536, 16_777_216]);
        assert_eq!(gids("a"), [2]);
        assert_eq!(gids("abc"), [10, 256, 16_777_216]);
        assert_eq!(gids("b"), [16_777_216]);
        for none in ["", "c", "abcd", "few", "none"] {
            assert_eq!(gids(none), [0u32; 0], "{none}");
        }
    }

    /// The store in the crate doc: the members that the same groups list have one set between them, and those
    /// of two ranges of names have none. What a build stages of the sets is gone once it has written them.
    #[test]
    fn members_of_the_same_groups_share_a_set() {
        let dir = tempfile::tempdir().unwrap();
        let names = ["u1", "u2", "u3", "u4", "u5"];
        let users = names.map(|name| by_dn(name, user(name, name.as_bytes()[1].into(), None)));
        let groups = [
            staged("all", Some(group("all", 1)), &names),
            staged("odd", Some(group("odd", 2)), &["u1", "u3", "u5"]),
            staged("one", Some(group("one", 3)), &["u5"]),
        ];
        for (held_at_once, sets) in [(super::MEMBER_BYTES, 3), (300, 5), (1, 5)] {
            let path = dir.path().join(format!("cache-{held_at_once}"));
            let mut staging = Staging::begin(&path).unwrap();
            staging.held = held_at_once;
            staging.add_users(&users, &[]).unwrap();
            staging.index_users().unwrap();
            staging.add_groups(&groups, &[]).unwrap();
            staging.end_domain().unwrap();
            staging.finish().unwrap();
            let kept = |db: &Db| db.stat().unwrap().entries;
            assert_eq!(kept(&staging.generation.gid_sets), sets, "{held_at_once}");
            assert_eq!(kept(&staging.stage.links), 0, "{held_at_once}");
            staging.commit(&[], &[], &[]).unwrap();
            let cache = Cache::open(&path).unwrap();
            assert_eq!(
                names.map(|name| cache.gids_of(name).unwrap()),
                [vec![1, 2], vec![1], vec![1, 2], vec![1], vec![1, 2, 3]],
                "{held_at_once}"
            );
        }
    }

    /// The docs of [`Cache::gids_of`]: a name that no group lists has no gids. An empty name is one, whatever
    /// account of a group has it, and the group's other members keep their gids.
    #[test]
    fn a_member_with_an_empty_name_has_no_gids() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let account = |name: &str| super::Account {
            dn: format!("uid={name}"),
            name: name.to_owned(),
            user: None,
            member: true,
            primary: None,
            aliases: Vec::new(),
        };
        staging.add_accounts(&[account(""), account("ann")], &[]).unwrap();
        staging.index_users().unwrap();
        staging
            .add_groups(&[staged("cn=g", Some(group("g", 10)), &["uid=", "uid=ann"])], &[])
            .unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(cache.gids_of("").unwrap(), [0u32; 0]);
        assert_eq!(cache.gids_of("ann").unwrap(), [10]);
    }

    #[test]
    fn a_member_whose_set_is_missing_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &[], &[group("g", 10)], &[]).unwrap();
        let env = Env::open_with(&path, &options()).unwrap();
        live(&env, super::GID_SETS).clear().unwrap();
        let read = Cache::open(&path).unwrap().gids_of("a1");
        assert!(
            matches!(read, Err(Error::Record("a member whose gid set is missing"))),
            "{read:?}"
        );
    }

    /// The names' keys in the crate doc: a member's name of up to 506 bytes is its key in `memberships`, and
    /// a longer one's key is its first 473 bytes, the byte 0xFF and its SHA-256.
    #[test]
    fn the_gids_of_a_member_with_a_long_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let (whole, cut) = ("w".repeat(506), "w".repeat(507));
        let shared = "l".repeat(590);
        let (first, second) = (format!("{shared}0123456789"), format!("{shared}9876543210"));
        let listing = |name: &str, gid: u32, members: &[&str]| Group {
            members: members.iter().map(|member| (*member).to_owned()).collect(),
            ..group(name, gid)
        };
        let groups = [
            listing("g1", 1, &[&whole, &first]),
            listing("g2", 2, &[&cut, &second]),
            listing("g3", 3, &[&whole, &cut, &first, &second]),
        ];
        write(&path, &[], &groups, &[]).unwrap();
        let cut_key = |name: &str| [&name.as_bytes()[..473], &[0xff], &sha256(name.as_bytes())].concat();
        let held = |key: Vec<u8>, gid: u8| (key, vec![0, 0, 0, 2, 0, 0, 0, gid, 0, 0, 0, 3]);
        let mut expected = [
            held(whole.clone().into_bytes(), 1),
            held(cut_key(&cut), 2),
            held(cut_key(&first), 1),
            held(cut_key(&second), 2),
        ];
        expected.sort();
        assert_eq!(memberships(&path), expected);
        let cache = Cache::open(&path).unwrap();
        let gids = |member: &str| cache.gids_of(member).unwrap();
        assert_eq!(gids(&whole), [1, 3]);
        assert_eq!(gids(&cut), [2, 3]);
        assert_eq!(gids(&first), [1, 3]);
        assert_eq!(gids(&second), [2, 3]);
        for none in ["w".repeat(505), "w".repeat(508), shared] {
            assert_eq!(gids(&none), [0u32; 0], "{}", none.len());
        }
    }

    #[test]
    fn domains_are_staged_apart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        for (name, uid, group_name, gid) in [("a1", 1, "ga", 10), ("b1", 2, "gb", 20)] {
            staging
                .add_users(&[by_dn("uid=u", user(name, uid, None))], &[])
                .unwrap();
            staging.index_users().unwrap();
            staging
                .add_groups(&[staged("cn=g", Some(group(group_name, gid)), &["uid=u"])], &[])
                .unwrap();
            assert_eq!(staging.end_domain().unwrap(), (1, 1));
        }
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let members = |name| {
            cache
                .group_by_name(name, Case::Sensitive)
                .unwrap()
                .unwrap()
                .members
        };
        assert_eq!(members("ga"), ["a1"]);
        assert_eq!(members("gb"), ["b1"]);
    }

    #[test]
    fn runs_merge_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        for names in [["c", "f"], ["a", "e"], ["b", "d"]] {
            let users = names.map(|name| {
                by_dn(
                    &format!("uid={name}"),
                    user(name, 200 - u32::from(name.as_bytes()[0]), None),
                )
            });
            staging.add_users(&users, &[]).unwrap();
        }
        staging.index_users().unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(
            names(cache.users(&all()).unwrap()),
            ["a", "b", "c", "d", "e", "f"]
        );
        for name in ["a", "b", "c", "d", "e", "f"] {
            let uid = 200 - u32::from(name.as_bytes()[0]);
            assert_eq!(cache.user_by_uid(uid).unwrap().unwrap().name, name);
        }
    }

    /// [MS-LSAT] 3.1.1.1.7: a SID of an entry's history finds the entry, after the SIDs that the entries hold
    /// as their own, and two entries that hold one SID in their histories are refused.
    #[test]
    fn found_by_a_sid_of_its_history() {
        let migrated = |name: &str, uid: u32, history: &[&str]| User {
            identity: Identity::Ad {
                sid: sid(&format!("S-1-5-21-1-{uid}")),
                guid: u128::from(uid).to_be_bytes(),
                history: history.iter().map(|text| sid(text)).collect(),
            },
            ..user(name, uid, None)
        };
        let users = [
            migrated("a", 1, &["S-1-5-21-9-1001"]),
            migrated("b", 2, &["S-1-5-21-1-1"]),
        ];
        let groups = [Group {
            identity: Identity::Ad {
                sid: sid("S-1-5-21-2-10"),
                guid: [10; 16],
                history: vec![sid("S-1-5-21-9-1010")],
            },
            ..group("g", 10)
        }];
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &users, &groups, &[naming("d")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let found = cache.user_by_sid(&sid("S-1-5-21-9-1001")).unwrap().unwrap();
        assert_eq!(found.name, "a");
        assert_eq!(found.identity.sid(), Some(&sid("S-1-5-21-1-1")));
        let own = cache.user_by_sid(&sid("S-1-5-21-1-1")).unwrap().unwrap();
        assert_eq!(own.name, "a");
        let group = cache.group_by_sid(&sid("S-1-5-21-9-1010")).unwrap().unwrap();
        assert_eq!(group.name, "g");
        assert_eq!(cache.user_by_sid(&sid("S-1-5-21-9-1010")).unwrap(), None);
        assert_eq!(cache.group_by_sid(&sid("S-1-5-21-9-1001")).unwrap(), None);

        let mut staging = finest(&dir.path().join("shared"));
        let first = by_dn("uid=f", migrated("f", 7, &["S-1-5-21-9-7"]));
        let second = by_dn("uid=s", migrated("s", 8, &["S-1-5-21-9-7"]));
        let twice = by_dn("uid=t", migrated("t", 9, &["S-1-5-21-9-9", "S-1-5-21-9-9"]));
        staging.add_users(&[first, second, twice], &[]).unwrap();
        assert_eq!(
            passed(&mut staging),
            owned([
                ("d", "f", "its SID is also that of s"),
                ("d", "s", "its SID is also that of f")
            ])
        );
    }

    fn passed(staging: &mut Staging) -> Vec<(String, String, String)> {
        staging
            .take_shared()
            .into_iter()
            .map(|(domain, passed)| (domain, passed.entry, passed.reason))
            .collect()
    }

    fn owned<const N: usize>(items: [(&str, &str, &str); N]) -> Vec<(String, String, String)> {
        items
            .map(|(domain, entry, reason)| (domain.to_owned(), entry.to_owned(), reason.to_owned()))
            .to_vec()
    }

    /// The records in the crate doc are keyed by name, id, SID and UUID: entries that share a key, within a
    /// batch or as the runs merge, are passed over and said so, a group leaves them out of its members, and
    /// every other entry is served.
    #[test]
    fn entries_that_share_a_key_are_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        for apart in [false, true] {
            let path = dir.path().join(format!("cache-{apart}"));
            let mut staging = finest(&path);
            let other = User {
                domain: "e".to_owned(),
                ..user("x", 31, None)
            };
            let users = [
                by_dn("uid=f", user("f", 7, None)),
                by_dn("uid=k", user("k", 8, None)),
                by_dn("uid=x", user("x", 30, None)),
                by_dn("uid=s", user("s", 7, None)),
                by_dn("uid=y", other),
            ];
            let groups = [
                staged("cn=g", Some(group("g", 10)), &["uid=f", "uid=s", "uid=k"]),
                staged("cn=h1", Some(group("h1", 20)), &["uid=k"]),
                staged("cn=h2", Some(group("h2", 20)), &[]),
            ];
            if apart {
                staging.add_users(&users[..3], &[]).unwrap();
                staging.add_users(&users[3..], &[]).unwrap();
                staging.index_users().unwrap();
                staging.add_groups(&groups[..2], &[]).unwrap();
                staging.add_groups(&groups[2..], &[]).unwrap();
            } else {
                staging.add_users(&users, &[]).unwrap();
                staging.index_users().unwrap();
                staging.add_groups(&groups, &[]).unwrap();
            }
            staging.end_domain().unwrap();
            staging.finish().unwrap();
            assert_eq!(
                passed(&mut staging),
                owned([
                    ("d", "x", "its name is also that of x"),
                    ("e", "x", "its name is also that of x"),
                    ("d", "f", "its uid is also that of s"),
                    ("d", "s", "its uid is also that of f"),
                    ("d", "h1", "its gid is also that of h2"),
                    ("d", "h2", "its gid is also that of h1"),
                ]),
                "{apart}"
            );
            let counts = staging.counts().unwrap();
            assert_eq!(counts, HashMap::from([("d".to_owned(), (1, 1))]), "{apart}");
            staging.commit(&[], &[], &[]).unwrap();
            let cache = Cache::open(&path).unwrap();
            assert_eq!(names(cache.users(&all()).unwrap()), ["k"], "{apart}");
            assert_eq!(cache.user_by_uid(7).unwrap(), None, "{apart}");
            let held = cache.group_by_name("g", Case::Sensitive).unwrap().unwrap();
            assert_eq!(held.members, ["k"], "{apart}");
            assert_eq!(cache.group_by_gid(20).unwrap(), None, "{apart}");
            assert_eq!(cache.gids_of("k").unwrap(), [10], "{apart}");
            for passed_over in ["f", "s", "x"] {
                assert_eq!(
                    cache.gids_of(passed_over).unwrap(),
                    [0u32; 0],
                    "{apart} {passed_over}"
                );
            }
        }
    }

    #[test]
    fn a_build_under_way() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &[user("old", 1, None)], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let mut staging = Staging::begin(&path).unwrap();
        staging
            .add_users(&[by_dn("uid=new", user("new", 2, None))], &[])
            .unwrap();
        assert_eq!(names(cache.users(&all()).unwrap()), ["old"]);
        assert!(matches!(Staging::begin(&path), Err(Error::Building(_))));
        drop(staging);
        assert_eq!(names(cache.users(&all()).unwrap()), ["old"]);
        write(&path, &[user("new", 2, None)], &[], &[]).unwrap();
        assert_eq!(names(cache.users(&all()).unwrap()), ["new"]);
        assert_eq!(cache.user_by_name("old", Case::Sensitive).unwrap(), None);
    }

    /// The docs of `Snapshot::users` and `Snapshot::groups`: a listing ends behind the first error that it
    /// gives.
    #[test]
    fn a_listing_ends_behind_its_first_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let users = [user("ann", 1, None), user("bo", 2, None), user("cy", 3, None)];
        write(&path, &users, &[group("g", 10), group("h", 11)], &[]).unwrap();
        let env = Env::open_with(&path, &options()).unwrap();
        let (held, groups) = (live(&env, USERS), live(&env, super::GROUPS));
        env.write(|txn| {
            txn.put(&held, b"bo", [0xff])?;
            txn.put(&groups, b"g", [0xff])
        })
        .unwrap();
        let cache = Cache::open(&path).unwrap();
        let listed = cache.read(|snapshot| {
            let users = snapshot.users(&all())?;
            let users = users.map(|user| user.ok().map(|user| user.name.to_owned()));
            let groups = snapshot.groups(&all())?;
            let groups = groups.map(|group| group.ok().map(|group| group.name.to_owned()));
            Ok::<_, Error>((users.collect::<Vec<_>>(), groups.collect::<Vec<_>>()))
        });
        assert_eq!(listed.unwrap(), (vec![Some("ann".to_owned()), None], vec![None]));
    }

    /// The docs of [`Cache::read`] and [`Snapshot`]: a build that is kept in the meantime changes nothing in
    /// a snapshot, an entry's texts are the store's own, and the cache itself is not asked within a read.
    #[test]
    fn a_snapshot_is_of_one_build() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let ann = user("ann", 1, Some("S-1-5-21-1-1001"));
        let users = [ann.clone(), user("bo", 2, None)];
        write(&path, &users, &[group("g", 10)], &[naming("d")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        cache
            .read(|snapshot| {
                let found = snapshot.user_by_uid(1)?.unwrap();
                std::thread::scope(|scope| {
                    scope.spawn(|| write(&path, &[user("cy", 3, None)], &[], &[naming("e")]).unwrap());
                });
                assert_eq!(User::from(found.clone()), ann);
                let again = snapshot.user_by_sid(&sid("S-1-5-21-1-1001"))?.unwrap();
                assert!(std::ptr::eq(again.name, found.name));
                let named = snapshot.user_by_name_matched("ann", Case::Sensitive)?;
                assert_eq!(named, Some((found, NameMatch::Exact)));
                let listed = snapshot.users(&all())?.map(|user| Ok(user?.name));
                assert_eq!(listed.collect::<Result<Vec<_>, Error>>()?, ["ann", "bo"]);
                let listed = snapshot.groups(&all())?.map(|found| Ok(Group::from(found?)));
                assert_eq!(listed.collect::<Result<Vec<_>, Error>>()?, [group("g", 10)]);
                assert_eq!(snapshot.gids_of("a1")?, [10]);
                assert_eq!(snapshot.domains()?, ["d"]);
                assert!(matches!(cache.user_by_uid(1), Err(Error::Store(_))));
                Ok::<_, Error>(())
            })
            .unwrap();
        assert_eq!(names(cache.users(&all()).unwrap()), ["cy"]);
        assert_eq!(cache.gids_of("a1").unwrap(), [0u32; 0]);
        assert_eq!(cache.domains().unwrap(), ["e"]);
    }

    /// The store in the crate doc: before another build can begin, one transaction names a build's
    /// generation, keeps what the derivation counted in each `domain_state` and clears `pending`, so what the
    /// next build changes in the mirror stays pending.
    #[test]
    fn the_commit_of_a_build_clears_pending() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let first = Staging::begin(&path).unwrap();
        let mirror = first.mirror().clone();
        mirror.set_state("d", &State::default()).unwrap();
        assert!(mirror.pending().unwrap());
        let counted = State {
            users: 1,
            groups: 2,
            ..State::default()
        };
        first
            .commit(&[], &[], &[("d".to_owned(), counted.clone())])
            .unwrap();
        assert!(!mirror.pending().unwrap());
        assert_eq!(mirror.state("d").unwrap(), Some(counted));
        let second = Staging::begin(&path).unwrap();
        second.mirror().set_state("e", &State::default()).unwrap();
        drop(second);
        assert!(mirror.pending().unwrap());
    }

    #[test]
    fn a_build_replaces_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let users = [user("a", 1, None), user("b", 2, None)];
        write(&path, &users, &[group("g", 10)], &[]).unwrap();
        write(&path, &[user("c", 3, None)], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let all = Page {
            limit: 9,
            ..Page::default()
        };
        assert_eq!(names(cache.users(&all).unwrap()), ["c"]);
        assert_eq!(cache.user_by_uid(1).unwrap(), None);
        assert_eq!(cache.gids_of("a1").unwrap(), [0u32; 0]);
        write(&path, &[user("c", 3, None)], &[group("h", 11)], &[]).unwrap();
        assert_eq!(cache.gids_of("a1").unwrap(), [11]);
    }

    /// The records in the crate doc hold no NUL in a text: an entry with one is passed over and said so, a
    /// group with one still gives its members to the groups that it is nested in, and a member's name with
    /// one is left out of its group.
    #[test]
    fn a_text_that_holds_a_nul_is_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let mut nul = user("n", 2, None);
        nul.gecos = "A\0B".to_owned();
        let principal = User {
            principal: Some("p\0@R".to_owned()),
            ..user("p", 3, None)
        };
        let users = [
            by_dn("uid=a", user("a", 1, None)),
            by_dn("uid=n", nul),
            by_dn("uid=p", principal),
        ];
        staging.add_users(&users, &[]).unwrap();
        staging.index_users().unwrap();
        let inner = Group {
            name: "inner\0".to_owned(),
            ..group("inner", 11)
        };
        let listed = Staged {
            members: vec![Member::Name("a".to_owned()), Member::Name("m\0".to_owned())],
            ..staged("cn=listed", Some(group("listed", 12)), &[])
        };
        staging
            .add_groups(
                &[
                    staged("cn=outer", Some(group("outer", 10)), &["cn=inner", "uid=n"]),
                    staged("cn=inner", Some(inner), &["uid=a"]),
                    listed,
                ],
                &[],
            )
            .unwrap();
        assert_eq!(staging.end_domain().unwrap(), (1, 2));
        let passed: Vec<(String, String)> = staging
            .take_passed_over()
            .into_iter()
            .map(|passed| (passed.entry, passed.reason))
            .collect();
        let expected = [
            ("n", "its GECOS holds a NUL"),
            ("p", "its principal holds a NUL"),
            ("inner\0", "its name holds a NUL"),
            ("listed", "its member \"m\\0\" holds a NUL"),
        ]
        .map(|(entry, reason)| (entry.to_owned(), reason.to_owned()));
        assert_eq!(passed, expected);
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(names(cache.users(&all()).unwrap()), ["a"]);
        let members: Vec<(String, Vec<String>)> = cache
            .groups(&all())
            .unwrap()
            .into_iter()
            .map(|group| (group.name, group.members))
            .collect();
        let held = |name: &str| (name.to_owned(), vec!["a".to_owned()]);
        assert_eq!(members, [held("listed"), held("outer")]);
    }

    /// RFC 4512 §5.1: an empty DN names the root DSE, which is no user or group, and an empty `memberUid`
    /// names no user, so an empty member value of either kind is no member, whichever reader gave it.
    #[test]
    fn an_empty_member_value_is_no_member() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        staging
            .add_users(&[by_dn("uid=a", user("a", 1, None))], &[])
            .unwrap();
        staging.index_users().unwrap();
        let listed = Staged {
            members: vec![
                Member::Dn(String::new()),
                Member::Dn("uid=a".to_owned()),
                Member::Name(String::new()),
                Member::Name("b".to_owned()),
            ],
            ..staged("cn=g", Some(group("g", 10)), &[])
        };
        staging.add_groups(&[listed], &[]).unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let held = cache.group_by_name("g", Case::Sensitive).unwrap().unwrap();
        assert_eq!(held.members, ["a", "b"]);
    }

    fn aliased(dn: &str, user: User, aliases: &[&str]) -> Account {
        Account {
            dn: dn.to_owned(),
            name: user.name.clone(),
            user: Some(user),
            member: true,
            primary: None,
            aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        }
    }

    fn aliased_group(dn: &str, group: Group, aliases: &[&str]) -> Staged {
        Staged {
            aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
            ..staged(dn, Some(group), &[])
        }
    }

    fn group_named_as(cache: &Cache, name: &str, case: Case) -> Option<String> {
        cache.group_by_name(name, case).unwrap().map(|group| group.name)
    }

    fn sorted(mut passed: Vec<(String, String, String)>) -> Vec<(String, String, String)> {
        passed.sort();
        passed
    }

    /// The store in the crate doc: a lookup by name finds an entry by an alias under each `Case` as it finds
    /// it by its name and gives the entry under its name, and a page lists each entry once, under its name.
    #[test]
    fn found_by_an_alias_in_each_case() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let accounts = [
            aliased("uid=jsmith", ldap("jsmith", 1), &["jdoe", "js", "jdoe", ""]),
            aliased("uid=jane", ldap("Jane", 2), &["jane", "Jane"]),
        ];
        staging.add_accounts(&accounts, &[]).unwrap();
        staging.index_users().unwrap();
        let admins = aliased_group("cn=admins", group("admins", 10), &["crew"]);
        staging.add_groups(&[admins], &[]).unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        assert_eq!(passed(&mut staging), []);
        assert_eq!(staging.take_passed_over(), []);
        staging.commit(&[naming("d")], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        for case in [Case::Daemon, Case::Sensitive, Case::Insensitive] {
            for alias in ["jdoe", "js"] {
                assert_eq!(
                    user_named(&cache, alias, case).as_deref(),
                    Some("jsmith"),
                    "{case:?}"
                );
            }
            assert_eq!(
                group_named_as(&cache, "crew", case).as_deref(),
                Some("admins"),
                "{case:?}"
            );
        }
        assert_eq!(
            user_named(&cache, "JDOE", Case::Insensitive).as_deref(),
            Some("jsmith")
        );
        assert_eq!(user_named(&cache, "JDOE", Case::Daemon), None);
        assert_eq!(user_named(&cache, "JDOE", Case::Sensitive), None);
        assert_eq!(
            user_named(&cache, "jane", Case::Sensitive).as_deref(),
            Some("Jane")
        );
        assert_eq!(
            user_named(&cache, "JANE", Case::Insensitive).as_deref(),
            Some("Jane")
        );
        assert_eq!(
            group_named_as(&cache, "CREW", Case::Insensitive).as_deref(),
            Some("admins")
        );
        assert_eq!(
            user_named(&cache, "jdoe@d", Case::Daemon).as_deref(),
            Some("jsmith")
        );
        assert_eq!(user_named(&cache, "", Case::Insensitive), None);
        assert_eq!(names(cache.users(&all()).unwrap()), ["Jane", "jsmith"]);
        let groups: Vec<String> = cache
            .groups(&all())
            .unwrap()
            .into_iter()
            .map(|group| group.name)
            .collect();
        assert_eq!(groups, ["admins"]);
    }

    /// The store in the crate doc: an alias that is another entry's name is dropped and reported, and both
    /// entries stay served, whether or not one batch holds both.
    #[test]
    fn a_name_beats_an_alias() {
        let dir = tempfile::tempdir().unwrap();
        for apart in [false, true] {
            let path = dir.path().join(format!("cache-{apart}"));
            let mut staging = finest(&path);
            let accounts = [
                aliased("uid=jdoe", ldap("jdoe", 1), &[]),
                aliased("uid=jsmith", ldap("jsmith", 2), &["jdoe", "smithy"]),
            ];
            let groups = [
                aliased_group("cn=ops", group("ops", 10), &[]),
                aliased_group("cn=staff", group("staff", 11), &["ops"]),
            ];
            if apart {
                staging.add_accounts(&accounts[..1], &[]).unwrap();
                staging.add_accounts(&accounts[1..], &[]).unwrap();
                staging.index_users().unwrap();
                staging.add_groups(&groups[..1], &[]).unwrap();
                staging.add_groups(&groups[1..], &[]).unwrap();
            } else {
                staging.add_accounts(&accounts, &[]).unwrap();
                staging.index_users().unwrap();
                staging.add_groups(&groups, &[]).unwrap();
            }
            staging.end_domain().unwrap();
            staging.finish().unwrap();
            assert_eq!(
                sorted(passed(&mut staging)),
                owned([
                    ("d", "jsmith", "its alias \"jdoe\" is also the name of jdoe"),
                    ("d", "staff", "its alias \"ops\" is also the name of ops"),
                ]),
                "{apart}"
            );
            staging.commit(&[], &[], &[]).unwrap();
            let cache = Cache::open(&path).unwrap();
            for (asked, case, found) in [
                ("jdoe", Case::Sensitive, "jdoe"),
                ("JDOE", Case::Insensitive, "jdoe"),
                ("jsmith", Case::Sensitive, "jsmith"),
                ("smithy", Case::Sensitive, "jsmith"),
            ] {
                assert_eq!(
                    user_named(&cache, asked, case).as_deref(),
                    Some(found),
                    "{apart} {asked}"
                );
            }
            assert_eq!(
                group_named_as(&cache, "OPS", Case::Insensitive).as_deref(),
                Some("ops")
            );
            assert_eq!(
                group_named_as(&cache, "staff", Case::Sensitive).as_deref(),
                Some("staff")
            );
        }
    }

    /// The store in the crate doc: an alias that two entries share is dropped from both and reported, and
    /// both stay served, whether or not one batch holds both.
    #[test]
    fn an_alias_that_two_entries_share() {
        let dir = tempfile::tempdir().unwrap();
        for apart in [false, true] {
            let path = dir.path().join(format!("cache-{apart}"));
            let mut staging = finest(&path);
            let accounts = [
                aliased("uid=a", ldap("a", 1), &["x", "ay"]),
                aliased("uid=b", ldap("b", 2), &["x"]),
            ];
            let groups = [
                aliased_group("cn=g", group("g", 10), &["y"]),
                aliased_group("cn=h", group("h", 11), &["y"]),
            ];
            if apart {
                staging.add_accounts(&accounts[..1], &[]).unwrap();
                staging.add_accounts(&accounts[1..], &[]).unwrap();
                staging.index_users().unwrap();
                staging.add_groups(&groups[..1], &[]).unwrap();
                staging.add_groups(&groups[1..], &[]).unwrap();
            } else {
                staging.add_accounts(&accounts, &[]).unwrap();
                staging.index_users().unwrap();
                staging.add_groups(&groups, &[]).unwrap();
            }
            staging.end_domain().unwrap();
            staging.finish().unwrap();
            assert_eq!(
                sorted(passed(&mut staging)),
                owned([
                    ("d", "a", "its alias \"x\" is also an alias of b"),
                    ("d", "b", "its alias \"x\" is also an alias of a"),
                    ("d", "g", "its alias \"y\" is also an alias of h"),
                    ("d", "h", "its alias \"y\" is also an alias of g"),
                ]),
                "{apart}"
            );
            staging.commit(&[], &[], &[]).unwrap();
            let cache = Cache::open(&path).unwrap();
            for case in [Case::Sensitive, Case::Insensitive] {
                assert_eq!(user_named(&cache, "x", case), None, "{apart}");
                assert_eq!(group_named_as(&cache, "y", case), None, "{apart}");
            }
            assert_eq!(user_named(&cache, "ay", Case::Sensitive).as_deref(), Some("a"));
            assert_eq!(names(cache.users(&all()).unwrap()), ["a", "b"]);
        }
    }

    /// The store in the crate doc: an alias that holds a NUL is dropped and reported, and an entry that is
    /// passed over, for a NUL in a text or for an id that another entry has too, takes its aliases with it.
    #[test]
    fn an_alias_that_cannot_be_served() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let gecos = User {
            gecos: "G\0".to_owned(),
            ..ldap("g", 2)
        };
        let accounts = [
            aliased("uid=n", ldap("n", 1), &["n\0x", "en"]),
            aliased("uid=g", gecos, &["gee"]),
            aliased("uid=s", ldap("s", 7), &["es"]),
            aliased("uid=t", ldap("t", 7), &["tee"]),
        ];
        staging.add_accounts(&accounts, &[]).unwrap();
        staging.index_users().unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        let held: Vec<(String, String)> = staging
            .take_passed_over()
            .into_iter()
            .map(|passed| (passed.entry, passed.reason))
            .collect();
        let expected = [
            ("n", "its alias \"n\\0x\" holds a NUL"),
            ("g", "its GECOS holds a NUL"),
        ]
        .map(|(entry, reason)| (entry.to_owned(), reason.to_owned()));
        assert_eq!(held, expected);
        assert_eq!(
            passed(&mut staging),
            owned([
                ("d", "s", "its uid is also that of t"),
                ("d", "t", "its uid is also that of s"),
            ])
        );
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(user_named(&cache, "en", Case::Sensitive).as_deref(), Some("n"));
        for alias in ["gee", "es", "tee"] {
            assert_eq!(user_named(&cache, alias, Case::Insensitive), None, "{alias}");
        }
    }

    #[test]
    fn no_build_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        assert!(matches!(Cache::open(&path), Err(Error::Record(_))));
        assert!(!path.exists());
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert!(matches!(Cache::open(&empty), Err(Error::Record(_))));
        assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
    }

    #[test]
    fn an_empty_name_is_no_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &[user("a1", 1, None)], &[group("g", 10)], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(cache.user_by_name("", Case::Insensitive).unwrap(), None);
        assert_eq!(cache.group_by_name("", Case::Sensitive).unwrap(), None);
    }

    #[test]
    fn long_names() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let medium = format!("m{}", "a".repeat(299));
        let shared = "l".repeat(590);
        let first = format!("{shared}0123456789");
        let second = format!("{shared}9876543210");
        let users = [
            user(&medium, 1, None),
            user(&first, 2, None),
            user(&second, 3, None),
            user("z", 4, None),
        ];
        write(&path, &users, &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        for user in &users {
            assert_eq!(
                cache.user_by_name(&user.name, Case::Sensitive).unwrap().as_ref(),
                Some(user)
            );
            let upper = user.name.to_uppercase();
            assert_eq!(
                cache.user_by_name(&upper, Case::Insensitive).unwrap().as_ref(),
                Some(user)
            );
            assert_eq!(cache.user_by_uid(user.uid).unwrap().as_ref(), Some(user));
        }
        let page = |after| Page {
            after,
            prefix: "",
            limit: 10,
        };
        let mut listed = names(cache.users(&page(None)).unwrap());
        listed[..2].sort();
        assert_eq!(listed, [first.as_str(), second.as_str(), medium.as_str(), "z"]);
        assert_eq!(names(cache.users(&page(Some(&medium))).unwrap()), ["z"]);
        let within = |prefix| Page {
            after: None,
            prefix,
            limit: 10,
        };
        assert_eq!(
            names(cache.users(&within(&first[..595])).unwrap()),
            [first.as_str()]
        );
        assert_eq!(
            names(cache.users(&within(&second[..595])).unwrap()),
            [second.as_str()]
        );
    }

    /// The staging in the crate doc: a name under the RID of its primary group is cut to fit, with the RID
    /// and a run's five bytes, in the 511 bytes of an LMDB key.
    #[test]
    fn a_long_name_under_its_primary_group() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let name = format!("D\\{}", "u".repeat(503));
        assert_eq!(name.len(), 505);
        let account = Account {
            dn: "uid=u".to_owned(),
            name: name.clone(),
            user: Some(user(&name, 1, None)),
            member: true,
            primary: Some(513),
            aliases: Vec::new(),
        };
        staging.add_accounts(&[account], &[]).unwrap();
        staging.index_users().unwrap();
        staging
            .add_groups(
                &[Staged {
                    primaries_of: Some(513),
                    ..staged("cn=g", Some(group("g", 10)), &[])
                }],
                &[],
            )
            .unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let held = cache.group_by_name("g", Case::Sensitive).unwrap().unwrap();
        assert_eq!(held.members, [name]);
    }

    #[test]
    fn another_version_is_refused() {
        let another = Err::<(), _>("the cache was written by another version");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &[], &[], &[]).unwrap();
        Cache::open(&path).unwrap();
        let env = Env::open_with(&path, &options()).unwrap();
        let meta = Db::open(&env, META).unwrap();
        env.write(|txn| txn.put(&meta, META_VERSION, 1_u32.to_be_bytes()))
            .unwrap();
        let refusal = |path: &std::path::Path| -> Result<(), &'static str> {
            match Cache::open(path) {
                Err(Error::Record(why)) => Err(why),
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(refusal(&path), another);

        let old = dir.path().join("old");
        let env = Env::open_with(&old, &options()).unwrap();
        let meta = Db::create(&env, META).unwrap();
        env.write(|txn| txn.put(&meta, META_VERSION, 2_u32.to_be_bytes()))
            .unwrap();
        assert_eq!(refusal(&old), another);

        let unicode = dir.path().join("unicode");
        write(&unicode, &[], &[], &[]).unwrap();
        let env = Env::open_with(&unicode, &options()).unwrap();
        let meta = Db::open(&env, META).unwrap();
        let (major, minor, update) = char::UNICODE_VERSION;
        let folded = version_of(VERSION, (major + 1, minor, update));
        env.write(|txn| txn.put(&meta, META_VERSION, &folded)).unwrap();
        assert_eq!(refusal(&unicode), another);
    }

    fn version_of(layout: u32, (major, minor, update): (u8, u8, u8)) -> Vec<u8> {
        [layout, major.into(), minor.into(), update.into()]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect()
    }

    /// The store in the crate doc: each read checks the version in the snapshot that it reads, so a cache
    /// opened before a build of another version, of the layout or of the Unicode that folded its names, was
    /// kept refuses every read until the version is this crate's again.
    #[test]
    fn a_reader_open_across_a_change_of_version() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let sid_text = "S-1-5-21-1-2-3-1104";
        write(&path, &[user("alice", 2, Some(sid_text))], &[], &[naming("d")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let alice = || cache.user_by_uid(2).unwrap().map(|user| user.name);
        assert_eq!(alice().as_deref(), Some("alice"));
        assert_eq!(cache.domains().unwrap(), ["d"]);
        let env = Env::open_with(&path, &options()).unwrap();
        let meta = Db::open(&env, META).unwrap();
        let version = |record: &[u8]| {
            env.write(|txn| txn.put(&meta, META_VERSION, record)).unwrap();
        };
        let (major, minor, update) = char::UNICODE_VERSION;
        version(&version_of(VERSION + 1, (major, minor, update)));
        let held = path.canonicalize().unwrap();
        assert_eq!(stale(cache.user_by_uid(2)), held);
        assert_eq!(stale(cache.user_by_sid(&sid(sid_text))), held);
        assert_eq!(stale(cache.user_by_name("alice", Case::Sensitive)), held);
        assert_eq!(stale(cache.users(&all())), held);
        assert_eq!(stale(cache.domains()), held);
        assert_eq!(stale(cache.trusted_cas("d")), held);
        version(&version_of(VERSION, (major, minor, update + 1)));
        assert_eq!(stale(cache.user_by_uid(2)), held);
        version(&version_of(VERSION, (major, minor, update)));
        assert_eq!(alice().as_deref(), Some("alice"));
    }

    /// The store in the crate doc: a build over a store of another version begins from an empty store, so a
    /// cache that was opened before it refuses every read from then on, and the path holds no build until
    /// that one is kept.
    #[test]
    fn a_reader_open_while_another_version_builds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let sid_text = "S-1-5-21-1-2-3-1104";
        write(&path, &[user("alice", 2, Some(sid_text))], &[], &[naming("d")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        assert_eq!(names(cache.users(&all()).unwrap()), ["alice"]);
        let env = Env::open_with(&path, &options()).unwrap();
        let meta = Db::open(&env, META).unwrap();
        let (major, minor, update) = char::UNICODE_VERSION;
        let another = version_of(VERSION + 1, (major, minor, update));
        env.write(|txn| txn.put(&meta, META_VERSION, &another)).unwrap();
        let staging = Staging::begin(&path).unwrap();
        let held = path.canonicalize().unwrap();
        assert_eq!(stale(cache.user_by_uid(2)), held);
        assert_eq!(stale(cache.user_by_sid(&sid(sid_text))), held);
        assert_eq!(stale(cache.user_by_name("alice", Case::Sensitive)), held);
        assert_eq!(stale(cache.users(&all())), held);
        assert_eq!(stale(cache.groups(&all())), held);
        assert_eq!(stale(cache.domains()), held);
        assert_eq!(stale(cache.trusted_cas("d")), held);
        drop(staging);
        assert_eq!(stale(cache.user_by_uid(2)), held);
        let opened = Cache::open(&path);
        assert!(
            matches!(opened, Err(Error::Record("no build has been kept here"))),
            "{opened:?}"
        );
    }

    /// The store in the crate doc: a build over a store of another version, of the layout or of the Unicode
    /// that folded its names, begins from an empty store, mirror and all.
    #[test]
    fn a_build_over_another_version_begins_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let first = Staging::begin(&path).unwrap();
        first.mirror().set_state("d", &State::default()).unwrap();
        first
            .commit(&[], &[], &[("d".to_owned(), State::default())])
            .unwrap();
        let env = Env::open_with(&path, &options()).unwrap();
        let meta = Db::open(&env, META).unwrap();
        let kept = |record: &[u8]| {
            env.write(|txn| txn.put(&meta, META_VERSION, record)).unwrap();
            Staging::begin(&path).unwrap().mirror().state("d").unwrap()
        };
        let (major, minor, update) = char::UNICODE_VERSION;
        assert_eq!(
            kept(&version_of(VERSION, (major, minor, update))),
            Some(State::default())
        );
        assert_eq!(kept(&version_of(VERSION, (major, minor + 1, update))), None);
    }

    /// The doc of `NameMatch`: a lookup says whether the name asked for is the entry's name or alias, differs
    /// from its name in ASCII case alone, or found it through the fold.
    #[test]
    fn how_a_name_matched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let mut staging = finest(&path);
        let accounts = [
            aliased("cn=stefan", ad("AD\\ștefan", 1), &[]),
            aliased("uid=jsmith", ldap("jsmith", 2), &["jdoe"]),
        ];
        staging.add_accounts(&accounts, &[]).unwrap();
        staging.index_users().unwrap();
        let chiefs = Group {
            identity: ad("", 600).identity,
            ..group("AD\\șefi", 600)
        };
        staging
            .add_groups(&[staged("cn=chiefs", Some(chiefs), &[])], &[])
            .unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[naming("d")], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let matched = |name: &str, case| {
            cache
                .user_by_name_matched(name, case)
                .unwrap()
                .map(|(user, by)| (user.name, by))
        };
        let stefan = |by| Some(("AD\\ștefan".to_owned(), by));
        assert_eq!(matched("AD\\ștefan", Case::Daemon), stefan(NameMatch::Exact));
        assert_eq!(matched("ad\\ștefan", Case::Daemon), stefan(NameMatch::AsciiCase));
        assert_eq!(matched("AD\\Ștefan", Case::Daemon), stefan(NameMatch::Folded));
        assert_eq!(
            matched("ad\\ȘTEFAN", Case::Insensitive),
            stefan(NameMatch::Folded)
        );
        assert_eq!(matched("AD\\Ștefan", Case::Sensitive), None);
        let jsmith = |by| Some(("jsmith".to_owned(), by));
        assert_eq!(matched("jdoe", Case::Sensitive), jsmith(NameMatch::Exact));
        assert_eq!(matched("JSMITH", Case::Insensitive), jsmith(NameMatch::AsciiCase));
        assert_eq!(matched("JDOE", Case::Insensitive), jsmith(NameMatch::Folded));
        let group = |name: &str| {
            cache
                .group_by_name_matched(name, Case::Daemon)
                .unwrap()
                .map(|(group, by)| (group.name, by))
        };
        assert_eq!(
            group("AD\\ȘEFI"),
            Some(("AD\\șefi".to_owned(), NameMatch::Folded))
        );
        assert_eq!(
            group("ad\\șefi"),
            Some(("AD\\șefi".to_owned(), NameMatch::AsciiCase))
        );
    }

    #[test]
    fn names_by_case() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let users = [
            ad("AD\\bob", 1),
            user("alice", 2, None),
            ldap("Carol", 3),
            ldap("carol", 4),
        ];
        let groups = [
            Group {
                identity: ad("", 513).identity,
                ..group("AD\\domain users", 513)
            },
            group("ops", 600),
        ];
        write(&path, &users, &groups, &[naming("d")]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let found = |name: &str, case| cache.user_by_name(name, case).unwrap().map(|user| user.name);

        for case in [Case::Daemon, Case::Sensitive, Case::Insensitive] {
            for name in ["AD\\bob", "alice", "Carol", "carol"] {
                assert_eq!(found(name, case).as_deref(), Some(name), "{case:?}");
            }
        }
        for name in ["ad\\BOB", "Alice", "CAROL", "dave"] {
            assert_eq!(found(name, Case::Sensitive), None, "{name}");
        }
        assert_eq!(found("ad\\BOB", Case::Insensitive).as_deref(), Some("AD\\bob"));
        assert_eq!(found("Alice", Case::Insensitive).as_deref(), Some("alice"));
        match cache.user_by_name("CAROL", Case::Insensitive) {
            Err(Error::Ambiguous { name, matches }) => {
                assert_eq!(
                    (name.as_str(), matches),
                    ("CAROL", vec!["Carol".to_owned(), "carol".to_owned()])
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(found("ad\\BOB", Case::Daemon).as_deref(), Some("AD\\bob"));
        assert_eq!(found("Alice", Case::Daemon), None);
        assert_eq!(found("CAROL", Case::Daemon), None);
        assert_eq!(found("alice\0", Case::Insensitive), None);

        let found_group = |name: &str, case| cache.group_by_name(name, case).unwrap().map(|group| group.name);
        assert_eq!(
            found_group("ad\\DOMAIN USERS", Case::Daemon).as_deref(),
            Some("AD\\domain users")
        );
        assert_eq!(found_group("ad\\DOMAIN USERS", Case::Sensitive), None);
        assert_eq!(found_group("OPS", Case::Daemon), None);
        assert_eq!(found_group("OPS", Case::Insensitive).as_deref(), Some("ops"));
    }

    /// The store's layout in the crate doc.
    #[test]
    fn folded_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(
            &path,
            &[ad("AD\\Bob", 1), ldap("Carol", 3)],
            &[group("Ops", 7)],
            &[],
        )
        .unwrap();
        let env = Env::open_with(&path, &options()).unwrap();
        let key = |folded: &str, name: &str| [sha256(folded.as_bytes()), sha256(name.as_bytes())].concat();
        let value = |kind: u8, name: &str| [&[0, 0, 0, kind][..], name.as_bytes()].concat();
        let mut users = vec![
            (key("ad\\bob", "AD\\Bob"), value(1, "AD\\Bob")),
            (key("carol", "Carol"), value(3, "Carol")),
        ];
        users.sort();
        assert_eq!(held(&env, USERS_FOLDED), users);
        assert_eq!(held(&env, GROUPS_FOLDED), [(key("ops", "Ops"), value(2, "Ops"))]);
    }

    /// The store's layout in the crate doc: a folded name leads to the kind of its entry's domain and then
    /// to the entry's key, so a value that ends before its key is a damaged record.
    #[test]
    fn a_folded_record_that_is_cut_off() {
        fn cut<T: std::fmt::Debug>(read: crate::error::Result<T>) {
            assert!(
                matches!(read, Err(Error::Record("a folded name that is cut off"))),
                "{read:?}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        write(&path, &[ad("AD\\Bob", 1)], &[group("Ops", 7)], &[]).unwrap();
        let env = Env::open_with(&path, &options()).unwrap();
        let key = |folded: &str, name: &str| [sha256(folded.as_bytes()), sha256(name.as_bytes())].concat();
        let (users, groups) = (live(&env, USERS_FOLDED), live(&env, GROUPS_FOLDED));
        env.write(|txn| {
            txn.put(&users, key("ad\\bob", "AD\\Bob"), [0, 0])?;
            txn.put(&groups, key("ops", "Ops"), [])?;
            txn.put(&groups, key("ops", "oPs"), [0, 0, 0])
        })
        .unwrap();
        let cache = Cache::open(&path).unwrap();
        cut(cache.user_by_name("ad\\BOB", Case::Daemon));
        cut(cache.user_by_name("ad\\BOB", Case::Insensitive));
        cut(cache.group_by_name("OPS", Case::Insensitive));
        cut(cache.group_by_name("oPs", Case::Sensitive));
        assert_eq!(cache.user_by_name("ad\\BOB", Case::Sensitive).unwrap(), None);
        let bob = cache.user_by_name("AD\\Bob", Case::Daemon).unwrap();
        assert_eq!(bob.map(|user| user.uid), Some(1));
    }

    /// RFC 4506 and [MS-DTYP] 2.4.2.2.
    #[test]
    fn a_user_record() {
        let bytes = [
            &[0, 0, 0, 1][..],
            b"d",
            &[0, 0, 0],
            &[0, 0, 0, 3],
            b"D\\u",
            &[0],
            &[1, 2, 3, 4],
            &[0, 0, 0, 5],
            &[0, 0, 0, 0],
            &[0, 0, 0, 2],
            b"/h",
            &[0, 0],
            &[0, 0, 0, 2],
            b"/s",
            &[0, 0],
            &[0, 0, 0, 0],
            &[0, 0, 0, 0],
            &[0, 0, 0, 1],
            &[0, 0, 0, 16],
            &[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0],
            &[
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
                0x1f,
            ],
            &[0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(encode_user(&ad_user()).unwrap(), bytes);
        assert_eq!(User::from(decode_user(&bytes).unwrap()), ad_user());
    }

    /// RFC 4506 and the `user_record` of the crate doc, whose principal is an optional text.
    #[test]
    fn a_freeipa_user_record_with_its_principal() {
        let viewed = User {
            gid: 8,
            home: "/h".to_owned(),
            shell: "/s".to_owned(),
            principal: Some("u@R".to_owned()),
            ..user("u", 7, None)
        };
        let bytes = [
            &[0, 0, 0, 1, b'd', 0, 0, 0][..], // domain
            &[0, 0, 0, 1, b'u', 0, 0, 0],     // name
            &[0, 0, 0, 7],                    // uid
            &[0, 0, 0, 8],                    // gid
            &[0, 0, 0, 0],                    // gecos
            &[0, 0, 0, 2, b'/', b'h', 0, 0],  // home
            &[0, 0, 0, 2, b'/', b's', 0, 0],  // shell
            &[0, 0, 0, 0],                    // display_name
            &[0, 0, 0, 1],                    // principal
            &[0, 0, 0, 3, b'u', b'@', b'R', 0],
            &[0, 0, 0, 2], // identity, DS_IPA
            &[0, 0, 0, 0], // unique_id
            &[0, 0, 0, 0], // nt_sid
        ]
        .concat();
        assert_eq!(encode_user(&viewed).unwrap(), bytes);
        assert_eq!(User::from(decode_user(&bytes).unwrap()), viewed);
    }

    /// RFC 4506.
    #[test]
    fn the_domains_record() {
        let namings = [
            Naming {
                domain: "a.b".to_owned(),
                kind: NamingKind::Ad {
                    netbios: "AB".to_owned(),
                    realm: "R".to_owned(),
                    bare: true,
                },
            },
            Naming {
                domain: "ipa".to_owned(),
                kind: NamingKind::Ipa,
            },
        ];
        let bytes = [
            &[0, 0, 0, 2][..],
            &[0, 0, 0, 3],
            b"a.b",
            &[0],
            &[0, 0, 0, 1],
            &[0, 0, 0, 2],
            b"AB",
            &[0, 0],
            &[0, 0, 0, 1],
            b"R",
            &[0, 0, 0],
            &[0, 0, 0, 1],
            &[0, 0, 0, 3],
            b"ipa",
            &[0],
            &[0, 0, 0, 2],
        ]
        .concat();
        assert_eq!(super::encode_domains(&namings).unwrap(), bytes);
        assert_eq!(super::decode_domains(&bytes).unwrap(), namings);
    }

    fn four_domains(path: &std::path::Path) -> Cache {
        let ad = |domain: &str, name: &str, uid: u32| User {
            domain: domain.to_owned(),
            ..super::tests::ad(name, uid)
        };
        let users = [
            ad("ad.example", "AD\\alice", 1),
            ad("def.example", "bob", 2),
            User {
                domain: "ipa.example".to_owned(),
                ..user("carol", 3, None)
            },
            User {
                domain: "ldap.example".to_owned(),
                ..ldap("dave", 4)
            },
            User {
                domain: "ldap.example".to_owned(),
                ..ldap("eve@home", 5)
            },
        ];
        let ad_group = |domain: &str, name: &str, gid: u32| Group {
            domain: domain.to_owned(),
            identity: Identity::Ad {
                sid: sid(&format!("S-1-5-21-2-{gid}")),
                guid: u128::from(gid).to_be_bytes(),
                history: Vec::new(),
            },
            ..group(name, gid)
        };
        let groups = [
            ad_group("ad.example", "AD\\staff", 11),
            ad_group("def.example", "devs", 12),
            Group {
                domain: "ipa.example".to_owned(),
                ..group("admins", 13)
            },
            Group {
                domain: "ldap.example".to_owned(),
                identity: Identity::Ldap { entry_uuid: None },
                ..group("ops", 14)
            },
        ];
        let namings = [
            Naming {
                domain: "ad.example".to_owned(),
                kind: NamingKind::Ad {
                    netbios: "AD".to_owned(),
                    realm: "AD.EXAMPLE".to_owned(),
                    bare: false,
                },
            },
            Naming {
                domain: "def.example".to_owned(),
                kind: NamingKind::Ad {
                    netbios: "DEF".to_owned(),
                    realm: "CORP.EXAMPLE".to_owned(),
                    bare: true,
                },
            },
            Naming {
                domain: "ipa.example".to_owned(),
                kind: NamingKind::Ipa,
            },
            naming("ldap.example"),
        ];
        write(path, &users, &groups, &namings).unwrap();
        Cache::open(path).unwrap()
    }

    fn user_named(cache: &Cache, name: &str, case: Case) -> Option<String> {
        cache.user_by_name(name, case).unwrap().map(|user| user.name)
    }

    fn group_named(cache: &Cache, name: &str) -> Option<String> {
        cache
            .group_by_name(name, Case::Daemon)
            .unwrap()
            .map(|group| group.name)
    }

    #[test]
    fn winbindd_forms_of_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let cache = four_domains(&dir.path().join("cache"));
        let alice = Some("AD\\alice".to_owned());
        for name in [
            "ad\\ALICE",
            "Ad.Example\\alice",
            "alice@ad.example",
            "alice@AD.EXAMPLE",
        ] {
            assert_eq!(user_named(&cache, name, Case::Daemon), alice, "{name}");
        }
        assert_eq!(user_named(&cache, "ad\\alice", Case::Sensitive), alice);
        assert_eq!(user_named(&cache, "ad\\ALICE", Case::Sensitive), None);
        assert_eq!(user_named(&cache, "alice", Case::Daemon), None);
        assert_eq!(
            group_named(&cache, "ad.example\\staff"),
            Some("AD\\staff".to_owned())
        );
    }

    #[test]
    fn the_default_domain_and_principal_names() {
        let dir = tempfile::tempdir().unwrap();
        let cache = four_domains(&dir.path().join("cache"));
        let bob = Some("bob".to_owned());
        for name in ["bob", "DEF\\bob", "def.example\\bob", "bob@corp.example"] {
            assert_eq!(user_named(&cache, name, Case::Daemon), bob, "{name}");
        }
        assert_eq!(group_named(&cache, "def\\devs"), Some("devs".to_owned()));
        assert_eq!(group_named(&cache, "devs@def.example"), None);
        assert_eq!(group_named(&cache, "staff@ad.example"), None);
    }

    #[test]
    fn sssd_forms_of_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let cache = four_domains(&dir.path().join("cache"));
        let carol = Some("carol".to_owned());
        for name in ["carol@ipa.example", "carol@IPA.Example", "IPA.EXAMPLE\\carol"] {
            assert_eq!(user_named(&cache, name, Case::Daemon), carol, "{name}");
        }
        assert_eq!(
            user_named(&cache, "dave@ldap.example", Case::Daemon),
            Some("dave".to_owned())
        );
        assert_eq!(
            user_named(&cache, "eve@home@ldap.example", Case::Daemon),
            Some("eve@home".to_owned())
        );
        assert_eq!(user_named(&cache, "ldap.example\\dave", Case::Daemon), None);
        assert_eq!(
            group_named(&cache, "admins@ipa.example"),
            Some("admins".to_owned())
        );
        assert_eq!(group_named(&cache, "ops@ldap.example"), Some("ops".to_owned()));
    }

    #[test]
    fn a_form_finds_only_its_own_domains_entry() {
        let dir = tempfile::tempdir().unwrap();
        let cache = four_domains(&dir.path().join("cache"));
        assert_eq!(user_named(&cache, "carol@ldap.example", Case::Daemon), None);
        assert_eq!(user_named(&cache, "ad.example\\bob", Case::Daemon), None);
        assert_eq!(user_named(&cache, "bob@other.example", Case::Daemon), None);
        assert_eq!(user_named(&cache, "DEF\\", Case::Daemon), None);
    }

    /// The store's layout in the crate doc.
    #[test]
    fn a_group_record() {
        let group = Group {
            domain: "d".to_owned(),
            name: "g".to_owned(),
            gid: 7,
            members: vec!["a".to_owned(), "bc".to_owned()],
            identity: Identity::Ipa {
                unique_id: Some("u".to_owned()),
                sid: None,
            },
        };
        let bytes = [
            &[0, 0, 0, 1][..],
            b"d",
            &[0, 0, 0],
            &[0, 0, 0, 1],
            b"g",
            &[0, 0, 0],
            &[0, 0, 0, 7],
            &[0, 0, 0, 2],
            &[0, 0, 0, 1],
            b"a",
            &[0, 0, 0],
            &[0, 0, 0, 2],
            b"bc",
            &[0, 0],
            &[0, 0, 0, 2],
            &[0, 0, 0, 1],
            &[0, 0, 0, 1],
            b"u",
            &[0, 0, 0],
            &[0, 0, 0, 0],
        ]
        .concat();
        assert_eq!(encode_group(&group).unwrap(), bytes);
        assert_eq!(Group::from(decode_group(&bytes).unwrap()), group);
    }

    /// RFC 4122 §3.
    #[test]
    fn identities() {
        let head = [
            &[0, 0, 0, 1][..],
            b"d",
            &[0, 0, 0],
            &[0, 0, 0, 1],
            b"g",
            &[0, 0, 0],
            &[0, 0, 0, 7],
            &[0, 0, 0, 0],
        ]
        .concat();
        let uuid = [
            0xf8, 0x1d, 0x4f, 0xae, 0x7d, 0xec, 0x11, 0xd0, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e, 0x6b, 0xf6,
        ];
        // S-1-5-21-1-2-3-1104: five subauthorities, the last 0x450.
        let nt_sid = [
            1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0x50, 0x04, 0, 0,
        ];
        let cases = [
            (
                Identity::Ad {
                    sid: sid("S-1-5-32-544"),
                    guid: uuid,
                    history: vec![sid("S-1-5-21-1-2-3-1104"), sid("S-1-5-32-544")],
                },
                [
                    &[0, 0, 0, 1][..],
                    &[0, 0, 0, 16],
                    &[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0],
                    &uuid,
                    &[0, 0, 0, 2],
                    &[0, 0, 0, 28],
                    &nt_sid,
                    &[0, 0, 0, 16],
                    &[1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 2, 0, 0],
                ]
                .concat(),
            ),
            (
                Identity::Ipa {
                    unique_id: None,
                    sid: Some(sid("S-1-5-21-1-2-3-1104")),
                },
                [
                    &[0, 0, 0, 2][..],
                    &[0, 0, 0, 0],
                    &[0, 0, 0, 1],
                    &[0, 0, 0, 28],
                    &nt_sid,
                ]
                .concat(),
            ),
            (
                Identity::Ldap {
                    entry_uuid: Some(uuid),
                },
                [&[0, 0, 0, 3][..], &[0, 0, 0, 1], &uuid].concat(),
            ),
            (
                Identity::Ldap { entry_uuid: None },
                [&[0, 0, 0, 3][..], &[0, 0, 0, 0]].concat(),
            ),
        ];
        for (identity, tail) in cases {
            let group = Group {
                domain: "d".to_owned(),
                name: "g".to_owned(),
                gid: 7,
                members: Vec::new(),
                identity,
            };
            let bytes = [&head[..], &tail].concat();
            assert_eq!(encode_group(&group).unwrap(), bytes, "{group:?}");
            assert_eq!(Group::from(decode_group(&bytes).unwrap()), group);
        }
    }

    /// [MS-DTYP] 2.4.2.2.
    #[test]
    fn broken_records() {
        const IDENTITY_KIND_AT: usize = 52;
        const SID_LENGTH_AT: usize = 56;
        const GUID_AT: usize = 76;
        let bytes = encode_user(&ad_user()).unwrap();
        let (head, guid) = (&bytes[..IDENTITY_KIND_AT], &bytes[GUID_AT..]);
        for end in 0..bytes.len() {
            assert!(decode_user(&bytes[..end]).is_err(), "cut at {end}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(decode_user(&longer).is_err());
        let mut padding = bytes.clone();
        padding[5] = 1;
        assert!(matches!(decode_user(&padding), Err(Error::Xdr(_))));
        let kind = [head, &[0, 0, 0, 4], &bytes[SID_LENGTH_AT..]].concat();
        assert!(matches!(decode_user(&kind), Err(Error::Xdr(_))));
        let long_sid = [head, &[0, 0, 0, 1], &[0, 0, 0, 69], &[1; 69], &[0, 0, 0], guid].concat();
        assert!(matches!(decode_user(&long_sid), Err(Error::Xdr(_))));
        let not_a_sid = [head, &[0, 0, 0, 1], &[0, 0, 0, 4], &[1, 0, 0, 0], guid].concat();
        assert!(matches!(decode_user(&not_a_sid), Err(Error::Record(_))));
    }
}
