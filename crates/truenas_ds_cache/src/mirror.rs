// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use openssl::sha::{Sha256, sha256};
use serde::{Deserialize, Serialize};
use truenas_ldap::client::{Attribute, Entry};
use truenas_mdb::{Cursor, Db, Env, Pair, WriteTxn};
use truenas_xdr::{FixedOpaque, Strictness, VarOpaqueRef};

use crate::build::PassedOver;
use crate::config::Domain;
use crate::error::{Error, Result};

const MIRROR: &str = "mirror";
const MIRROR_META: &str = "mirror_meta";
const MIRROR_RENAMES: &str = "mirror_renames";
const MIRROR_DNS: &str = "mirror_dns";
const MIRROR_OVERRIDES: &str = "mirror_overrides";
const STAGE_PRESENT: &str = "stage.present";

const STATE: &[u8] = b"d";

const PENDING: &[u8] = b"pending";

const REMOVE_BATCH: usize = 10_000;

const KEY_LIMIT: usize = 256;

const DIGEST_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Class {
    Account = 1,
    Group = 2,
}

#[derive(Clone, Debug)]
pub(crate) struct Mirrored {
    pub(crate) domain: Arc<str>,
    pub(crate) class: Class,
    pub(crate) key: Vec<u8>,
    pub(crate) entry: Option<Entry>,
}

#[derive(Debug)]
pub(crate) struct Applied {
    pub(crate) changed: usize,
    pub(crate) passed_over: Vec<(Arc<str>, PassedOver)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) mark: Vec<u8>,
    pub(crate) context: Vec<u8>,
    pub(crate) settings: Vec<u8>,
    pub(crate) full: u64,
    pub(crate) presence: u64,
    pub(crate) users: u64,
    pub(crate) groups: u64,
    pub(crate) shared: bool,
    pub(crate) cas: Vec<Vec<u8>>,
    pub(crate) view: [u8; DIGEST_LEN],
    pub(crate) passed_over: Vec<PassedOver>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Override {
    pub(crate) anchor: String,
    pub(crate) group: bool,
    pub(crate) name: Option<String>,
    pub(crate) id: Option<u32>,
    pub(crate) gid: Option<u32>,
    pub(crate) gecos: Option<String>,
    pub(crate) home: Option<String>,
    pub(crate) shell: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct OverrideRecord<'a> {
    #[serde(borrow)]
    anchor: VarOpaqueRef<'a>,
    group: bool,
    #[serde(borrow)]
    name: Option<VarOpaqueRef<'a>>,
    id: Option<u32>,
    gid: Option<u32>,
    #[serde(borrow)]
    gecos: Option<VarOpaqueRef<'a>>,
    #[serde(borrow)]
    home: Option<VarOpaqueRef<'a>>,
    #[serde(borrow)]
    shell: Option<VarOpaqueRef<'a>>,
}

#[derive(Serialize, Deserialize)]
struct PassedOverRecord<'a> {
    #[serde(borrow)]
    entry: VarOpaqueRef<'a>,
    #[serde(borrow)]
    reason: VarOpaqueRef<'a>,
}

#[derive(Serialize, Deserialize)]
struct AttributeRecord<'a> {
    name: &'a str,
    #[serde(borrow)]
    values: Vec<VarOpaqueRef<'a>>,
}

#[derive(Serialize, Deserialize)]
struct EntryRecord<'a> {
    dn: &'a str,
    #[serde(borrow)]
    attributes: Vec<AttributeRecord<'a>>,
}

#[derive(Serialize, Deserialize)]
struct StateRecord<'a> {
    #[serde(borrow)]
    mark: VarOpaqueRef<'a>,
    #[serde(borrow)]
    context: VarOpaqueRef<'a>,
    #[serde(borrow)]
    settings: VarOpaqueRef<'a>,
    full: u64,
    presence: u64,
    users: u64,
    groups: u64,
    shared: bool,
    #[serde(borrow)]
    cas: Vec<VarOpaqueRef<'a>>,
    view: FixedOpaque<DIGEST_LEN>,
    #[serde(borrow)]
    passed_over: Vec<PassedOverRecord<'a>>,
}

#[derive(Clone)]
pub(crate) struct Mirror {
    env: Env,
    entries: Db,
    meta: Db,
    present: Db,
    renames: Db,
    dns: Db,
    overrides: Db,
    removals: usize,
}

impl std::fmt::Debug for Mirror {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mirror")
            .field("path", &self.env.path())
            .finish_non_exhaustive()
    }
}

fn prefix(domain: &str, class: Class) -> Vec<u8> {
    let mut key = Vec::with_capacity(domain.len() + 2);
    key.extend_from_slice(domain.as_bytes());
    key.push(0);
    key.push(class as u8);
    key
}

fn entry_key(domain: &str, class: Class, key: &[u8]) -> Vec<u8> {
    let mut whole = prefix(domain, class);
    whole.extend_from_slice(key);
    whole
}

fn renames_prefix(domain: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(domain.len() + 1);
    key.extend_from_slice(domain.as_bytes());
    key.push(0);
    key
}

fn rename_key(domain: &str, lowered: &str) -> Vec<u8> {
    let mut key = renames_prefix(domain);
    key.extend_from_slice(&bounded(lowered.as_bytes()));
    key
}

fn dn_key(domain: &str, class: Class, lowered: &str) -> Vec<u8> {
    let mut key = prefix(domain, class);
    key.extend_from_slice(&bounded(lowered.as_bytes()));
    key
}

fn tagged(class: Class, key: &[u8]) -> Vec<u8> {
    [&[class as u8][..], key].concat()
}

fn pointed(value: &[u8]) -> Option<(Class, &[u8])> {
    match value.split_first()? {
        (1, key) => Some((Class::Account, key)),
        (2, key) => Some((Class::Group, key)),
        _ => None,
    }
}

fn bounded(key: &[u8]) -> Cow<'_, [u8]> {
    if key.len() < KEY_LIMIT {
        return Cow::Borrowed(key);
    }
    let mut kept = key[..KEY_LIMIT - DIGEST_LEN].to_vec();
    kept.extend_from_slice(&sha256(key));
    Cow::Owned(kept)
}

fn record_dn(bytes: &[u8]) -> Option<&str> {
    let length = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
    let length = usize::try_from(length).ok()?;
    std::str::from_utf8(bytes.get(4..4 + length)?).ok()
}

pub(crate) fn resume<'t>(
    cursor: &mut Cursor<'t>,
    start: &[u8],
    after: Option<&[u8]>,
) -> truenas_mdb::Result<Option<Pair<'t>>> {
    match after {
        None => cursor.seek(start),
        Some(last) => match cursor.seek(last)? {
            Some((key, _)) if key == last => cursor.next(),
            found => Ok(found),
        },
    }
}

fn state_key(domain: &str) -> Vec<u8> {
    [STATE, domain.as_bytes()].concat()
}

pub(crate) fn state_record(domain: &str, state: &State) -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((state_key(domain), encode_state(state)?))
}

fn unmirrorable(entry: &Entry) -> Option<&'static str> {
    if entry.dn.contains('\0') {
        return Some("DN");
    }
    entry
        .attributes
        .iter()
        .any(|attribute| attribute.name.contains('\0'))
        .then_some("attribute name")
}

fn encode_entry(entry: &Entry) -> Result<Vec<u8>> {
    let record = EntryRecord {
        dn: &entry.dn,
        attributes: entry
            .attributes
            .iter()
            .map(|attribute| AttributeRecord {
                name: &attribute.name,
                values: attribute.values.iter().map(|value| VarOpaqueRef(value)).collect(),
            })
            .collect(),
    };
    Ok(truenas_xdr::to_bytes(&record)?)
}

fn decode_entry(bytes: &[u8]) -> Result<Entry> {
    let record: EntryRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(Entry {
        dn: record.dn.to_owned(),
        attributes: record
            .attributes
            .into_iter()
            .map(|attribute| Attribute {
                name: attribute.name.to_owned(),
                values: attribute
                    .values
                    .into_iter()
                    .map(|value| value.0.to_vec())
                    .collect(),
            })
            .collect(),
    })
}

fn opaque(text: &Option<String>) -> Option<VarOpaqueRef<'_>> {
    text.as_deref().map(|text| VarOpaqueRef(text.as_bytes()))
}

fn encode_state(state: &State) -> Result<Vec<u8>> {
    let record = StateRecord {
        mark: VarOpaqueRef(&state.mark),
        context: VarOpaqueRef(&state.context),
        settings: VarOpaqueRef(&state.settings),
        full: state.full,
        presence: state.presence,
        users: state.users,
        groups: state.groups,
        shared: state.shared,
        cas: state.cas.iter().map(|ca| VarOpaqueRef(ca)).collect(),
        view: FixedOpaque(state.view),
        passed_over: state
            .passed_over
            .iter()
            .map(|passed| PassedOverRecord {
                entry: VarOpaqueRef(passed.entry.as_bytes()),
                reason: VarOpaqueRef(passed.reason.as_bytes()),
            })
            .collect(),
    };
    Ok(truenas_xdr::to_bytes(&record)?)
}

fn nul_in(view: &Override) -> Option<&'static str> {
    let texts = [
        ("anchor", Some(&view.anchor)),
        ("name", view.name.as_ref()),
        ("GECOS", view.gecos.as_ref()),
        ("home", view.home.as_ref()),
        ("shell", view.shell.as_ref()),
    ];
    texts
        .iter()
        .find(|(_, text)| text.is_some_and(|text| text.contains('\0')))
        .map(|(what, _)| *what)
}

fn anchor_key(domain: &str, class: Class, anchor: &str) -> Vec<u8> {
    let mut key = prefix(domain, class);
    key.extend_from_slice(&bounded(anchor.to_ascii_lowercase().as_bytes()));
    key
}

fn encode_override(view: &Override) -> Result<Vec<u8>> {
    let record = OverrideRecord {
        anchor: VarOpaqueRef(view.anchor.as_bytes()),
        group: view.group,
        name: opaque(&view.name),
        id: view.id,
        gid: view.gid,
        gecos: opaque(&view.gecos),
        home: opaque(&view.home),
        shell: opaque(&view.shell),
    };
    Ok(truenas_xdr::to_bytes(&record)?)
}

fn decode_override(bytes: &[u8]) -> Result<Override> {
    let view: OverrideRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    let texts = |given: Option<VarOpaqueRef<'_>>| given.map(|given| text(given.0)).transpose();
    Ok(Override {
        anchor: text(view.anchor.0)?,
        group: view.group,
        name: texts(view.name)?,
        id: view.id,
        gid: view.gid,
        gecos: texts(view.gecos)?,
        home: texts(view.home)?,
        shell: texts(view.shell)?,
    })
}

fn text(bytes: &[u8]) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Record("a text of the mirror that is not UTF-8"))
}

pub(crate) fn settings(domain: &Domain) -> Vec<u8> {
    sha256(format!("{domain:?}").as_bytes()).to_vec()
}

fn decode_state(bytes: &[u8]) -> Result<State> {
    let record: StateRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    let mut passed_over = Vec::with_capacity(record.passed_over.len());
    for passed in record.passed_over {
        passed_over.push(PassedOver {
            entry: text(passed.entry.0)?,
            reason: text(passed.reason.0)?,
        });
    }
    Ok(State {
        mark: record.mark.0.to_vec(),
        context: record.context.0.to_vec(),
        settings: record.settings.0.to_vec(),
        full: record.full,
        presence: record.presence,
        users: record.users,
        groups: record.groups,
        shared: record.shared,
        cas: record.cas.into_iter().map(|ca| ca.0.to_vec()).collect(),
        view: record.view.0,
        passed_over,
    })
}

impl Mirror {
    pub(crate) fn open(env: &Env) -> Result<Mirror> {
        Ok(Mirror {
            env: env.clone(),
            entries: Db::create(env, MIRROR)?,
            meta: Db::create(env, MIRROR_META)?,
            present: Db::create(env, STAGE_PRESENT)?,
            renames: Db::create(env, MIRROR_RENAMES)?,
            dns: Db::create(env, MIRROR_DNS)?,
            overrides: Db::create(env, MIRROR_OVERRIDES)?,
            removals: REMOVE_BATCH,
        })
    }

    pub(crate) fn apply(&self, batch: &[Mirrored], renames: bool) -> Result<Applied> {
        let mut records = Vec::with_capacity(batch.len());
        let mut passed_over = Vec::new();
        for mirrored in batch {
            let key = bounded(&mirrored.key).into_owned();
            let value = match &mirrored.entry {
                Some(entry) => match unmirrorable(entry) {
                    Some(what) => {
                        let passed = PassedOver {
                            entry: entry.dn.clone(),
                            reason: format!("its {what} holds a NUL"),
                        };
                        passed_over.push((Arc::clone(&mirrored.domain), passed));
                        None
                    }
                    None => Some((encode_entry(entry)?, entry.dn.as_str())),
                },
                None => None,
            };
            records.push((&*mirrored.domain, mirrored.class, key, value));
        }
        let changed = self.env.write(|txn| {
            let mut changed = 0;
            let mut gone: HashMap<&str, HashSet<Vec<u8>>> = HashMap::new();
            for (domain, class, key, value) in &records {
                let (domain, class) = (*domain, *class);
                let at = entry_key(domain, class, key);
                let held = txn.get(&self.entries, &at)?.map(<[u8]>::to_vec);
                let Some((value, dn)) = value else {
                    if let Some(held) = held {
                        if renames {
                            if let Some(was) = record_dn(&held).map(str::to_ascii_lowercase) {
                                self.unindex(txn, domain, class, key, &was)?;
                            }
                            gone.entry(domain).or_default().insert(tagged(class, key));
                        }
                        txn.del(&self.entries, &at)?;
                        changed += 1;
                    }
                    continue;
                };
                if held.as_deref() == Some(&value[..]) {
                    continue;
                }
                if renames {
                    let is = dn.to_ascii_lowercase();
                    if let Some(held) = &held
                        && let Some(was) = record_dn(held).map(str::to_ascii_lowercase)
                        && was != is
                    {
                        self.unindex(txn, domain, class, key, &was)?;
                        let taken = txn.contains_key(&self.dns, dn_key(domain, Class::Account, &was))?
                            || txn.contains_key(&self.dns, dn_key(domain, Class::Group, &was))?;
                        if !taken {
                            txn.put(&self.renames, rename_key(domain, &was), tagged(class, key))?;
                        }
                    }
                    txn.del(&self.renames, rename_key(domain, &is))?;
                    txn.put(&self.dns, dn_key(domain, class, &is), key)?;
                }
                txn.put(&self.entries, &at, value)?;
                changed += 1;
            }
            for (domain, pointers) in &gone {
                self.forget(txn, domain, pointers)?;
            }
            if changed > 0 {
                txn.put(&self.meta, PENDING, [1u8])?;
            }
            Ok(changed)
        })?;
        Ok(Applied { changed, passed_over })
    }

    fn unindex(
        &self,
        txn: &mut WriteTxn<'_>,
        domain: &str,
        class: Class,
        key: &[u8],
        lowered: &str,
    ) -> truenas_mdb::Result<()> {
        let at = dn_key(domain, class, lowered);
        if txn.get(&self.dns, &at)? == Some(key) {
            txn.del(&self.dns, &at)?;
        }
        Ok(())
    }

    fn forget(
        &self,
        txn: &mut WriteTxn<'_>,
        domain: &str,
        pointers: &HashSet<Vec<u8>>,
    ) -> truenas_mdb::Result<()> {
        let start = renames_prefix(domain);
        let stale = {
            let mut cursor = txn.cursor(&self.renames)?;
            let mut at = cursor.seek(&start)?;
            let mut stale = Vec::new();
            while let Some((key, value)) = at {
                if !key.starts_with(&start) {
                    break;
                }
                if pointers.contains(value) {
                    stale.push(key.to_vec());
                }
                at = cursor.next()?;
            }
            stale
        };
        for key in stale {
            txn.del(&self.renames, key)?;
        }
        Ok(())
    }

    pub(crate) fn clear_domain(&self, domain: &str) -> Result<()> {
        self.env.write(|txn| {
            txn.del(&self.meta, state_key(domain))?;
            txn.put(&self.meta, PENDING, [1u8])?;
            Ok(())
        })?;
        let places = [
            (&self.entries, prefix(domain, Class::Account)),
            (&self.entries, prefix(domain, Class::Group)),
            (&self.renames, renames_prefix(domain)),
            (&self.dns, renames_prefix(domain)),
            (&self.overrides, renames_prefix(domain)),
        ];
        for (db, start) in places {
            self.clear_prefix(db, &start)?;
        }
        Ok(())
    }

    fn clear_prefix(&self, db: &Db, start: &[u8]) -> Result<()> {
        loop {
            let removed = self.env.write(|txn| {
                let keys = {
                    let mut cursor = txn.cursor(db)?;
                    let mut at = cursor.seek(start)?;
                    let mut keys = Vec::new();
                    while let Some((key, _)) = at {
                        if !key.starts_with(start) || keys.len() == self.removals {
                            break;
                        }
                        keys.push(key.to_vec());
                        at = cursor.next()?;
                    }
                    keys
                };
                for key in &keys {
                    txn.del(db, key)?;
                }
                Ok(keys.len())
            })?;
            if removed == 0 {
                return Ok(());
            }
        }
    }

    pub(crate) fn clear_view(&self, domain: &str) -> Result<()> {
        self.clear_prefix(&self.overrides, &renames_prefix(domain))
    }

    pub(crate) fn put_view(&self, domain: &str, overrides: &[Override]) -> Result<()> {
        let mut records = Vec::with_capacity(overrides.len());
        for view in overrides {
            let class = if view.group { Class::Group } else { Class::Account };
            records.push((anchor_key(domain, class, &view.anchor), encode_override(view)?));
        }
        self.env.write(|txn| {
            for (key, value) in &records {
                txn.put_if_absent(&self.overrides, key, value)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn view_of<'a>(
        &self,
        domain: &str,
        class: Class,
        anchors: impl IntoIterator<Item = &'a str>,
    ) -> Result<HashMap<String, Override>> {
        let keys: Vec<(String, Vec<u8>)> = anchors
            .into_iter()
            .map(|anchor| (anchor.to_ascii_lowercase(), anchor_key(domain, class, anchor)))
            .collect();
        self.env.read(|txn| {
            let mut found = HashMap::new();
            for (lowered, key) in &keys {
                let Some(value) = txn.get(&self.overrides, key)? else {
                    continue;
                };
                let view = match decode_override(value) {
                    Ok(view) => view,
                    Err(error) => return Ok(Err(error)),
                };
                if nul_in(&view).is_none() {
                    found.insert(lowered.clone(), view);
                }
            }
            Ok(Ok(found))
        })?
    }

    pub(crate) fn view(&self, domain: &str) -> Result<([u8; DIGEST_LEN], Vec<PassedOver>)> {
        let start = renames_prefix(domain);
        self.env.read(|txn| {
            let mut digest = Sha256::new();
            let mut passed_over = Vec::new();
            let mut cursor = txn.cursor(&self.overrides)?;
            let mut at = cursor.seek(&start)?;
            while let Some((key, value)) = at {
                if !key.starts_with(&start) {
                    break;
                }
                for part in [&key[start.len()..], value] {
                    digest.update(&u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
                    digest.update(part);
                }
                let view = match decode_override(value) {
                    Ok(view) => view,
                    Err(error) => return Ok(Err(error)),
                };
                if let Some(what) = nul_in(&view) {
                    passed_over.push(PassedOver {
                        entry: view.anchor,
                        reason: format!("the {what} of its override holds a NUL"),
                    });
                }
                at = cursor.next()?;
            }
            Ok(Ok((digest.finish(), passed_over)))
        })?
    }

    pub(crate) fn has_renames(&self, domain: &str) -> Result<bool> {
        let start = renames_prefix(domain);
        Ok(self.env.read(|txn| {
            let mut cursor = txn.cursor(&self.renames)?;
            Ok(cursor
                .seek(&start)?
                .is_some_and(|(key, _)| key.starts_with(&start)))
        })?)
    }

    pub(crate) fn renamed(&self, domain: &str, dn: &str) -> Result<Option<String>> {
        Ok(self.env.read(|txn| {
            let at = rename_key(domain, &dn.to_ascii_lowercase());
            let Some((class, key)) = txn.get(&self.renames, at)?.and_then(pointed) else {
                return Ok(None);
            };
            Ok(txn
                .get(&self.entries, entry_key(domain, class, key))?
                .and_then(record_dn)
                .map(str::to_ascii_lowercase))
        })?)
    }

    pub(crate) fn state(&self, domain: &str) -> Result<Option<State>> {
        let bytes = self
            .env
            .read(|txn| Ok(txn.get(&self.meta, state_key(domain))?.map(<[u8]>::to_vec)))?;
        match bytes.as_deref().map(decode_state) {
            Some(Err(Error::Xdr(_) | Error::Record(_))) => Ok(None),
            decoded => decoded.transpose(),
        }
    }

    pub(crate) fn set_state(&self, domain: &str, state: &State) -> Result<()> {
        let held = self.state(domain)?;
        let bytes = encode_state(state)?;
        let changed = held.is_none_or(|held| {
            held.context != state.context || held.view != state.view || held.cas != state.cas
        });
        self.env.write(|txn| {
            txn.put(&self.meta, state_key(domain), &bytes)?;
            if changed {
                txn.put(&self.meta, PENDING, [1u8])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn domains(&self) -> Result<Vec<String>> {
        Ok(self.env.read(|txn| {
            let mut cursor = txn.cursor(&self.meta)?;
            let mut at = cursor.seek(STATE)?;
            let mut domains = Vec::new();
            while let Some((key, _)) = at {
                let Some(name) = key.strip_prefix(STATE) else {
                    break;
                };
                domains.push(String::from_utf8_lossy(name).into_owned());
                at = cursor.next()?;
            }
            Ok(domains)
        })?)
    }

    pub(crate) fn pending(&self) -> Result<bool> {
        Ok(self.env.read(|txn| {
            Ok(txn
                .get(&self.meta, PENDING)?
                .is_some_and(|value| value == [1u8].as_slice()))
        })?)
    }

    pub(crate) fn derived(
        &self,
        txn: &mut WriteTxn<'_>,
        states: &[(Vec<u8>, Vec<u8>)],
    ) -> truenas_mdb::Result<()> {
        for (key, state) in states {
            txn.put(&self.meta, key, state)?;
        }
        txn.del(&self.meta, PENDING)?;
        Ok(())
    }

    pub(crate) fn batch(
        &self,
        domain: &str,
        class: Class,
        after: Option<&[u8]>,
        records: usize,
        bytes: usize,
    ) -> Result<(Vec<Entry>, Option<Vec<u8>>)> {
        let start = prefix(domain, class);
        let after = after.map(|last| entry_key(domain, class, last));
        let found = self.env.read(|txn| {
            let mut cursor = txn.cursor(&self.entries)?;
            let mut at = resume(&mut cursor, &start, after.as_deref())?;
            let mut found = Vec::new();
            let mut weight = 0;
            while let Some((key, value)) = at {
                if !key.starts_with(&start) || found.len() == records || weight >= bytes {
                    break;
                }
                weight += key.len() + value.len();
                found.push((key[start.len()..].to_vec(), value.to_vec()));
                at = cursor.next()?;
            }
            Ok(found)
        })?;
        let last = found.last().map(|(key, _)| key.clone());
        let entries = found
            .iter()
            .map(|(_, value)| decode_entry(value))
            .collect::<Result<Vec<_>>>()?;
        Ok((entries, last))
    }

    #[cfg(test)]
    pub(crate) fn get(&self, domain: &str, class: Class, key: &[u8]) -> Result<Option<Entry>> {
        let bytes = self.env.read(|txn| {
            Ok(txn
                .get(&self.entries, entry_key(domain, class, &bounded(key)))?
                .map(<[u8]>::to_vec))
        })?;
        bytes.as_deref().map(decode_entry).transpose()
    }

    pub(crate) fn present(&self, keys: &[(Class, Vec<u8>)]) -> Result<()> {
        self.env.write(|txn| {
            for (class, key) in keys {
                txn.put(&self.present, tagged(*class, &bounded(key)), b"")?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn sweep(&self, domain: &str, class: Class, renames: bool) -> Result<usize> {
        let start = prefix(domain, class);
        let mut after: Option<Vec<u8>> = None;
        let mut removed = 0;
        loop {
            let (gone, last) = self.env.read(|txn| {
                let mut cursor = txn.cursor(&self.entries)?;
                let mut at = resume(&mut cursor, &start, after.as_deref())?;
                let mut gone = Vec::new();
                let mut seen = 0;
                let mut last = None;
                while let Some((key, _)) = at {
                    if !key.starts_with(&start) || seen == self.removals {
                        break;
                    }
                    let held = &key[start.len()..];
                    if txn.get(&self.present, tagged(class, held))?.is_none() {
                        gone.push(key.to_vec());
                    }
                    seen += 1;
                    last = Some(key.to_vec());
                    at = cursor.next()?;
                }
                Ok((gone, last))
            })?;
            if !gone.is_empty() {
                removed += gone.len();
                self.env.write(|txn| {
                    let mut pointers = HashSet::with_capacity(gone.len());
                    for key in &gone {
                        let held = &key[start.len()..];
                        if renames {
                            let dn = txn
                                .get(&self.entries, key)?
                                .and_then(record_dn)
                                .map(str::to_ascii_lowercase);
                            if let Some(dn) = dn {
                                self.unindex(txn, domain, class, held, &dn)?;
                            }
                            pointers.insert(tagged(class, held));
                        }
                        txn.del(&self.entries, key)?;
                    }
                    if renames {
                        self.forget(txn, domain, &pointers)?;
                    }
                    txn.put(&self.meta, PENDING, [1u8])?;
                    Ok(())
                })?;
            }
            match last {
                Some(last) => after = Some(last),
                None => break,
            }
        }
        let class_start = [class as u8];
        loop {
            let cleared = self.env.write(|txn| {
                let keys = {
                    let mut cursor = txn.cursor(&self.present)?;
                    let mut at = cursor.seek(class_start)?;
                    let mut keys = Vec::new();
                    while let Some((key, _)) = at {
                        if !key.starts_with(&class_start) || keys.len() == self.removals {
                            break;
                        }
                        keys.push(key.to_vec());
                        at = cursor.next()?;
                    }
                    keys
                };
                for key in &keys {
                    txn.del(&self.present, key)?;
                }
                Ok(keys.len())
            })?;
            if cleared == 0 {
                break;
            }
        }
        Ok(removed)
    }

    pub(crate) fn clear_present(&self) -> Result<()> {
        self.env.write(|txn| txn.clear(&self.present))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use truenas_mdb::EnvOptions;

    use super::*;

    fn mirror() -> (tempfile::TempDir, Mirror) {
        let dir = tempfile::tempdir().unwrap();
        let options = EnvOptions {
            map_size: 64 << 20,
            max_dbs: 8,
            ..EnvOptions::default()
        };
        let env = Env::open_with(dir.path(), &options).unwrap();
        let mirror = Mirror::open(&env).unwrap();
        (dir, mirror)
    }

    fn derived(mirror: &Mirror) {
        mirror.env.write(|txn| mirror.derived(txn, &[])).unwrap();
    }

    fn entry(dn: &str, attributes: &[(&str, &[&[u8]])]) -> Entry {
        Entry {
            dn: dn.to_owned(),
            attributes: attributes
                .iter()
                .map(|(name, values)| Attribute {
                    name: (*name).to_owned(),
                    values: values.iter().map(|value| value.to_vec()).collect(),
                })
                .collect(),
        }
    }

    fn put(domain: &str, class: Class, key: &[u8], entry: Option<Entry>) -> Mirrored {
        Mirrored {
            domain: Arc::from(domain),
            class,
            key: key.to_vec(),
            entry,
        }
    }

    /// The store's layout in the crate doc.
    #[test]
    fn the_records_as_the_definition_lays_them_out() {
        let written = encode_entry(&entry("cn=a", &[("uid", &[b"x", b""])])).unwrap();
        let expected: &[u8] = &[
            0, 0, 0, 4, b'c', b'n', b'=', b'a', // dn
            0, 0, 0, 1, // one attribute
            0, 0, 0, 3, b'u', b'i', b'd', 0, // its name
            0, 0, 0, 2, // two values
            0, 0, 0, 1, b'x', 0, 0, 0, // the first
            0, 0, 0, 0, // the second, empty
        ];
        assert_eq!(written, expected);
        let state = State {
            mark: vec![1, 2],
            context: Vec::new(),
            settings: vec![9],
            full: 5,
            presence: 6,
            users: 7,
            groups: 8,
            shared: true,
            cas: vec![vec![0x30, 0x80]],
            view: [0xa5; 32],
            passed_over: vec![PassedOver {
                entry: "e".to_owned(),
                reason: "r".to_owned(),
            }],
        };
        let expected = [
            &[0, 0, 0, 2, 1, 2, 0, 0][..],   // mark
            &[0, 0, 0, 0],                   // context
            &[0, 0, 0, 1, 9, 0, 0, 0],       // settings
            &[0, 0, 0, 0, 0, 0, 0, 5],       // full
            &[0, 0, 0, 0, 0, 0, 0, 6],       // presence
            &[0, 0, 0, 0, 0, 0, 0, 7],       // users
            &[0, 0, 0, 0, 0, 0, 0, 8],       // groups
            &[0, 0, 0, 1],                   // shared
            &[0, 0, 0, 1],                   // one CA
            &[0, 0, 0, 2, 0x30, 0x80, 0, 0], // its bytes
            &[0xa5; 32],                     // view
            &[0, 0, 0, 1],                   // one passed over
            &[0, 0, 0, 1, b'e', 0, 0, 0],    // its entry
            &[0, 0, 0, 1, b'r', 0, 0, 0],    // why
        ]
        .concat();
        assert_eq!(encode_state(&state).unwrap(), expected);
        assert_eq!(decode_state(&expected).unwrap(), state);
        let view = Override {
            anchor: "1".to_owned(),
            group: false,
            name: Some("n".to_owned()),
            id: Some(9),
            shell: Some("/s\0".to_owned()),
            ..Override::default()
        };
        let expected: &[u8] = &[
            0, 0, 0, 1, b'1', 0, 0, 0, // anchor
            0, 0, 0, 0, // group
            0, 0, 0, 1, 0, 0, 0, 1, b'n', 0, 0, 0, // name
            0, 0, 0, 1, 0, 0, 0, 9, // id
            0, 0, 0, 0, // gid
            0, 0, 0, 0, // gecos
            0, 0, 0, 0, // home
            0, 0, 0, 1, 0, 0, 0, 3, b'/', b's', 0, 0, // shell, which holds a NUL
        ];
        assert_eq!(encode_override(&view).unwrap(), expected);
        assert_eq!(decode_override(expected).unwrap(), view);
    }

    #[test]
    fn an_entry_comes_back_as_it_was_put() {
        let (_dir, mirror) = mirror();
        let guid: &[u8] = &[0, 0xff, 0x80, 0x7f, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0];
        let held = entry(
            "CN=Alice,CN=Users,DC=ad,DC=example",
            &[
                ("objectGUID", &[guid]),
                ("member", &[b"cn=a", b"cn=b"]),
                ("displayName", &[b""]),
            ],
        );
        assert_eq!(
            mirror
                .apply(
                    &[put("ad.example", Class::Account, guid, Some(held.clone()))],
                    true
                )
                .unwrap()
                .changed,
            1
        );
        assert_eq!(
            mirror.get("ad.example", Class::Account, guid).unwrap(),
            Some(held.clone())
        );
        assert_eq!(mirror.get("ad.example", Class::Group, guid).unwrap(), None);
        let (entries, last) = mirror
            .batch("ad.example", Class::Account, None, 10, 1 << 20)
            .unwrap();
        assert_eq!((entries, last), (vec![held], Some(guid.to_vec())));
    }

    fn passed(applied: &Applied) -> Vec<(&str, &str, &str)> {
        applied
            .passed_over
            .iter()
            .map(|(domain, passed)| (&**domain, passed.entry.as_str(), passed.reason.as_str()))
            .collect()
    }

    /// The `mirrored_entry` record in the crate doc, whose DN and attribute names are texts: an entry whose
    /// DN or attribute name holds a NUL is passed over and said so, the batch's other entries are kept, and
    /// an entry passed over that the mirror did not hold changes nothing in it.
    #[test]
    fn an_entry_whose_dn_or_attribute_name_holds_a_nul_is_passed_over() {
        let (_dir, mirror) = mirror();
        let applied = mirror
            .apply(
                &[
                    put("ad.example", Class::Account, b"k1", Some(entry("cn=k1", &[]))),
                    put("ad.example", Class::Account, b"k2", Some(entry("cn=a\0b", &[]))),
                    put(
                        "ad.example",
                        Class::Group,
                        b"k3",
                        Some(entry("cn=k3", &[("a\0b", &[b"x"])])),
                    ),
                ],
                true,
            )
            .unwrap();
        assert_eq!(applied.changed, 1);
        assert_eq!(
            passed(&applied),
            [
                ("ad.example", "cn=a\0b", "its DN holds a NUL"),
                ("ad.example", "cn=k3", "its attribute name holds a NUL"),
            ]
        );
        assert_eq!(
            mirror.get("ad.example", Class::Account, b"k1").unwrap(),
            Some(entry("cn=k1", &[]))
        );
        assert_eq!(mirror.get("ad.example", Class::Account, b"k2").unwrap(), None);
        assert_eq!(mirror.get("ad.example", Class::Group, b"k3").unwrap(), None);
        derived(&mirror);
        let alone = mirror
            .apply(
                &[put(
                    "ad.example",
                    Class::Account,
                    b"k4",
                    Some(entry("cn=\0", &[])),
                )],
                true,
            )
            .unwrap();
        assert_eq!((alone.changed, alone.passed_over.len()), (0, 1));
        assert!(!mirror.pending().unwrap());
    }

    /// The mirror in the crate doc: an entry that the mirror holds and that a read gives again with a NUL in
    /// its DN is taken out of the mirror, out of `mirror_dns` and out of the old DNs, so it is not served as
    /// the mirror held it.
    #[test]
    fn a_held_entry_that_comes_back_with_a_nul_is_taken_out() {
        let (_dir, mirror) = mirror();
        let at = |dn: &str| put("ipa.example", Class::Account, b"k", Some(entry(dn, &[])));
        mirror.apply(&[at("uid=old,dc=x")], true).unwrap();
        mirror.apply(&[at("uid=now,dc=x")], true).unwrap();
        assert!(mirror.has_renames("ipa.example").unwrap());
        let indexed = || {
            mirror
                .env
                .read(|txn| {
                    txn.contains_key(&mirror.dns, dn_key("ipa.example", Class::Account, "uid=now,dc=x"))
                })
                .unwrap()
        };
        assert!(indexed());
        derived(&mirror);
        let applied = mirror.apply(&[at("uid=n\0w,dc=x")], true).unwrap();
        assert_eq!(applied.changed, 1);
        assert_eq!(
            passed(&applied),
            [("ipa.example", "uid=n\0w,dc=x", "its DN holds a NUL")]
        );
        assert_eq!(mirror.get("ipa.example", Class::Account, b"k").unwrap(), None);
        assert!(!indexed());
        assert!(!mirror.has_renames("ipa.example").unwrap());
        assert!(mirror.pending().unwrap());
    }

    #[test]
    fn only_a_change_is_counted_and_marked() {
        let (_dir, mirror) = mirror();
        assert!(!mirror.pending().unwrap());
        let alice = || {
            put(
                "ad.example",
                Class::Account,
                b"a",
                Some(entry("cn=a", &[("x", &[b"1"])])),
            )
        };
        assert_eq!(mirror.apply(&[alice()], true).unwrap().changed, 1);
        assert!(mirror.pending().unwrap());
        derived(&mirror);
        assert!(!mirror.pending().unwrap());
        assert_eq!(mirror.apply(&[alice()], true).unwrap().changed, 0);
        assert!(!mirror.pending().unwrap());
        let changed = put(
            "ad.example",
            Class::Account,
            b"a",
            Some(entry("cn=a", &[("x", &[b"2"])])),
        );
        assert_eq!(mirror.apply(&[changed], true).unwrap().changed, 1);
        assert!(mirror.pending().unwrap());
        derived(&mirror);
        assert_eq!(
            mirror
                .apply(&[put("ad.example", Class::Account, b"gone", None)], true)
                .unwrap()
                .changed,
            0
        );
        assert!(!mirror.pending().unwrap());
        assert_eq!(
            mirror
                .apply(&[put("ad.example", Class::Account, b"a", None)], true)
                .unwrap()
                .changed,
            1
        );
        assert!(mirror.pending().unwrap());
        assert_eq!(mirror.get("ad.example", Class::Account, b"a").unwrap(), None);
    }

    /// The `domain_state` record in the crate doc: the SHA-256 of the overrides that `mirror_overrides` holds
    /// tells a view that changed, in a value or in which overrides it holds, so a read whose view changed
    /// alone is derived again.
    #[test]
    fn a_view_that_changes_alone_is_derived_again() {
        let (_dir, mirror) = mirror();
        let viewed = |overrides: &[Override]| {
            mirror.clear_view("ipa.example").unwrap();
            mirror.put_view("ipa.example", overrides).unwrap();
            let (view, _) = mirror.view("ipa.example").unwrap();
            mirror
                .set_state(
                    "ipa.example",
                    &State {
                        view,
                        ..State::default()
                    },
                )
                .unwrap();
        };
        let at = |anchor: &str, id: u32| Override {
            anchor: anchor.to_owned(),
            id: Some(id),
            ..Override::default()
        };
        viewed(&[at("u", 4)]);
        derived(&mirror);
        viewed(&[at("u", 4)]);
        assert!(!mirror.pending().unwrap());
        viewed(&[at("u", 5)]);
        assert!(mirror.pending().unwrap());
        derived(&mirror);
        viewed(&[at("u", 5), at("v", 5)]);
        assert!(mirror.pending().unwrap());
        derived(&mirror);
        viewed(&[]);
        assert!(mirror.pending().unwrap());
    }

    /// The mirror in the crate doc: `mirror_overrides` keys an override by its domain, its class and its
    /// anchor lowered, the first of two that share a key is kept, and clearing one domain's view leaves the
    /// others.
    #[test]
    fn a_view_is_kept_by_its_key() {
        let (_dir, mirror) = mirror();
        let at = |anchor: &str, group: bool, id: u32| Override {
            anchor: anchor.to_owned(),
            group,
            id: Some(id),
            ..Override::default()
        };
        mirror
            .put_view("ipa.example", &[at("U1", false, 1), at("u1", true, 3)])
            .unwrap();
        mirror.put_view("ipa.example", &[at("u1", false, 2)]).unwrap();
        mirror.put_view("ipa.example.com", &[at("u1", false, 4)]).unwrap();
        let id = |domain: &str, class: Class, anchor: &str| {
            let found = mirror.view_of(domain, class, [anchor]).unwrap();
            found.get(&anchor.to_ascii_lowercase()).and_then(|view| view.id)
        };
        assert_eq!(id("ipa.example", Class::Account, "u1"), Some(1));
        assert_eq!(id("ipa.example", Class::Account, "U1"), Some(1));
        assert_eq!(id("ipa.example", Class::Group, "U1"), Some(3));
        assert_eq!(id("ipa.example", Class::Account, "u2"), None);
        assert_eq!(id("ipa.example.com", Class::Account, "u1"), Some(4));
        mirror.clear_view("ipa.example").unwrap();
        assert_eq!(id("ipa.example", Class::Account, "u1"), None);
        assert_eq!(id("ipa.example", Class::Group, "u1"), None);
        assert_eq!(id("ipa.example.com", Class::Account, "u1"), Some(4));
    }

    #[test]
    fn a_change_of_cas_alone_is_derived_again() {
        let (_dir, mirror) = mirror();
        let trusting = State {
            cas: vec![vec![0x30, 0x80]],
            ..State::default()
        };
        mirror.set_state("ad.example", &trusting).unwrap();
        derived(&mirror);
        mirror.set_state("ad.example", &trusting).unwrap();
        assert!(!mirror.pending().unwrap());
        mirror.set_state("ad.example", &State::default()).unwrap();
        assert!(mirror.pending().unwrap());
    }

    /// The `id_override` record in the crate doc: an override whose text holds a NUL is kept in
    /// `mirror_overrides`, a lookup by key passes it over, and the walk of the view that a derivation makes
    /// says why.
    #[test]
    fn an_override_that_holds_a_nul_is_kept_and_passed_over() {
        let (_dir, mirror) = mirror();
        let fine = Override {
            anchor: "fine".to_owned(),
            shell: Some("/bin/sh".to_owned()),
            ..Override::default()
        };
        let nul = Some("a\0b".to_owned());
        let overrides = vec![
            fine.clone(),
            Override {
                anchor: "1\0".to_owned(),
                ..Override::default()
            },
            Override {
                anchor: "2".to_owned(),
                name: nul.clone(),
                ..Override::default()
            },
            Override {
                anchor: "3".to_owned(),
                gecos: nul.clone(),
                ..Override::default()
            },
            Override {
                anchor: "4".to_owned(),
                home: nul.clone(),
                ..Override::default()
            },
            Override {
                anchor: "5".to_owned(),
                shell: nul,
                ..Override::default()
            },
        ];
        mirror.put_view("ipa.example", &overrides).unwrap();
        let anchors = overrides.iter().map(|view| view.anchor.as_str());
        let usable = mirror.view_of("ipa.example", Class::Account, anchors).unwrap();
        assert_eq!(usable, HashMap::from([("fine".to_owned(), fine)]));
        let (_, passed_over) = mirror.view("ipa.example").unwrap();
        let passed: Vec<(&str, &str)> = passed_over
            .iter()
            .map(|passed| (passed.entry.as_str(), passed.reason.as_str()))
            .collect();
        assert_eq!(
            passed,
            [
                ("1\0", "the anchor of its override holds a NUL"),
                ("2", "the name of its override holds a NUL"),
                ("3", "the GECOS of its override holds a NUL"),
                ("4", "the home of its override holds a NUL"),
                ("5", "the shell of its override holds a NUL"),
            ]
        );
    }

    /// The `domain_state` record in the crate doc: a record that holds a list of overrides, with one or with
    /// none, where the SHA-256 of the view belongs does not decode, and counts as no state, so the domain is
    /// read whole.
    #[test]
    fn a_state_that_does_not_decode_is_none() {
        let (_dir, mirror) = mirror();
        let head = [
            &[0, 0, 0, 0][..],         // mark
            &[0, 0, 0, 0],             // context
            &[0, 0, 0, 0],             // settings
            &[0, 0, 0, 0, 0, 0, 0, 5], // full
            &[0, 0, 0, 0, 0, 0, 0, 6], // presence
            &[0, 0, 0, 0, 0, 0, 0, 7], // users
            &[0, 0, 0, 0, 0, 0, 0, 8], // groups
            &[0, 0, 0, 0],             // shared
            &[0, 0, 0, 0],             // no CAs
        ]
        .concat();
        let one: &[u8] = &[
            0, 0, 0, 1, // one override
            0, 0, 0, 1, b'1', 0, 0, 0, // anchor
            0, 0, 0, 0, // group
            0, 0, 0, 1, 0, 0, 0, 1, b'n', 0, 0, 0, // name
            0, 0, 0, 0, // id
            0, 0, 0, 0, // gid
            0, 0, 0, 0, // gecos
            0, 0, 0, 0, // home
            0, 0, 0, 0, // shell
            0, 0, 0, 0, // none passed over
        ];
        let none: &[u8] = &[
            0, 0, 0, 0, // no overrides
            0, 0, 0, 0, // none passed over
        ];
        for tail in [one, none] {
            let held = [&head[..], tail].concat();
            mirror
                .env
                .write(|txn| txn.put(&mirror.meta, state_key("ipa.example"), &held))
                .unwrap();
            assert_eq!(mirror.state("ipa.example").unwrap(), None, "{tail:?}");
        }
        derived(&mirror);
        mirror.set_state("ipa.example", &State::default()).unwrap();
        assert!(mirror.pending().unwrap());
        assert_eq!(mirror.state("ipa.example").unwrap(), Some(State::default()));
    }

    #[test]
    fn batches_walk_one_domain_and_class_in_order() {
        let (_dir, mirror) = mirror();
        let mut batch = Vec::new();
        for key in [b"c", b"a", b"e", b"b", b"d"] {
            let dn = format!("cn={}", key[0] as char);
            batch.push(put("ad.example", Class::Account, key, Some(entry(&dn, &[]))));
            batch.push(put("ad.example", Class::Group, key, Some(entry("cn=group", &[]))));
            batch.push(put(
                "ad.example.com",
                Class::Account,
                key,
                Some(entry("cn=other", &[])),
            ));
        }
        mirror.apply(&batch, true).unwrap();
        let mut seen = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        loop {
            let (entries, last) = mirror
                .batch("ad.example", Class::Account, after.as_deref(), 2, 1 << 20)
                .unwrap();
            assert!(entries.len() <= 2);
            seen.extend(entries.into_iter().map(|entry| entry.dn));
            match last {
                Some(last) => after = Some(last),
                None => break,
            }
        }
        assert_eq!(seen, ["cn=a", "cn=b", "cn=c", "cn=d", "cn=e"]);
    }

    #[test]
    fn clearing_a_domain_leaves_the_others() {
        let (_dir, mut mirror) = mirror();
        mirror.removals = 2;
        let mut batch = Vec::new();
        for key in [b"a", b"b", b"c", b"d", b"e"] {
            for class in [Class::Account, Class::Group] {
                batch.push(put("ad.example", class, key, Some(entry("cn=x", &[]))));
                batch.push(put("ad.example.com", class, key, Some(entry("cn=y", &[]))));
            }
        }
        mirror.apply(&batch, true).unwrap();
        let view = Override {
            anchor: "u".to_owned(),
            id: Some(4),
            ..Override::default()
        };
        for domain in ["ad.example", "ad.example.com"] {
            mirror.put_view(domain, std::slice::from_ref(&view)).unwrap();
        }
        let state = State {
            mark: vec![7],
            ..State::default()
        };
        mirror.set_state("ad.example", &state).unwrap();
        mirror.set_state("ad.example.com", &state).unwrap();
        derived(&mirror);
        mirror.clear_domain("ad.example").unwrap();
        let viewed = |domain: &str| mirror.view_of(domain, Class::Account, ["u"]).unwrap().len();
        assert_eq!((viewed("ad.example"), viewed("ad.example.com")), (0, 1));
        assert!(mirror.pending().unwrap());
        assert_eq!(mirror.state("ad.example").unwrap(), None);
        assert_eq!(mirror.state("ad.example.com").unwrap(), Some(state));
        assert_eq!(mirror.domains().unwrap(), ["ad.example.com"]);
        for class in [Class::Account, Class::Group] {
            let (entries, _) = mirror.batch("ad.example", class, None, 100, 1 << 20).unwrap();
            assert!(entries.is_empty());
            let (entries, _) = mirror.batch("ad.example.com", class, None, 100, 1 << 20).unwrap();
            assert_eq!(entries.len(), 5);
        }
    }

    #[test]
    fn states_and_the_domains_that_hold_them() {
        let (_dir, mirror) = mirror();
        assert_eq!(mirror.state("ad.example").unwrap(), None);
        let state = State {
            mark: vec![1, 2, 3],
            context: vec![4, 5],
            settings: vec![6; 32],
            full: 1_766_000_000,
            presence: 1_766_000_100,
            users: 12,
            groups: 3,
            shared: true,
            cas: vec![vec![1, 2, 3]],
            view: [4; 32],
            passed_over: vec![PassedOver {
                entry: "uid=x".to_owned(),
                reason: "its GECOS holds a NUL".to_owned(),
            }],
        };
        mirror.set_state("ipa.example", &state).unwrap();
        mirror.set_state("ad.example", &State::default()).unwrap();
        assert_eq!(mirror.state("ipa.example").unwrap(), Some(state));
        assert_eq!(mirror.domains().unwrap(), ["ad.example", "ipa.example"]);
    }

    #[test]
    fn a_sweep_takes_out_what_the_pass_did_not_find() {
        let (_dir, mut mirror) = mirror();
        mirror.removals = 2;
        let mut batch = Vec::new();
        for key in [b"a", b"b", b"c", b"d", b"e"] {
            batch.push(put("ad.example", Class::Account, key, Some(entry("cn=x", &[]))));
            batch.push(put("ad.example", Class::Group, key, Some(entry("cn=g", &[]))));
            batch.push(put(
                "ad.example.com",
                Class::Account,
                key,
                Some(entry("cn=y", &[])),
            ));
        }
        mirror.apply(&batch, true).unwrap();
        derived(&mirror);
        mirror
            .present(&[(Class::Account, b"b".to_vec()), (Class::Account, b"d".to_vec())])
            .unwrap();
        assert_eq!(mirror.sweep("ad.example", Class::Account, true).unwrap(), 3);
        assert!(mirror.pending().unwrap());
        let keys = |domain: &str, class: Class| -> Vec<String> {
            let (entries, _) = mirror.batch(domain, class, None, 100, 1 << 20).unwrap();
            let mut keys = Vec::new();
            let mut after: Option<Vec<u8>> = None;
            for _ in &entries {
                let (one, last) = mirror.batch(domain, class, after.as_deref(), 1, 1 << 20).unwrap();
                assert_eq!(one.len(), 1);
                let last = last.unwrap();
                keys.push(String::from_utf8(last.clone()).unwrap());
                after = Some(last);
            }
            keys
        };
        assert_eq!(keys("ad.example", Class::Account), ["b", "d"]);
        assert_eq!(keys("ad.example", Class::Group).len(), 5);
        assert_eq!(keys("ad.example.com", Class::Account).len(), 5);
        assert_eq!(mirror.sweep("ad.example", Class::Account, true).unwrap(), 2);
        assert!(keys("ad.example", Class::Account).is_empty());
    }

    /// The mirror's keys in the crate doc: an entry's key or a DN of 256 bytes or more is kept as its first
    /// 224 bytes and then its SHA-256, so that it fits after a domain's DNS name of 253 bytes in an LMDB key
    /// and two that share their first 224 bytes are kept apart.
    #[test]
    fn long_keys_and_dns() {
        let (_dir, mirror) = mirror();
        let whole: &[u8] = &[b'k'; 255];
        assert_eq!(bounded(whole), whole);
        let long = [b'k'; 256];
        assert_eq!(bounded(&long), [&long[..224], &sha256(&long)].concat());
        let domain = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
        assert_eq!(domain.len(), 253);
        let stem = format!("d{}", "ou=unit,".repeat(60));
        let (first, second) = (format!("{stem}cn=1"), format!("{stem}cn=2"));
        let dn = |rdn: &str| format!("cn={rdn},{}dc=x", "ou=unit,".repeat(60));
        let at = |key: &str, dn: &str| put(&domain, Class::Account, key.as_bytes(), Some(entry(dn, &[])));
        assert_eq!(
            mirror
                .apply(&[at(&first, &dn("one")), at(&second, &dn("two"))], true)
                .unwrap()
                .changed,
            2
        );
        assert_eq!(
            mirror.get(&domain, Class::Account, first.as_bytes()).unwrap(),
            Some(entry(&dn("one"), &[]))
        );
        let (entries, _) = mirror.batch(&domain, Class::Account, None, 10, 1 << 20).unwrap();
        assert_eq!(entries.len(), 2);
        mirror.apply(&[at(&first, &dn("ONE.renamed"))], true).unwrap();
        assert_eq!(
            mirror.renamed(&domain, &dn("one")).unwrap(),
            Some(dn("one.renamed"))
        );
        mirror
            .present(&[(Class::Account, second.as_bytes().to_vec())])
            .unwrap();
        assert_eq!(mirror.sweep(&domain, Class::Account, true).unwrap(), 1);
        assert_eq!(
            mirror.get(&domain, Class::Account, first.as_bytes()).unwrap(),
            None
        );
        assert_eq!(
            mirror.get(&domain, Class::Account, second.as_bytes()).unwrap(),
            Some(entry(&dn("two"), &[]))
        );
    }

    #[test]
    fn a_new_context_is_a_change() {
        let (_dir, mirror) = mirror();
        let state = State {
            mark: vec![1],
            context: vec![7],
            ..State::default()
        };
        mirror.set_state("ad.example", &state).unwrap();
        assert!(mirror.pending().unwrap());
        derived(&mirror);
        let later = State {
            mark: vec![2],
            full: 10,
            presence: 20,
            users: 3,
            groups: 4,
            ..state.clone()
        };
        mirror.set_state("ad.example", &later).unwrap();
        assert!(!mirror.pending().unwrap());
        let other = State {
            context: vec![8],
            ..later
        };
        mirror.set_state("ad.example", &other).unwrap();
        assert!(mirror.pending().unwrap());
    }

    #[test]
    fn renames_are_followed_to_the_entry_now() {
        let (_dir, mirror) = mirror();
        let at = |domain: &str, key: &[u8], dn: &str| put(domain, Class::Account, key, Some(entry(dn, &[])));
        mirror
            .apply(&[at("ad.example", b"k", "CN=Alice,DC=ad")], true)
            .unwrap();
        assert!(!mirror.has_renames("ad.example").unwrap());
        mirror
            .apply(&[at("ad.example", b"k", "CN=Alice2,DC=ad")], true)
            .unwrap();
        mirror
            .apply(&[at("ad.example", b"k", "CN=Alice3,DC=ad")], true)
            .unwrap();
        assert!(mirror.has_renames("ad.example").unwrap());
        assert_eq!(
            mirror.renamed("ad.example", "cn=alice,dc=ad").unwrap().as_deref(),
            Some("cn=alice3,dc=ad")
        );
        assert_eq!(
            mirror
                .renamed("ad.example", "CN=ALICE2,DC=AD")
                .unwrap()
                .as_deref(),
            Some("cn=alice3,dc=ad")
        );
        assert_eq!(mirror.renamed("ad.example", "cn=alice3,dc=ad").unwrap(), None);
        assert_eq!(mirror.renamed("ad.example.com", "cn=alice,dc=ad").unwrap(), None);
        mirror
            .apply(&[at("ad.example", b"k", "CN=Alice,DC=ad")], true)
            .unwrap();
        assert_eq!(mirror.renamed("ad.example", "cn=alice,dc=ad").unwrap(), None);
        assert_eq!(
            mirror
                .renamed("ad.example", "cn=alice3,dc=ad")
                .unwrap()
                .as_deref(),
            Some("cn=alice,dc=ad")
        );
        mirror
            .apply(&[at("ad.example", b"new", "CN=Alice2,DC=ad")], true)
            .unwrap();
        assert_eq!(mirror.renamed("ad.example", "cn=alice2,dc=ad").unwrap(), None);
        mirror
            .apply(&[at("ad.example.com", b"k", "CN=Bob,DC=x")], true)
            .unwrap();
        mirror
            .apply(&[at("ad.example.com", b"k", "CN=Bob2,DC=x")], true)
            .unwrap();
        mirror.clear_domain("ad.example").unwrap();
        assert!(!mirror.has_renames("ad.example").unwrap());
        assert_eq!(
            mirror
                .renamed("ad.example.com", "cn=bob,dc=x")
                .unwrap()
                .as_deref(),
            Some("cn=bob2,dc=x")
        );
    }

    /// The mirror in the crate doc: a DN that an entry has now is not followed, so two entries that swap
    /// their DNs in one read, in either order and whether or not one batch holds both, leave no old DN.
    #[test]
    fn a_dn_that_an_entry_has_now_is_not_followed() {
        let at = |key: &[u8], dn: &str| put("ipa.example", Class::Account, key, Some(entry(dn, &[])));
        for second_first in [false, true] {
            for apart in [false, true] {
                let (_dir, mirror) = mirror();
                mirror
                    .apply(&[at(b"x", "uid=xa,dc=x"), at(b"y", "uid=yb,dc=x")], true)
                    .unwrap();
                let mut swap = vec![at(b"x", "uid=yb,dc=x"), at(b"y", "uid=xa,dc=x")];
                if second_first {
                    swap.reverse();
                }
                if apart {
                    for one in swap {
                        mirror.apply(&[one], true).unwrap();
                    }
                } else {
                    mirror.apply(&swap, true).unwrap();
                }
                let case = format!("{second_first} {apart}");
                assert_eq!(
                    mirror.renamed("ipa.example", "uid=xa,dc=x").unwrap(),
                    None,
                    "{case}"
                );
                assert_eq!(
                    mirror.renamed("ipa.example", "uid=yb,dc=x").unwrap(),
                    None,
                    "{case}"
                );
                assert!(!mirror.has_renames("ipa.example").unwrap(), "{case}");
            }
        }
    }

    /// The mirror in the crate doc: an old DN leads to the entry that had it, whatever entry has the DN that
    /// the entry had next.
    #[test]
    fn an_old_dn_leads_to_the_entry_that_had_it() {
        let (_dir, mirror) = mirror();
        let at = |key: &[u8], dn: &str| put("ipa.example", Class::Account, key, Some(entry(dn, &[])));
        mirror.apply(&[at(b"x", "uid=a,dc=x")], true).unwrap();
        mirror.apply(&[at(b"x", "uid=b,dc=x")], true).unwrap();
        mirror.apply(&[at(b"x", "uid=c,dc=x")], true).unwrap();
        mirror.apply(&[at(b"y", "uid=b,dc=x")], true).unwrap();
        assert_eq!(
            mirror.renamed("ipa.example", "uid=a,dc=x").unwrap().as_deref(),
            Some("uid=c,dc=x")
        );
        assert_eq!(mirror.renamed("ipa.example", "uid=b,dc=x").unwrap(), None);
    }

    /// The mirror in the crate doc: a removed entry takes its old DNs with it.
    #[test]
    fn a_removed_entry_takes_its_old_dns() {
        let (_dir, mirror) = mirror();
        let at = |key: &[u8], dn: &str| put("ipa.example", Class::Account, key, Some(entry(dn, &[])));
        mirror.apply(&[at(b"u1", "uid=jdoe,dc=x")], true).unwrap();
        mirror.apply(&[at(b"u1", "uid=jsmith,dc=x")], true).unwrap();
        mirror.apply(&[at(b"u2", "uid=jsmith,dc=x")], true).unwrap();
        mirror.present(&[(Class::Account, b"u2".to_vec())]).unwrap();
        assert_eq!(mirror.sweep("ipa.example", Class::Account, true).unwrap(), 1);
        assert!(!mirror.has_renames("ipa.example").unwrap());
        assert_eq!(mirror.renamed("ipa.example", "uid=jdoe,dc=x").unwrap(), None);
    }

    /// The mirror in the crate doc: a DN that a removed entry shared with another entry stays the other
    /// entry's, so it is the other entry's old DN once that entry moves.
    #[test]
    fn a_dn_that_a_removed_entry_shared_stays_the_others() {
        let (_dir, mirror) = mirror();
        let at = |key: &[u8], dn: &str| put("ipa.example", Class::Account, key, Some(entry(dn, &[])));
        mirror.apply(&[at(b"q", "uid=d,dc=x")], true).unwrap();
        mirror.apply(&[at(b"z", "uid=d,dc=x")], true).unwrap();
        mirror.present(&[(Class::Account, b"q".to_vec())]).unwrap();
        assert_eq!(mirror.sweep("ipa.example", Class::Account, true).unwrap(), 1);
        mirror.apply(&[at(b"q", "uid=e,dc=x")], true).unwrap();
        assert_eq!(
            mirror.renamed("ipa.example", "uid=d,dc=x").unwrap().as_deref(),
            Some("uid=e,dc=x")
        );
    }
}
