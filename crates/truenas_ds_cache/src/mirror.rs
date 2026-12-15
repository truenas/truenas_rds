// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use truenas_ldap::client::{Attribute, Entry};
use truenas_mdb::{Db, Env};
use truenas_xdr::{Strictness, VarOpaqueRef};

use crate::error::{Error, Result};

const MIRROR: &str = "mirror";
const MIRROR_META: &str = "mirror_meta";
const MIRROR_RENAMES: &str = "mirror_renames";
const STAGE_PRESENT: &str = "stage.present";

const STATE: &[u8] = b"d";

const PENDING: &[u8] = b"pending";

const REMOVE_BATCH: usize = 10_000;

const RENAMES_FOLLOWED: usize = 16;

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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) mark: Vec<u8>,
    pub(crate) context: Vec<u8>,
    pub(crate) full: u64,
    pub(crate) presence: u64,
    pub(crate) users: u64,
    pub(crate) groups: u64,
    pub(crate) cas: Vec<Vec<u8>>,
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
    full: u64,
    presence: u64,
    users: u64,
    groups: u64,
    #[serde(borrow)]
    cas: Vec<VarOpaqueRef<'a>>,
}

#[derive(Clone)]
pub(crate) struct Mirror {
    env: Env,
    entries: Db,
    meta: Db,
    present: Db,
    renames: Db,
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

fn rename_key(domain: &str, dn: &str) -> Vec<u8> {
    let mut key = renames_prefix(domain);
    key.extend_from_slice(dn.to_ascii_lowercase().as_bytes());
    key
}

fn record_dn(bytes: &[u8]) -> Option<&str> {
    let length = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?);
    let length = usize::try_from(length).ok()?;
    std::str::from_utf8(bytes.get(4..4 + length)?).ok()
}

fn state_key(domain: &str) -> Vec<u8> {
    [STATE, domain.as_bytes()].concat()
}

fn present_key(class: Class, key: &[u8]) -> Vec<u8> {
    let mut whole = Vec::with_capacity(key.len() + 1);
    whole.push(class as u8);
    whole.extend_from_slice(key);
    whole
}

fn encode_entry(domain: &str, entry: &Entry) -> Result<Vec<u8>> {
    let refused = |what: &str| Error::Mapping {
        domain: domain.to_owned(),
        entry: entry.dn.clone(),
        reason: format!("its {what} holds a NUL"),
    };
    if entry.dn.contains('\0') {
        return Err(refused("DN"));
    }
    let mut attributes = Vec::with_capacity(entry.attributes.len());
    for attribute in &entry.attributes {
        if attribute.name.contains('\0') {
            return Err(refused("attribute name"));
        }
        attributes.push(AttributeRecord {
            name: &attribute.name,
            values: attribute.values.iter().map(|value| VarOpaqueRef(value)).collect(),
        });
    }
    let record = EntryRecord {
        dn: &entry.dn,
        attributes,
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

fn encode_state(state: &State) -> Result<Vec<u8>> {
    let record = StateRecord {
        mark: VarOpaqueRef(&state.mark),
        context: VarOpaqueRef(&state.context),
        full: state.full,
        presence: state.presence,
        users: state.users,
        groups: state.groups,
        cas: state.cas.iter().map(|ca| VarOpaqueRef(ca)).collect(),
    };
    Ok(truenas_xdr::to_bytes(&record)?)
}

fn decode_state(bytes: &[u8]) -> Result<State> {
    let record: StateRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(State {
        mark: record.mark.0.to_vec(),
        context: record.context.0.to_vec(),
        full: record.full,
        presence: record.presence,
        users: record.users,
        groups: record.groups,
        cas: record.cas.into_iter().map(|ca| ca.0.to_vec()).collect(),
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
            removals: REMOVE_BATCH,
        })
    }

    pub(crate) fn apply(&self, batch: &[Mirrored]) -> Result<usize> {
        let mut records = Vec::with_capacity(batch.len());
        for mirrored in batch {
            let key = entry_key(&mirrored.domain, mirrored.class, &mirrored.key);
            let value = match &mirrored.entry {
                Some(entry) => Some(encode_entry(&mirrored.domain, entry)?),
                None => None,
            };
            records.push((key, value, &mirrored.domain, mirrored.entry.as_ref()));
        }
        let changed = self.env.write(|txn| {
            let mut changed = 0;
            for (key, value, domain, entry) in &records {
                match value {
                    Some(value) => {
                        let held = txn.get(&self.entries, key)?.map(<[u8]>::to_vec);
                        if held.as_deref() == Some(&value[..]) {
                            continue;
                        }
                        let moved = held
                            .as_deref()
                            .and_then(record_dn)
                            .zip(entry.map(|entry| entry.dn.as_str()))
                            .filter(|(was, is)| !was.eq_ignore_ascii_case(is))
                            .map(|(was, is)| (rename_key(domain, was), is.to_ascii_lowercase()));
                        if let Some((was, is)) = moved {
                            txn.put(&self.renames, was, is)?;
                        }
                        if let Some(entry) = entry {
                            txn.del(&self.renames, rename_key(domain, &entry.dn))?;
                        }
                        txn.put(&self.entries, key, value)?;
                        changed += 1;
                    }
                    None => {
                        if txn.del(&self.entries, key)? {
                            changed += 1;
                        }
                    }
                }
            }
            if changed > 0 {
                txn.put(&self.meta, PENDING, [1u8])?;
            }
            Ok(changed)
        })?;
        Ok(changed)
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
        ];
        for (db, start) in places {
            loop {
                let removed = self.env.write(|txn| {
                    let keys = {
                        let mut cursor = txn.cursor(db)?;
                        let mut at = cursor.seek(&start)?;
                        let mut keys = Vec::new();
                        while let Some((key, _)) = at {
                            if !key.starts_with(&start) || keys.len() == self.removals {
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
                    break;
                }
            }
        }
        Ok(())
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
            let mut now: Option<String> = None;
            for _ in 0..RENAMES_FOLLOWED {
                let at = now.as_deref().unwrap_or(dn);
                match txn.get(&self.renames, rename_key(domain, at))? {
                    Some(next) => now = Some(String::from_utf8_lossy(next).into_owned()),
                    None => break,
                }
            }
            Ok(now)
        })?)
    }

    pub(crate) fn state(&self, domain: &str) -> Result<Option<State>> {
        let bytes = self
            .env
            .read(|txn| Ok(txn.get(&self.meta, state_key(domain))?.map(<[u8]>::to_vec)))?;
        bytes.as_deref().map(decode_state).transpose()
    }

    pub(crate) fn set_state(&self, domain: &str, state: &State) -> Result<()> {
        let held = self.state(domain)?;
        let bytes = encode_state(state)?;
        let changed = held.is_none_or(|held| held.context != state.context);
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

    pub(crate) fn derived(&self) -> Result<()> {
        self.env.write(|txn| {
            txn.del(&self.meta, PENDING)?;
            Ok(())
        })?;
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
        let found = self.env.read(|txn| {
            let mut cursor = txn.cursor(&self.entries)?;
            let mut at = match after {
                None => cursor.seek(&start)?,
                Some(last) => {
                    let last = entry_key(domain, class, last);
                    match cursor.seek(&last)? {
                        Some((key, _)) if key == &last[..] => cursor.next()?,
                        found => found,
                    }
                }
            };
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
                .get(&self.entries, entry_key(domain, class, key))?
                .map(<[u8]>::to_vec))
        })?;
        bytes.as_deref().map(decode_entry).transpose()
    }

    pub(crate) fn present(&self, keys: &[(Class, Vec<u8>)]) -> Result<()> {
        self.env.write(|txn| {
            for (class, key) in keys {
                txn.put(&self.present, present_key(*class, key), b"")?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub(crate) fn sweep(&self, domain: &str, class: Class) -> Result<usize> {
        let start = prefix(domain, class);
        let mut after: Option<Vec<u8>> = None;
        let mut removed = 0;
        loop {
            let (gone, last) = self.env.read(|txn| {
                let mut cursor = txn.cursor(&self.entries)?;
                let mut at = match &after {
                    None => cursor.seek(&start)?,
                    Some(last) => match cursor.seek(last)? {
                        Some((key, _)) if key == &last[..] => cursor.next()?,
                        found => found,
                    },
                };
                let mut gone = Vec::new();
                let mut seen = 0;
                let mut last = None;
                while let Some((key, _)) = at {
                    if !key.starts_with(&start) || seen == self.removals {
                        break;
                    }
                    let held = &key[start.len()..];
                    if txn.get(&self.present, present_key(class, held))?.is_none() {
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
                    for key in &gone {
                        txn.del(&self.entries, key)?;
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
        let written = encode_entry("ad.example", &entry("cn=a", &[("uid", &[b"x", b""])])).unwrap();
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
            full: 5,
            presence: 6,
            users: 7,
            groups: 8,
            cas: vec![vec![0x30, 0x80]],
        };
        let expected: &[u8] = &[
            0, 0, 0, 2, 1, 2, 0, 0, // mark
            0, 0, 0, 0, // context
            0, 0, 0, 0, 0, 0, 0, 5, // full
            0, 0, 0, 0, 0, 0, 0, 6, // presence
            0, 0, 0, 0, 0, 0, 0, 7, // users
            0, 0, 0, 0, 0, 0, 0, 8, // groups
            0, 0, 0, 1, // one CA
            0, 0, 0, 2, 0x30, 0x80, 0, 0, // its bytes
        ];
        assert_eq!(encode_state(&state).unwrap(), expected);
        assert_eq!(decode_state(expected).unwrap(), state);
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
                .apply(&[put("ad.example", Class::Account, guid, Some(held.clone()))])
                .unwrap(),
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

    #[test]
    fn a_nul_is_refused() {
        let (_dir, mirror) = mirror();
        let bad = entry("cn=a\0b", &[]);
        assert!(matches!(
            mirror.apply(&[
                put("ad.example", Class::Account, b"k1", Some(entry("cn=k1", &[]))),
                put("ad.example", Class::Account, b"k2", Some(bad)),
            ]),
            Err(Error::Mapping { .. })
        ));
        assert_eq!(mirror.get("ad.example", Class::Account, b"k1").unwrap(), None);
        let named = entry("cn=a", &[("a\0b", &[b"x"])]);
        assert!(matches!(
            mirror.apply(&[put("ad.example", Class::Account, b"k3", Some(named))]),
            Err(Error::Mapping { .. })
        ));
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
        assert_eq!(mirror.apply(&[alice()]).unwrap(), 1);
        assert!(mirror.pending().unwrap());
        mirror.derived().unwrap();
        assert!(!mirror.pending().unwrap());
        assert_eq!(mirror.apply(&[alice()]).unwrap(), 0);
        assert!(!mirror.pending().unwrap());
        let changed = put(
            "ad.example",
            Class::Account,
            b"a",
            Some(entry("cn=a", &[("x", &[b"2"])])),
        );
        assert_eq!(mirror.apply(&[changed]).unwrap(), 1);
        assert!(mirror.pending().unwrap());
        mirror.derived().unwrap();
        assert_eq!(
            mirror
                .apply(&[put("ad.example", Class::Account, b"gone", None)])
                .unwrap(),
            0
        );
        assert!(!mirror.pending().unwrap());
        assert_eq!(
            mirror
                .apply(&[put("ad.example", Class::Account, b"a", None)])
                .unwrap(),
            1
        );
        assert!(mirror.pending().unwrap());
        assert_eq!(mirror.get("ad.example", Class::Account, b"a").unwrap(), None);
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
        mirror.apply(&batch).unwrap();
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
        mirror.apply(&batch).unwrap();
        let state = State {
            mark: vec![7],
            ..State::default()
        };
        mirror.set_state("ad.example", &state).unwrap();
        mirror.set_state("ad.example.com", &state).unwrap();
        mirror.derived().unwrap();
        mirror.clear_domain("ad.example").unwrap();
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
            full: 1_766_000_000,
            presence: 1_766_000_100,
            users: 12,
            groups: 3,
            cas: vec![vec![1, 2, 3]],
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
        mirror.apply(&batch).unwrap();
        mirror.derived().unwrap();
        mirror
            .present(&[(Class::Account, b"b".to_vec()), (Class::Account, b"d".to_vec())])
            .unwrap();
        assert_eq!(mirror.sweep("ad.example", Class::Account).unwrap(), 3);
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
        assert_eq!(mirror.sweep("ad.example", Class::Account).unwrap(), 2);
        assert!(keys("ad.example", Class::Account).is_empty());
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
        mirror.derived().unwrap();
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
        mirror.apply(&[at("ad.example", b"k", "CN=Alice,DC=ad")]).unwrap();
        assert!(!mirror.has_renames("ad.example").unwrap());
        mirror
            .apply(&[at("ad.example", b"k", "CN=Alice2,DC=ad")])
            .unwrap();
        mirror
            .apply(&[at("ad.example", b"k", "CN=Alice3,DC=ad")])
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
        mirror.apply(&[at("ad.example", b"k", "CN=Alice,DC=ad")]).unwrap();
        assert_eq!(mirror.renamed("ad.example", "cn=alice,dc=ad").unwrap(), None);
        assert_eq!(
            mirror
                .renamed("ad.example", "cn=alice3,dc=ad")
                .unwrap()
                .as_deref(),
            Some("cn=alice,dc=ad")
        );
        mirror
            .apply(&[at("ad.example", b"new", "CN=Alice2,DC=ad")])
            .unwrap();
        assert_eq!(mirror.renamed("ad.example", "cn=alice2,dc=ad").unwrap(), None);
        mirror
            .apply(&[at("ad.example.com", b"k", "CN=Bob,DC=x")])
            .unwrap();
        mirror
            .apply(&[at("ad.example.com", b"k", "CN=Bob2,DC=x")])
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
}
