// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use truenas_ad::domain_scope;
use truenas_ad::extended_dn::{self, ExtendedDn};
use truenas_ad::{Sid, schema};
use truenas_ldap::client::{Entry, Ldap, Loop, Query};
use truenas_ldap::filter::escape;
use truenas_ldap::{ResultCode, Scope};
use truenas_xdr::{FixedOpaque, Strictness, VarOpaqueRef};

use super::{
    Callback, Fetched, Served, Slot, alt_security_keys, certificate_keys, each_batch, into_mirror, later,
    mappings, mirrored, number, present, stream, text, texts,
};
use crate::config::{Ad, AdSchema, Domain, Idmap, Kind};
use crate::error::{Error, Result};
use crate::map::{winbind_name, winbind_template};
use crate::mirror::{Class, Mirror, Mirrored};
use crate::model::{Group, Identity, User};
use crate::store::{Account, Member, Staged, Staging};

const GROUP_TYPE_SECURITY_ENABLED: u32 = 0x8000_0000;

const DOMAIN_USER_RID_GUEST: u32 = 0x1f5;
const DOMAIN_GROUP_RID_USERS: u32 = 0x201;
const DOMAIN_GROUP_RID_GUESTS: u32 = 0x202;

const RFC2307: [&str; 6] = [
    "1.3.6.1.1.1.1.0",
    "1.3.6.1.1.1.1.1",
    "1.3.6.1.1.1.1.3",
    "1.3.6.1.1.1.1.4",
    "1.3.6.1.1.1.1.2",
    "0.9.2342.19200300.100.1.1",
];
const SFU: [&str; 6] = [
    "1.2.840.113556.1.6.18.1.310",
    "1.2.840.113556.1.6.18.1.311",
    "1.2.840.113556.1.6.18.1.344",
    "1.2.840.113556.1.6.18.1.312",
    "1.2.840.113556.1.6.18.1.337",
    "1.2.840.113556.1.6.18.1.309",
];
const SFU20: [&str; 6] = [
    "1.2.840.113556.1.4.7000.187.70",
    "1.2.840.113556.1.4.7000.187.71",
    "1.2.840.113556.1.4.7000.187.106",
    "1.2.840.113556.1.4.7000.187.72",
    "1.2.840.113556.1.4.7000.187.97",
    "1.2.840.113556.1.4.7000.187.102",
];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Attributes {
    uid: String,
    gid: String,
    home: String,
    shell: String,
    gecos: String,
}

struct Principal {
    entry: Entry,
    sid: Sid,
    rid: u32,
    account: String,
    guid: [u8; 16],
    history: Vec<Sid>,
}

pub(super) fn read(
    lp: &mut Loop,
    domain: Rc<Domain>,
    ldap: Ldap,
    slot: Slot,
    since: Option<Vec<u8>>,
    position: Vec<u8>,
    done: Callback<Fetched>,
) {
    let Kind::Ad(ad) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not AD".to_owned())),
        );
    };
    let unsupported =
        |backend: &str| Error::Unsupported(format!("idmap = {backend} for the AD domain {}", domain.name));
    let schema = match &ad.idmap {
        Idmap::Rid { .. } => None,
        Idmap::Ad { schema, .. } => Some(*schema),
        Idmap::Rfc2307 { .. } => return later(lp, done, Err(unsupported("rfc2307"))),
        Idmap::Ldap { .. } => return later(lp, done, Err(unsupported("ldap"))),
    };
    let since = match since.as_deref().map(decode_mark).transpose() {
        Ok(since) => since.map(|mark| mark.usn),
        Err(error) => return later(lp, done, Err(error)),
    };
    let reading = Reading {
        domain,
        ldap,
        names: None,
        slot,
        since,
        position,
        cas: Vec::new(),
        done,
    };
    match schema {
        Some(schema) => reading.schema_names(lp, schema),
        None => reading.domain_sid(lp),
    }
}

struct Reading {
    domain: Rc<Domain>,
    ldap: Ldap,
    names: Option<Rc<Attributes>>,
    slot: Slot,
    since: Option<u64>,
    position: Vec<u8>,
    cas: Vec<Vec<u8>>,
    done: Callback<Fetched>,
}

impl Reading {
    fn ad(&self) -> &Ad {
        match &self.domain.kind {
            Kind::Ad(ad) => ad,
            _ => unreachable!("the domain was AD when its read began"),
        }
    }

    fn fail(self, lp: &mut Loop, error: Error) {
        (self.done)(lp, Err(error));
    }

    fn schema_names(self, lp: &mut Loop, schema: AdSchema) {
        let oids = match schema {
            AdSchema::Rfc2307 => RFC2307,
            AdSchema::Sfu => SFU,
            AdSchema::Sfu20 => SFU20,
        };
        let root = Query {
            attributes: &["schemaNamingContext"],
            ..Query::new("", Scope::Base, "(objectClass=*)")
        };
        let ldap = self.ldap;
        ldap.search(lp, &root, move |lp, root| {
            let path = root.map_err(Error::Ldap).and_then(|root| {
                root.entries
                    .first()
                    .and_then(|entry| text(entry, "schemaNamingContext"))
                    .ok_or_else(|| missing(&self.domain, "the root DSE names no schema".to_owned()))
            });
            let path = match path {
                Ok(path) => path,
                Err(error) => return self.fail(lp, error),
            };
            let filter: String = oids.iter().map(|oid| format!("(attributeId={oid})")).collect();
            let filter = format!("(|{filter})");
            let scope = [domain_scope()];
            let query = Query {
                attributes: &["lDAPDisplayName", "attributeId"],
                controls: &scope,
                ..Query::new(&path, Scope::Subtree, &filter)
            };
            ldap.search(lp, &query, move |lp, found| {
                let names = found
                    .map_err(Error::Ldap)
                    .and_then(|found| attributes(&self.domain, oids, &found.entries));
                match names {
                    Ok(names) => Reading {
                        names: Some(Rc::new(names)),
                        ..self
                    }
                    .domain_sid(lp),
                    Err(error) => self.fail(lp, error),
                }
            });
        });
    }

    fn domain_sid(self, lp: &mut Loop) {
        let base = self.ad().base.clone();
        let query = Query {
            attributes: &["objectSid"],
            ..Query::new(&base, Scope::Base, "(objectClass=*)")
        };
        let ldap = self.ldap;
        let named = base.clone();
        ldap.search(lp, &query, move |lp, found| {
            let sid = found.map_err(Error::Ldap).and_then(|found| {
                found
                    .entries
                    .first()
                    .and_then(|entry| schema::OBJECT_SID.first(entry).ok().flatten())
                    .ok_or_else(|| Error::Mapping {
                        domain: named.clone(),
                        entry: named.clone(),
                        reason: "the naming context has no SID".to_owned(),
                    })
            });
            match sid.and_then(|sid| pinned(&self.domain, self.ad(), sid)) {
                Ok(sid) => self.trusted_cas(lp, sid),
                Err(error) => self.fail(lp, error),
            }
        });
    }

    fn trusted_cas(self, lp: &mut Loop, domain_sid: Sid) {
        if !self.domain.certificates {
            return self.primaries(lp, domain_sid);
        }
        let root = Query {
            attributes: &["configurationNamingContext"],
            ..Query::new("", Scope::Base, "(objectClass=*)")
        };
        let ldap = self.ldap;
        ldap.search(lp, &root, move |lp, root| {
            let configuration = root.map_err(Error::Ldap).and_then(|root| {
                root.entries
                    .first()
                    .and_then(|entry| text(entry, "configurationNamingContext"))
                    .ok_or_else(|| missing(&self.domain, "the root DSE names no configuration".to_owned()))
            });
            let configuration = match configuration {
                Ok(configuration) => configuration,
                Err(error) => return self.fail(lp, error),
            };
            let store = format!("CN=NTAuthCertificates,CN=Public Key Services,CN=Services,{configuration}");
            let query = Query {
                attributes: &["cACertificate"],
                ..Query::new(&store, Scope::Base, "(objectClass=*)")
            };
            ldap.search(lp, &query, move |lp, found| {
                let cas = match found {
                    Ok(found) => found
                        .entries
                        .first()
                        .and_then(|entry| entry.get("cACertificate"))
                        .map(|cas| cas.values.clone())
                        .unwrap_or_default(),
                    Err(error) if error.code() == Some(ResultCode::NO_SUCH_OBJECT) => Vec::new(),
                    Err(error) => return self.fail(lp, Error::Ldap(error)),
                };
                Reading { cas, ..self }.primaries(lp, domain_sid);
            });
        });
    }

    fn primaries(self, lp: &mut Loop, domain_sid: Sid) {
        let Some(names) = self.names.clone() else {
            return self.accounts(lp, domain_sid, Primaries::default());
        };
        let filter = match primaries_filter(&domain_sid) {
            Ok(filter) => filter,
            Err(error) => return later(lp, self.done, Err(error)),
        };
        let gid = names.gid.clone();
        let attributes = ["sAMAccountName", "objectSid", "objectGUID", "groupType", &gid];
        let base = self.ad().base.clone();
        let scope = [domain_scope()];
        let query = Query {
            attributes: &attributes,
            controls: &scope,
            ..Query::new(&base, Scope::Subtree, &filter)
        };
        let ldap = self.ldap;
        ldap.search(lp, &query, move |lp, found| {
            let found = match found {
                Ok(found) => found,
                Err(error) => return self.fail(lp, Error::Ldap(error)),
            };
            let primaries = primaries(&self.domain, self.ad(), &names, &domain_sid, found.entries);
            match primaries {
                Ok(primaries) => self.accounts(lp, domain_sid, primaries),
                Err(error) => self.fail(lp, error),
            }
        });
    }

    fn accounts(self, lp: &mut Loop, domain_sid: Sid, primaries: Primaries) {
        let mut attributes: Vec<String> = [
            "sAMAccountName",
            "objectSid",
            "sIDHistory",
            "objectGUID",
            "objectClass",
            "displayName",
            "primaryGroupID",
            "uidNumber",
        ]
        .map(str::to_owned)
        .to_vec();
        if let Some(names) = &self.names {
            for name in [&names.uid, &names.gid, &names.home, &names.shell, &names.gecos] {
                if !attributes.contains(name) {
                    attributes.push(name.clone());
                }
            }
        }
        if self.domain.certificates {
            attributes.extend(["userCertificate", "altSecurityIdentities"].map(str::to_owned));
        }
        let attributes: Vec<&str> = attributes.iter().map(String::as_str).collect();
        let base = self.ad().base.clone();
        let filter = changed("(objectClass=user)", self.since);
        let scope = [domain_scope()];
        let query = Query {
            attributes: &attributes,
            controls: &scope,
            ..Query::new(&base, Scope::Subtree, &filter)
        };
        let name: Arc<str> = Arc::from(self.domain.name.as_str());
        let slot = Rc::clone(&self.slot);
        let store = into_mirror(&self.domain);
        stream(
            lp,
            self.ldap,
            &query,
            |_| true,
            None,
            &slot,
            move |entries| Ok(mirrored(&name, Class::Account, entries, guid)),
            store,
            Box::new(move |lp, read| match read {
                Ok(()) => self.groups(lp, domain_sid, primaries),
                Err(error) => self.fail(lp, error),
            }),
        );
    }

    fn groups(self, lp: &mut Loop, domain_sid: Sid, primaries: Primaries) {
        let mut attributes = vec![
            "sAMAccountName",
            "objectSid",
            "sIDHistory",
            "objectGUID",
            "groupType",
            "member",
        ];
        let gid = self.names.as_ref().map(|names| names.gid.clone());
        if let Some(gid) = &gid {
            attributes.push(gid);
        }
        let base = self.ad().base.clone();
        let filter = changed("(objectClass=group)", self.since);
        let controls = [extended_dn::control(), domain_scope()];
        let query = Query {
            attributes: &attributes,
            controls: &controls,
            ..Query::new(&base, Scope::Subtree, &filter)
        };
        let Reading {
            domain,
            ldap,
            names,
            slot,
            since,
            position,
            cas,
            done,
        } = self;
        let context = Context {
            domain_sid,
            names: names.as_deref().cloned(),
            primaries,
        };
        let context = match encode_context(&context) {
            Ok(context) => context,
            Err(error) => return later(lp, done, Err(error)),
        };
        let name: Arc<str> = Arc::from(domain.name.as_str());
        let store = into_mirror(&domain);
        let keep: fn(&Entry) -> bool = match since {
            None => security_group,
            Some(_) => |_| true,
        };
        stream(
            lp,
            ldap,
            &query,
            keep,
            Some(Rc::from("member")),
            &slot,
            move |entries| Ok(kept_groups(&name, entries)),
            store,
            Box::new(move |lp, read| {
                done(
                    lp,
                    read.map(|()| Fetched {
                        context,
                        mark: position,
                        cas,
                    }),
                )
            }),
        );
    }
}

fn changed(filter: &str, since: Option<u64>) -> String {
    match since {
        None => filter.to_owned(),
        Some(usn) => format!("(&{filter}(uSNChanged>={}))", usn.saturating_add(1)),
    }
}

fn kept_groups(name: &Arc<str>, entries: Vec<Entry>) -> Vec<Mirrored> {
    let mut kept = mirrored(name, Class::Group, entries, guid);
    for group in &mut kept {
        if group.entry.as_ref().is_some_and(|entry| !security_group(entry)) {
            group.entry = None;
        }
    }
    kept
}

#[derive(Serialize, Deserialize)]
struct MarkRecord<'a> {
    dc: &'a str,
    invocation_id: FixedOpaque<16>,
    usn: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark {
    dc: String,
    invocation_id: [u8; 16],
    usn: u64,
}

fn encode_mark(mark: &Mark) -> Result<Vec<u8>> {
    Ok(truenas_xdr::to_bytes(&MarkRecord {
        dc: &mark.dc,
        invocation_id: FixedOpaque(mark.invocation_id),
        usn: mark.usn,
    })?)
}

fn decode_mark(bytes: &[u8]) -> Result<Mark> {
    let record: MarkRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    Ok(Mark {
        dc: record.dc.to_owned(),
        invocation_id: record.invocation_id.0,
        usn: record.usn,
    })
}

pub(super) fn position(lp: &mut Loop, ldap: Ldap, done: Callback<Vec<u8>>) {
    let root = Query {
        attributes: &["dsServiceName", "dnsHostName", "highestCommittedUSN"],
        ..Query::new("", Scope::Base, "(objectClass=*)")
    };
    ldap.search(lp, &root, move |lp, found| {
        let root = match found {
            Ok(found) => found.entries.into_iter().next(),
            Err(error) => return done(lp, Err(Error::Ldap(error))),
        };
        let parts = root.as_ref().and_then(|root| {
            let usn = text(root, "highestCommittedUSN")?.parse::<u64>().ok()?;
            Some((text(root, "dsServiceName")?, text(root, "dnsHostName")?, usn))
        });
        let Some((service, dc, usn)) = parts else {
            return done(lp, Ok(Vec::new()));
        };
        let query = Query {
            attributes: &["invocationId"],
            ..Query::new(&service, Scope::Base, "(objectClass=*)")
        };
        ldap.search(lp, &query, move |lp, found| {
            let id = match found {
                Ok(found) => found
                    .entries
                    .first()
                    .and_then(|entry| entry.get("invocationId"))
                    .and_then(|id| id.values.first())
                    .and_then(|id| <[u8; 16]>::try_from(id.as_slice()).ok()),
                Err(error) => return done(lp, Err(Error::Ldap(error))),
            };
            let Some(invocation_id) = id else {
                return done(lp, Ok(Vec::new()));
            };
            let mark = Mark {
                dc: dc.to_ascii_lowercase(),
                invocation_id,
                usn,
            };
            done(lp, encode_mark(&mark));
        });
    });
}

pub(super) fn continues(mark: &[u8], position: &[u8]) -> bool {
    match (decode_mark(mark), decode_mark(position)) {
        (Ok(mark), Ok(position)) => {
            mark.dc == position.dc && mark.invocation_id == position.invocation_id && position.usn >= mark.usn
        }
        _ => false,
    }
}

pub(super) fn presence(lp: &mut Loop, domain: Rc<Domain>, ldap: Ldap, slot: Slot, done: Callback<()>) {
    let Kind::Ad(ad) = &domain.kind else {
        return later(
            lp,
            done,
            Err(Error::Unsupported("a domain that is not AD".to_owned())),
        );
    };
    let base = ad.base.clone();
    let groups_base = base.clone();
    let scope = [domain_scope()];
    let accounts = Query {
        attributes: &["objectGUID"],
        controls: &scope,
        ..Query::new(&base, Scope::Subtree, "(objectClass=user)")
    };
    let groups_slot = Rc::clone(&slot);
    present(
        lp,
        ldap,
        &accounts,
        |_| true,
        &slot,
        Class::Account,
        guid,
        Box::new(move |lp, walked| {
            if let Err(error) = walked {
                return done(lp, Err(error));
            }
            let scope = [domain_scope()];
            let groups = Query {
                attributes: &["objectGUID", "groupType"],
                controls: &scope,
                ..Query::new(&groups_base, Scope::Subtree, "(objectClass=group)")
            };
            present(
                lp,
                ldap,
                &groups,
                security_group,
                &groups_slot,
                Class::Group,
                guid,
                done,
            );
        }),
    );
}

fn guid(entry: &Entry) -> Option<Vec<u8>> {
    schema::OBJECT_GUID
        .first(entry)
        .ok()
        .flatten()
        .map(|guid| guid.to_vec())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Context {
    domain_sid: Sid,
    names: Option<Attributes>,
    primaries: Primaries,
}

#[derive(Serialize, Deserialize)]
struct NamesRecord<'a> {
    uid: &'a str,
    gid: &'a str,
    home: &'a str,
    shell: &'a str,
    gecos: &'a str,
}

#[derive(Serialize, Deserialize)]
struct ContextRecord<'a> {
    #[serde(borrow)]
    domain_sid: VarOpaqueRef<'a>,
    #[serde(borrow)]
    names: Option<NamesRecord<'a>>,
    users_gid: Option<u32>,
    guests_gid: Option<u32>,
}

fn encode_context(context: &Context) -> Result<Vec<u8>> {
    let sid = context.domain_sid.to_bytes();
    let record = ContextRecord {
        domain_sid: VarOpaqueRef(&sid),
        names: context.names.as_ref().map(|names| NamesRecord {
            uid: &names.uid,
            gid: &names.gid,
            home: &names.home,
            shell: &names.shell,
            gecos: &names.gecos,
        }),
        users_gid: context.primaries.users,
        guests_gid: context.primaries.guests,
    };
    Ok(truenas_xdr::to_bytes(&record)?)
}

fn decode_context(domain: &Domain, bytes: &[u8]) -> Result<Context> {
    let record: ContextRecord<'_> = truenas_xdr::from_bytes_with(bytes, Strictness::Strict)?;
    let domain_sid = Sid::from_bytes(record.domain_sid.0).map_err(|_| Error::Mapping {
        domain: domain.name.clone(),
        entry: domain.name.clone(),
        reason: "the mirror holds a domain SID that does not parse".to_owned(),
    })?;
    Ok(Context {
        domain_sid,
        names: record.names.map(|names| Attributes {
            uid: names.uid.to_owned(),
            gid: names.gid.to_owned(),
            home: names.home.to_owned(),
            shell: names.shell.to_owned(),
            gecos: names.gecos.to_owned(),
        }),
        primaries: Primaries {
            users: record.users_gid,
            guests: record.guests_gid,
        },
    })
}

pub(super) fn derive(
    staging: &mut Staging,
    mirror: &Mirror,
    domain: &Domain,
    ad: &Ad,
    context: &[u8],
) -> Result<()> {
    let context = decode_context(domain, context)?;
    staging.claim_domain_sid(&domain.name, &context.domain_sid)?;
    let names = context.names.as_ref();
    each_batch(mirror, &domain.name, Class::Account, |entries| {
        let keys = if domain.certificates {
            certificate_keys(
                &entries,
                "userCertificate",
                |entry| alt_security_keys(entry, schema::OBJECT_SID.first(entry).ok().flatten().as_ref()),
                |entry| {
                    schema::OBJECT_GUID
                        .first(entry)
                        .ok()
                        .flatten()
                        .map(|guid| guid_key(&guid))
                },
            )
        } else {
            Default::default()
        };
        let (accounts, unserved) =
            accounts(domain, ad, names, &context.domain_sid, entries, context.primaries)?;
        let users = accounts
            .iter()
            .filter_map(|account| account.user.as_ref().map(|user| (&account.dn, &user.name)));
        let mapped = mappings(&keys, users);
        staging.add_accounts(&accounts, &unserved)?;
        staging.add_certificates(&mapped)
    })?;
    staging.index_users()?;
    each_batch(mirror, &domain.name, Class::Group, |entries| {
        let (staged, unserved) = groups(domain, ad, names, &context.domain_sid, entries)?;
        staging.add_groups(&staged, &unserved)
    })
}

fn guid_key(guid: &[u8; 16]) -> String {
    guid.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn pinned(domain: &Domain, ad: &Ad, sid: Sid) -> Result<Sid> {
    match &ad.sid {
        Some(trusted) if *trusted != sid => Err(Error::Mapping {
            domain: domain.name.clone(),
            entry: ad.base.clone(),
            reason: format!("its SID {sid} is not {trusted}, the SID that the trust gives the domain"),
        }),
        _ => Ok(sid),
    }
}

fn missing(domain: &Domain, what: String) -> Error {
    Error::Mapping {
        domain: domain.name.clone(),
        entry: "the schema".to_owned(),
        reason: what,
    }
}

fn attributes(domain: &Domain, oids: [&str; 6], entries: &[Entry]) -> Result<Attributes> {
    let mut names: [Option<String>; 6] = Default::default();
    for entry in entries {
        let Some(oid) = entry.first("attributeId") else {
            continue;
        };
        if let Some(at) = oids.iter().position(|known| known.eq_ignore_ascii_case(oid)) {
            names[at] = text(entry, "lDAPDisplayName");
        }
    }
    let [
        Some(uid),
        Some(gid),
        Some(home),
        Some(shell),
        Some(gecos),
        Some(_),
    ] = names
    else {
        let absent = oids.iter().zip(&names).find(|(_, name)| name.is_none());
        let oid = absent.map_or("", |(oid, _)| *oid);
        return Err(missing(domain, format!("the schema has no attribute {oid}")));
    };
    Ok(Attributes {
        uid,
        gid,
        home,
        shell,
        gecos,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Primaries {
    users: Option<u32>,
    guests: Option<u32>,
}

fn principal(domain: &Domain, domain_sid: &Sid, entry: Entry) -> Result<Option<Principal>> {
    let Ok(Some(sid)) = schema::OBJECT_SID.first(&entry) else {
        return Ok(None);
    };
    if sid.domain().as_ref() != Some(domain_sid) {
        return Ok(None);
    }
    let (Some(account), Some(rid)) = (text(&entry, "sAMAccountName"), sid.rid()) else {
        return Ok(None);
    };
    let guid = schema::OBJECT_GUID
        .first(&entry)
        .ok()
        .flatten()
        .ok_or_else(|| Error::Mapping {
            domain: domain.name.clone(),
            entry: entry.dn.clone(),
            reason: "it has no objectGUID of 16 bytes".to_owned(),
        })?;
    let history = schema::SID_HISTORY.values(&entry).map_err(|_| Error::Mapping {
        domain: domain.name.clone(),
        entry: entry.dn.clone(),
        reason: "its sIDHistory holds a value that is not a SID".to_owned(),
    })?;
    Ok(Some(Principal {
        entry,
        sid,
        rid,
        account,
        guid,
        history,
    }))
}

fn primaries_filter(domain_sid: &Sid) -> Result<String> {
    let mut filter = String::from("(&(objectClass=group)(|");
    for rid in [DOMAIN_GROUP_RID_USERS, DOMAIN_GROUP_RID_GUESTS] {
        let sid: Sid = format!("{domain_sid}-{rid}")
            .parse()
            .map_err(|_| Error::Record("a SID of the domain that does not parse"))?;
        filter.push_str(&format!("(objectSid={})", escape(&sid.to_bytes())));
    }
    filter.push_str("))");
    Ok(filter)
}

fn primaries(
    domain: &Domain,
    ad: &Ad,
    names: &Attributes,
    domain_sid: &Sid,
    entries: Vec<Entry>,
) -> Result<Primaries> {
    let range = ad.idmap.range();
    let mut primaries = Primaries::default();
    for entry in entries.into_iter().filter(security_group) {
        let Some(group) = principal(domain, domain_sid, entry)? else {
            continue;
        };
        let gid = number(&group.entry, &names.gid).filter(|gid| range.contains(*gid));
        match group.rid {
            DOMAIN_GROUP_RID_USERS => primaries.users = gid,
            DOMAIN_GROUP_RID_GUESTS => primaries.guests = gid,
            _ => {}
        }
    }
    Ok(primaries)
}

fn groups(
    domain: &Domain,
    ad: &Ad,
    names: Option<&Attributes>,
    domain_sid: &Sid,
    entries: Vec<Entry>,
) -> Result<Served<Staged>> {
    let range = ad.idmap.range();
    let mut staged = Vec::new();
    let mut unserved = Vec::new();
    for entry in entries {
        let Some(group) = principal(domain, domain_sid, entry)? else {
            continue;
        };
        let gid = match names {
            Some(names) => number(&group.entry, &names.gid),
            None => range.low.checked_add(group.rid),
        };
        let gid = gid.filter(|gid| range.contains(*gid));
        if gid.is_none() {
            unserved.push(group.sid.clone());
        }
        let mut members = Vec::new();
        for value in texts(&group.entry, "member") {
            let Some(member) = ExtendedDn::parse(&value) else {
                return Err(Error::Mapping {
                    domain: domain.name.clone(),
                    entry: group.entry.dn.clone(),
                    reason: format!("its member {value:?} is not an extended DN"),
                });
            };
            members.push(Member::Dn(guid_key(&member.guid)));
        }
        staged.push(Staged {
            dn: guid_key(&group.guid),
            group: gid.map(|gid| Group {
                domain: domain.name.clone(),
                name: winbind_name(&ad.netbios_name, &group.account, ad.default_domain),
                gid,
                members: Vec::new(),
                identity: Identity::Ad {
                    sid: group.sid.clone(),
                    guid: group.guid,
                    history: history(ad, &group),
                },
            }),
            members,
            primaries_of: Some(group.rid),
            aliases: Vec::new(),
        });
    }
    Ok((staged, unserved))
}

fn accounts(
    domain: &Domain,
    ad: &Ad,
    names: Option<&Attributes>,
    domain_sid: &Sid,
    entries: Vec<Entry>,
    primaries: Primaries,
) -> Result<Served<Account>> {
    let mut found = Vec::new();
    let mut unserved = Vec::new();
    for entry in entries {
        let Some(account) = principal(domain, domain_sid, entry)? else {
            continue;
        };
        if texts(&account.entry, "objectClass")
            .iter()
            .any(|class| class.eq_ignore_ascii_case("computer"))
        {
            unserved.push(account.sid);
            continue;
        }
        let primary = account
            .entry
            .first("uidNumber")
            .filter(|uid| uid.trim() != "0")
            .and_then(|_| number(&account.entry, "primaryGroupID"));
        let user = user(domain, ad, names, &account, primaries)?;
        if user.is_none() {
            unserved.push(account.sid.clone());
        }
        found.push(Account {
            dn: guid_key(&account.guid),
            name: winbind_name(&ad.netbios_name, &account.account, ad.default_domain),
            user,
            member: true,
            primary,
            aliases: Vec::new(),
        });
    }
    Ok((found, unserved))
}

fn user(
    domain: &Domain,
    ad: &Ad,
    names: Option<&Attributes>,
    account: &Principal,
    primaries: Primaries,
) -> Result<Option<User>> {
    let range = ad.idmap.range();
    let uid = match names {
        Some(names) => number(&account.entry, &names.uid),
        None => range.low.checked_add(account.rid),
    };
    let Some(uid) = uid.filter(|uid| range.contains(*uid)) else {
        return Ok(None);
    };
    let guest = account.rid == DOMAIN_USER_RID_GUEST;
    let of_primary = match names {
        Some(_) if guest => primaries.guests,
        Some(_) => primaries.users,
        None => {
            let primary = if guest {
                DOMAIN_GROUP_RID_GUESTS
            } else {
                DOMAIN_GROUP_RID_USERS
            };
            range.low.checked_add(primary).filter(|gid| range.contains(*gid))
        }
    };
    let gid = match (&ad.idmap, names) {
        (
            Idmap::Ad {
                unix_primary_group: true,
                ..
            },
            Some(names),
        ) => number(&account.entry, &names.gid).or(of_primary),
        _ => of_primary,
    };
    let Some(gid) = gid else {
        return Ok(None);
    };
    let nss_info = match (&ad.idmap, names) {
        (
            Idmap::Ad {
                unix_nss_info: true, ..
            },
            Some(names),
        ) => Some(names),
        _ => None,
    };
    let from_directory =
        |name: fn(&Attributes) -> &String| nss_info.and_then(|names| text(&account.entry, name(names)));
    let home = from_directory(|names| &names.home).unwrap_or_else(|| ad.homedir.clone());
    let shell = from_directory(|names| &names.shell).unwrap_or_else(|| ad.shell.clone());
    let expand = |what: &str, template: &str| {
        winbind_template(template, &ad.netbios_name, &account.account).map_err(|letter| Error::Mapping {
            domain: domain.name.clone(),
            entry: account.entry.dn.clone(),
            reason: format!("its {what} uses %{letter}, which the cache cannot fill in as winbindd does"),
        })
    };
    let user = User {
        domain: domain.name.clone(),
        name: winbind_name(&ad.netbios_name, &account.account, ad.default_domain),
        uid,
        gid,
        gecos: from_directory(|names| &names.gecos).unwrap_or_default(),
        home: expand("home", &home)?,
        shell: expand("shell", &shell)?,
        display_name: text(&account.entry, "displayName"),
        principal: Some(format!("{}@{}", account.account, ad.realm)),
        identity: Identity::Ad {
            sid: account.sid.clone(),
            guid: account.guid,
            history: history(ad, account),
        },
    };
    Ok(Some(user))
}

fn history(ad: &Ad, principal: &Principal) -> Vec<Sid> {
    if principal.history.is_empty() {
        return Vec::new();
    }
    let own = principal.sid.domain();
    principal
        .history
        .iter()
        .filter(|sid| crosses(ad, own.as_ref(), sid))
        .cloned()
        .collect()
}

fn crosses(ad: &Ad, own: Option<&Sid>, sid: &Sid) -> bool {
    let (5, [21, _, _, _, rid]) = (sid.authority(), sid.sub_authorities()) else {
        return false;
    };
    let Some(routed) = &ad.history_from else {
        return true;
    };
    sid.domain()
        .is_some_and(|domain| routed.contains(&domain) && (*rid >= 1000 || own == Some(&domain)))
}

fn security_group(group: &Entry) -> bool {
    schema::GROUP_TYPE
        .first(group)
        .ok()
        .flatten()
        .is_some_and(|flags| flags.cast_unsigned() & GROUP_TYPE_SECURITY_ENABLED != 0)
}

#[cfg(test)]
mod tests {
    use super::{Mark, changed, continues, decode_mark, encode_mark, kept_groups};
    use truenas_ldap::client::{Attribute, Entry};
    use truenas_rds_common::sid::Sid;

    use super::{Attributes, Primaries, pinned, primaries_filter, security_group};
    use crate::config::{Ad, Config, Domain, Kind};
    use crate::error::{Error, Result};
    use crate::model::{Group, User};
    use crate::store::{Cache, Page, Staging};

    struct Entries {
        users: Vec<User>,
        groups: Vec<Group>,
    }

    fn entries(
        domain: &Domain,
        ad: &Ad,
        names: Option<&Attributes>,
        sid: &Sid,
        accounts: Vec<Entry>,
        groups: Vec<Entry>,
    ) -> Result<Entries> {
        let (_dir, cache) = cached(domain, ad, names, sid, accounts, groups)?;
        let all = Page {
            limit: usize::MAX,
            ..Page::default()
        };
        Ok(Entries {
            users: cache.users(&all)?,
            groups: cache.groups(&all)?,
        })
    }

    fn cached(
        domain: &Domain,
        ad: &Ad,
        names: Option<&Attributes>,
        sid: &Sid,
        accounts: Vec<Entry>,
        groups: Vec<Entry>,
    ) -> Result<(tempfile::TempDir, Cache)> {
        let dir = tempfile::tempdir().unwrap();
        let groups: Vec<Entry> = groups.into_iter().filter(security_group).collect();
        let primaries = match names {
            Some(names) => super::primaries(domain, ad, names, sid, groups.clone())?,
            None => Primaries::default(),
        };
        let (accounts, unserved) = super::accounts(domain, ad, names, sid, accounts, primaries)?;
        let (staged, unserved_groups) = super::groups(domain, ad, names, sid, groups)?;
        let mut staging = Staging::begin(dir.path())?;
        staging.add_accounts(&accounts, &unserved)?;
        staging.index_users()?;
        staging.add_groups(&staged, &unserved_groups)?;
        staging.end_domain()?;
        staging.finish()?;
        staging.commit(&[], &[], &[])?;
        let cache = Cache::open(dir.path())?;
        Ok((dir, cache))
    }

    const DOMAIN: &str = "S-1-5-21-1-2-3";

    fn domain(idmap: &str) -> (Domain, Ad) {
        let text = format!("[cache]\npath = /c\n[domain ad.example]\nkind = ad\nnetbios_name = AD\n{idmap}");
        let mut config = Config::parse(&text).unwrap();
        let domain = config.domains.remove(0);
        let Kind::Ad(ad) = domain.kind.clone() else {
            panic!("{:?}", domain.kind);
        };
        (domain, ad)
    }

    fn dn(account: &str) -> String {
        format!("CN={account},DC=ad,DC=example")
    }

    fn principal(rid: u32, account: &str, more: &[(&str, &str)]) -> Entry {
        let sid: Sid = format!("{DOMAIN}-{rid}").parse().unwrap();
        let attribute = |name: &str, value: Vec<u8>| Attribute {
            name: name.to_owned(),
            values: vec![value],
        };
        let mut attributes = vec![
            attribute("objectSid", sid.to_bytes()),
            attribute("objectGUID", rid.to_le_bytes().repeat(4)),
            attribute("sAMAccountName", account.as_bytes().to_vec()),
        ];
        attributes.extend(
            more.iter()
                .map(|(name, value)| attribute(name, value.as_bytes().to_vec())),
        );
        Entry {
            dn: dn(account),
            attributes,
        }
    }

    /// [MS-LSAT] 3.1.1.1.7: an account and a group migrated from another domain keep the SIDs of their
    /// histories, and a value there that is not a SID is refused.
    #[test]
    fn the_sids_of_a_history() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let sid: Sid = DOMAIN.parse().unwrap();
        let (old, old_group) = ("S-1-5-21-9-8-7-1104", "S-1-5-21-9-8-7-1201");
        let accounts = vec![with_history(principal(1104, "alice", &[]), &[old])];
        let groups = vec![with_history(
            principal(1201, "Ops", &[("groupType", "-2147483646")]),
            &[old_group],
        )];
        let found = entries(&domain, &ad, None, &sid, accounts, groups).unwrap();
        assert_eq!(found.users[0].identity.history(), sids(&[old]));
        assert_eq!(found.groups[0].identity.history(), sids(&[old_group]));
        let broken = vec![principal(1104, "alice", &[("sIDHistory", "\x01\x02\x03")])];
        let refused = entries(&domain, &ad, None, &sid, broken, Vec::new()).err();
        assert!(matches!(refused, Some(Error::Mapping { .. })), "{refused:?}");
    }

    fn with_history(entry: Entry, sids: &[&str]) -> Entry {
        let mut entry = entry;
        entry.attributes.push(Attribute {
            name: "sIDHistory".to_owned(),
            values: sids
                .iter()
                .map(|text| text.parse::<Sid>().unwrap().to_bytes())
                .collect(),
        });
        entry
    }

    fn sids(texts: &[&str]) -> Vec<Sid> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    /// [MS-PAC] 4.1.2.2: an entry of a domain that a trust reaches keeps of its history only what the trust
    /// lets across, an account of a domain that the trust routes and below RID 1000 only one of its own
    /// domain, and no entry keeps a SID that names no account.
    #[test]
    fn a_history_keeps_what_crosses_the_trust() {
        let (domain, mut ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let sid: Sid = DOMAIN.parse().unwrap();
        let held = [
            "S-1-5-21-4-5-6-1108",
            "S-1-5-21-4-5-6-512",
            "S-1-5-21-1-2-3-500",
            "S-1-5-21-7-7-7-1109",
            "S-1-5-32-544",
            "S-1-5-21-4-5-6",
            "S-1-1-0",
        ];
        let carol = with_history(principal(1107, "carol", &[]), &held);
        ad.history_from = Some(sids(&[DOMAIN, "S-1-5-21-4-5-6"]));
        let found = entries(&domain, &ad, None, &sid, vec![carol.clone()], Vec::new()).unwrap();
        assert_eq!(
            found.users[0].identity.history(),
            sids(&["S-1-5-21-4-5-6-1108", "S-1-5-21-1-2-3-500"])
        );
        ad.history_from = None;
        let found = entries(&domain, &ad, None, &sid, vec![carol], Vec::new()).unwrap();
        assert_eq!(
            found.users[0].identity.history(),
            sids(&[
                "S-1-5-21-4-5-6-1108",
                "S-1-5-21-4-5-6-512",
                "S-1-5-21-1-2-3-500",
                "S-1-5-21-7-7-7-1109"
            ])
        );
    }

    /// [MS-LSAT] 3.1.1.1.7: a SID that an object of the read holds as its own, whether it is served and
    /// whether it is a user or a group, finds no entry through another's history.
    #[test]
    fn a_sid_that_an_object_holds_is_not_answered_from_a_history() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let sid: Sid = DOMAIN.parse().unwrap();
        let accounts = vec![
            principal(1104, "alice", &[]),
            principal(15000, "unmapped", &[]),
            principal(1105, "pc$", &[("objectClass", "computer")]),
            with_history(
                principal(1106, "bob", &[]),
                &[
                    "S-1-5-21-1-2-3-15000",
                    "S-1-5-21-1-2-3-1201",
                    "S-1-5-21-1-2-3-1105",
                    "S-1-5-21-9-8-7-1110",
                ],
            ),
        ];
        let groups = vec![
            with_history(
                principal(1201, "Ops", &[("groupType", "-2147483646")]),
                &[
                    "S-1-5-21-1-2-3-1104",
                    "S-1-5-21-9-8-7-1202",
                    "S-1-5-21-1-2-3-15001",
                ],
            ),
            principal(15001, "Unmapped", &[("groupType", "-2147483646")]),
        ];
        let (_dir, cache) = cached(&domain, &ad, None, &sid, accounts, groups).unwrap();
        let user = |text: &str| {
            cache
                .user_by_sid(&text.parse().unwrap())
                .unwrap()
                .map(|user| user.name)
        };
        let group = |text: &str| {
            cache
                .group_by_sid(&text.parse().unwrap())
                .unwrap()
                .map(|group| group.name)
        };
        for owned in [
            "S-1-5-21-1-2-3-15000",
            "S-1-5-21-1-2-3-1201",
            "S-1-5-21-1-2-3-1105",
        ] {
            assert_eq!(user(owned), None, "{owned}");
        }
        assert_eq!(user("S-1-5-21-9-8-7-1110").as_deref(), Some("AD\\bob"));
        assert_eq!(user("S-1-5-21-1-2-3-1104").as_deref(), Some("AD\\alice"));
        assert_eq!(group("S-1-5-21-1-2-3-1104"), None);
        assert_eq!(group("S-1-5-21-1-2-3-15001"), None);
        assert_eq!(group("S-1-5-21-9-8-7-1202").as_deref(), Some("AD\\ops"));
    }

    /// [MS-ADTS] 2.2.12.
    #[test]
    fn only_security_groups_are_listed() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let groups = vec![
            principal(513, "Domain Users", &[("groupType", "-2147483646")]),
            principal(1001, "Global", &[("groupType", "-2147483646")]),
            principal(1002, "Local", &[("groupType", "-2147483644")]),
            principal(1003, "Universal", &[("groupType", "-2147483640")]),
            principal(1004, "Global list", &[("groupType", "2")]),
            principal(1005, "Universal list", &[("groupType", "8")]),
            principal(1006, "Untyped", &[]),
        ];
        let sid = DOMAIN.parse().unwrap();
        let found = entries(&domain, &ad, None, &sid, Vec::new(), groups).unwrap();
        let groups: Vec<(&str, u32)> = found
            .groups
            .iter()
            .map(|group| (group.name.as_str(), group.gid))
            .collect();
        assert_eq!(
            groups,
            [
                ("AD\\domain users", 10513),
                ("AD\\global", 11001),
                ("AD\\local", 11002),
                ("AD\\universal", 11003),
            ]
        );
    }

    #[test]
    fn members_are_users_at_any_depth() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let security = ("groupType", "-2147483646");
        let accounts = vec![
            principal(1101, "Alice", &[]),
            principal(1102, "Bob", &[]),
            principal(1103, "Carol", &[]),
            principal(1104, "NAS$", &[("objectClass", "computer")]),
        ];
        let foreign: Sid = "S-1-5-21-9-9-9-1101".parse().unwrap();
        let foreign = format!(
            "<GUID={}>;<SID={}>;CN={foreign},CN=ForeignSecurityPrincipals,DC=ad,DC=example",
            hex(&[0x99; 16]),
            hex(&foreign.to_bytes())
        );
        let ops_members = [
            member(1101, "alice"),
            member(1202, "Leads").to_uppercase(),
            member(1203, "List"),
            member(1104, "NAS$"),
            foreign,
        ];
        let leads_members = [member(1102, "Bob"), member(1201, "Ops")];
        let list_members = [member(1103, "Carol")];
        let groups = vec![
            principal(513, "Domain Users", &[security]),
            with_members(principal(1201, "Ops", &[security]), &ops_members),
            with_members(principal(1202, "Leads", &[security]), &leads_members),
            with_members(principal(1203, "List", &[("groupType", "2")]), &list_members),
        ];
        let sid = DOMAIN.parse().unwrap();
        let found = entries(&domain, &ad, None, &sid, accounts, groups).unwrap();
        let members: Vec<(&str, Vec<&str>)> = found
            .groups
            .iter()
            .map(|group| {
                (
                    group.name.as_str(),
                    group.members.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            members,
            [
                ("AD\\domain users", vec![]),
                ("AD\\leads", vec!["AD\\alice", "AD\\bob"]),
                ("AD\\ops", vec!["AD\\alice", "AD\\bob"]),
            ]
        );
    }

    #[test]
    fn primary_members_and_members_without_ids() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-11999\n");
        let security = ("groupType", "-2147483646");
        let accounts = vec![
            principal(1101, "Alice", &[("uidNumber", "7"), ("primaryGroupID", "513")]),
            principal(1102, "Bob", &[("primaryGroupID", "513")]),
            principal(1103, "Carol", &[("uidNumber", "0"), ("primaryGroupID", "513")]),
            principal(5000, "Dave", &[("uidNumber", "9"), ("primaryGroupID", "513")]),
        ];
        let groups = vec![
            principal(513, "Domain Users", &[security]),
            with_members(principal(1201, "Ops", &[security]), &[member(5000, "Dave")]),
        ];
        let sid = DOMAIN.parse().unwrap();
        let found = entries(&domain, &ad, None, &sid, accounts, groups).unwrap();
        let users: Vec<&str> = found.users.iter().map(|user| user.name.as_str()).collect();
        assert_eq!(users, ["AD\\alice", "AD\\bob", "AD\\carol"]);
        let members: Vec<(&str, Vec<&str>)> = found
            .groups
            .iter()
            .map(|group| {
                (
                    group.name.as_str(),
                    group.members.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            members,
            [
                ("AD\\domain users", vec!["AD\\alice", "AD\\dave"]),
                ("AD\\ops", vec!["AD\\dave"]),
            ]
        );
    }

    /// [MS-DTYP] 2.4.2.2 and RFC 4515 §3.
    #[test]
    fn primary_groups_are_found_by_sid() {
        let sid = DOMAIN.parse().unwrap();
        let domain = r"\01\05\00\00\00\00\00\05\15\00\00\00\01\00\00\00\02\00\00\00\03\00\00\00";
        let users = format!("(objectSid={domain}\\01\\02\\00\\00)");
        let guests = format!("(objectSid={domain}\\02\\02\\00\\00)");
        assert_eq!(
            primaries_filter(&sid).unwrap(),
            format!("(&(objectClass=group)(|{users}{guests}))")
        );
    }

    fn with_members(mut entry: Entry, members: &[impl AsRef<str>]) -> Entry {
        entry.attributes.push(Attribute {
            name: "member".to_owned(),
            values: members.iter().map(|dn| dn.as_ref().as_bytes().to_vec()).collect(),
        });
        entry
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    /// [MS-ADTS] 3.1.1.3.4.1.5, the extended DN of the principal that `principal` makes of `rid`.
    fn member(rid: u32, account: &str) -> String {
        let sid: Sid = format!("{DOMAIN}-{rid}").parse().unwrap();
        format!(
            "<GUID={}>;<SID={}>;{}",
            hex(&rid.to_le_bytes().repeat(4)),
            hex(&sid.to_bytes()),
            dn(account)
        )
    }

    /// [MS-ADTS] 3.1.1.3.4.1.5, whose extended DN names a member by its GUID, which a rename or a move
    /// keeps, while its DN may be another entry's by the time the group is read again.
    #[test]
    fn a_member_is_its_guid_whatever_its_dn() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let security = ("groupType", "-2147483646");
        let mut moved = principal(1101, "Alice", &[]);
        moved.dn = dn("Alice Moved");
        let mut reused = principal(1102, "Mallory", &[]);
        reused.dn = dn("Alice");
        let groups = vec![
            principal(513, "Domain Users", &[security]),
            with_members(principal(1201, "Ops", &[security]), &[member(1101, "Alice")]),
        ];
        let sid = DOMAIN.parse().unwrap();
        let found = entries(&domain, &ad, None, &sid, vec![moved, reused], groups).unwrap();
        let ops = found.groups.iter().find(|group| group.name == "AD\\ops").unwrap();
        assert_eq!(ops.members, ["AD\\alice"]);
    }

    #[test]
    fn a_member_without_its_guid_is_refused() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let security = ("groupType", "-2147483646");
        let groups = vec![with_members(principal(1201, "Ops", &[security]), &[dn("Alice")])];
        let sid = DOMAIN.parse().unwrap();
        let (entry, reason) = refused(entries(&domain, &ad, None, &sid, Vec::new(), groups));
        assert_eq!(entry, dn("Ops"));
        assert!(reason.contains("extended DN"), "{reason}");
    }

    #[test]
    fn a_domain_sid_is_the_one_that_its_trust_gives_and_one_domain_s_alone() {
        let (domain, mut ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let sid: Sid = DOMAIN.parse().unwrap();
        let builtin: Sid = "S-1-5-32".parse().unwrap();
        assert_eq!(pinned(&domain, &ad, builtin.clone()).unwrap(), builtin);
        ad.sid = Some(sid.clone());
        assert_eq!(pinned(&domain, &ad, sid.clone()).unwrap(), sid);
        assert!(matches!(
            pinned(&domain, &ad, builtin),
            Err(Error::Mapping { .. })
        ));
        let dir = tempfile::tempdir().unwrap();
        let mut staging = Staging::begin(dir.path()).unwrap();
        staging.claim_domain_sid("ad.example", &sid).unwrap();
        assert!(matches!(
            staging.claim_domain_sid("brook.example", &sid),
            Err(Error::Mapping { .. })
        ));
        staging.prepare().unwrap();
        staging.claim_domain_sid("brook.example", &sid).unwrap();
    }

    fn refused(found: Result<Entries>) -> (String, String) {
        let Err(Error::Mapping { entry, reason, .. }) = found else {
            panic!("the entry was taken");
        };
        (entry, reason)
    }

    #[test]
    fn directory_homes_and_shells() {
        let (domain, ad) =
            domain("idmap = ad\nrange = 10000-19999\nschema_mode = rfc2307\nunix_nss_info = yes\n");
        let names = Attributes {
            uid: "uidNumber".to_owned(),
            gid: "gidNumber".to_owned(),
            home: "unixHomeDirectory".to_owned(),
            shell: "loginShell".to_owned(),
            gecos: "gecos".to_owned(),
        };
        let sid = DOMAIN.parse().unwrap();
        let read = |home: &str, shell: &str| {
            let bob = principal(
                1001,
                "Bob",
                &[
                    ("uidNumber", "11001"),
                    ("unixHomeDirectory", home),
                    ("loginShell", shell),
                ],
            );
            let groups = vec![principal(
                513,
                "Domain Users",
                &[("groupType", "-2147483646"), ("gidNumber", "10513")],
            )];
            entries(&domain, &ad, Some(&names), &sid, vec![bob], groups)
        };

        let found = read("/home/%D/%U%x", "/bin/%u").unwrap();
        let user = &found.users[0];
        assert_eq!(
            (user.home.as_str(), user.shell.as_str()),
            ("/home/AD/bob%x", "/bin/bob")
        );
        let (entry, reason) = refused(read("/home/%N/%U", "/bin/sh"));
        assert_eq!(entry, dn("Bob"));
        assert!(reason.contains("home") && reason.contains("%N"), "{reason}");
        let (_, reason) = refused(read("/home/%U", "/bin/%h"));
        assert!(reason.contains("shell") && reason.contains("%h"), "{reason}");
    }

    /// `config::Ad::homedir`, `config::Ad::shell` and `unix_nss_info` of `config::Idmap::Ad`: a user has the
    /// home and the shell of its domain, `/var/empty` and `/usr/sbin/nologin` unless set, and the directory's
    /// own only under `unix_nss_info` and where the directory holds them.
    #[test]
    fn a_users_home_and_shell_are_the_domains_unless_it_takes_the_directorys() {
        let names = Attributes {
            uid: "uidNumber".to_owned(),
            gid: "gidNumber".to_owned(),
            home: "unixHomeDirectory".to_owned(),
            shell: "loginShell".to_owned(),
            gecos: "gecos".to_owned(),
        };
        let sid = DOMAIN.parse().unwrap();
        let served = |settings: &str, names: Option<&Attributes>| {
            let (domain, ad) = domain(settings);
            let bob = principal(
                1001,
                "Bob",
                &[
                    ("uidNumber", "11001"),
                    ("unixHomeDirectory", "/home/bob"),
                    ("loginShell", "/bin/bash"),
                ],
            );
            let eve = principal(1002, "Eve", &[("uidNumber", "11002")]);
            let groups = vec![principal(
                513,
                "Domain Users",
                &[("groupType", "-2147483646"), ("gidNumber", "10513")],
            )];
            let found = entries(&domain, &ad, names, &sid, vec![bob, eve], groups).unwrap();
            found
                .users
                .into_iter()
                .map(|user| (user.name, user.home, user.shell))
                .collect::<Vec<_>>()
        };
        let user = |name: &str, home: &str, shell: &str| (name.to_owned(), home.to_owned(), shell.to_owned());
        assert_eq!(
            served("idmap = rid\nrange = 10000-19999\n", None),
            [
                user("AD\\bob", "/var/empty", "/usr/sbin/nologin"),
                user("AD\\eve", "/var/empty", "/usr/sbin/nologin"),
            ]
        );
        assert_eq!(
            served(
                "idmap = rid\nrange = 10000-19999\nhomedir = /mnt/tank/homes/%D/%U\nshell = /bin/sh\n",
                None
            ),
            [
                user("AD\\bob", "/mnt/tank/homes/AD/bob", "/bin/sh"),
                user("AD\\eve", "/mnt/tank/homes/AD/eve", "/bin/sh"),
            ]
        );
        assert_eq!(
            served(
                "idmap = ad\nrange = 10000-19999\nschema_mode = rfc2307\nshell = /bin/sh\n",
                Some(&names)
            ),
            [
                user("AD\\bob", "/var/empty", "/bin/sh"),
                user("AD\\eve", "/var/empty", "/bin/sh"),
            ]
        );
        assert_eq!(
            served(
                "idmap = ad\nrange = 10000-19999\nschema_mode = rfc2307\nunix_nss_info = yes\n\
                 homedir = /mnt/tank/homes/%D/%U\n",
                Some(&names)
            ),
            [
                user("AD\\bob", "/home/bob", "/bin/bash"),
                user("AD\\eve", "/mnt/tank/homes/AD/eve", "/usr/sbin/nologin"),
            ]
        );
    }

    /// The doc of `User::principal`: an Active Directory user's principal is its account name as the
    /// directory writes it, at the realm of its domain, while its name is folded.
    #[test]
    fn a_users_principal_is_its_account_name() {
        let (domain, ad) = domain("idmap = rid\nrange = 10000-19999\n");
        let sid = DOMAIN.parse().unwrap();
        let stefan = principal(1104, "Ștefan", &[]);
        let found = entries(&domain, &ad, None, &sid, vec![stefan], Vec::new()).unwrap();
        let user = &found.users[0];
        assert_eq!(
            (user.name.as_str(), user.principal.as_deref()),
            ("AD\\ștefan", Some("Ștefan@AD.EXAMPLE"))
        );
    }

    /// The store's layout in the crate doc.
    #[test]
    fn the_mark_as_the_definition_lays_it_out() {
        let mark = Mark {
            dc: "dc1".to_owned(),
            invocation_id: [9; 16],
            usn: 0x0102_0304_0506_0708,
        };
        let mut expected = vec![0, 0, 0, 3, b'd', b'c', b'1', 0];
        expected.extend_from_slice(&[9; 16]);
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(encode_mark(&mark).unwrap(), expected);
        assert_eq!(decode_mark(&expected).unwrap(), mark);
    }

    /// [MS-ADTS] 3.1.1.1.9.
    #[test]
    fn when_a_read_goes_on_from_a_mark() {
        let at = |dc: &str, id: u8, usn: u64| {
            encode_mark(&Mark {
                dc: dc.to_owned(),
                invocation_id: [id; 16],
                usn,
            })
            .unwrap()
        };
        let mark = at("dc1.ad.example", 1, 100);
        assert!(continues(&mark, &at("dc1.ad.example", 1, 100)));
        assert!(continues(&mark, &at("dc1.ad.example", 1, 250)));
        assert!(!continues(&mark, &at("dc2.ad.example", 1, 250)));
        assert!(!continues(&mark, &at("dc1.ad.example", 2, 250)));
        assert!(!continues(&mark, &at("dc1.ad.example", 1, 99)));
        assert!(!continues(&mark, &[]));
        assert!(!continues(&[], &mark));
    }

    #[test]
    fn what_a_read_of_changes_asks_for() {
        assert_eq!(changed("(objectClass=user)", None), "(objectClass=user)");
        assert_eq!(
            changed("(objectClass=user)", Some(41)),
            "(&(objectClass=user)(uSNChanged>=42))"
        );
    }

    #[test]
    fn a_group_no_longer_kept_leaves_the_mirror() {
        let group = |dn: &str, guid: u8, group_type: &str| Entry {
            dn: dn.to_owned(),
            attributes: vec![
                Attribute {
                    name: "objectGUID".to_owned(),
                    values: vec![vec![guid; 16]],
                },
                Attribute {
                    name: "groupType".to_owned(),
                    values: vec![group_type.as_bytes().to_vec()],
                },
            ],
        };
        let name: std::sync::Arc<str> = std::sync::Arc::from("ad.example");
        let kept = kept_groups(
            &name,
            vec![
                group("cn=sec,dc=ad,dc=example", 1, "-2147483646"),
                group("cn=dist,dc=ad,dc=example", 2, "2"),
            ],
        );
        let mut key = b"i".to_vec();
        key.extend_from_slice(&[2; 16]);
        assert!(kept[0].entry.is_some());
        assert!(kept[1].entry.is_none());
        assert_eq!(kept[1].key, key);
    }
}
