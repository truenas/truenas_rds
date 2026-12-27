// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

mod ad;
mod ipa;
mod openldap;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::panic::resume_unwind;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use truenas_ad::cache::DcCache;
use truenas_ad::client::{Directory, Locator};
use truenas_ad::extended_dn::{self, ExtendedDn};
use truenas_ad::{DcFlags, ForestMember, Sid, TRUST_TYPE_UPLEVEL, Trust};
use truenas_dns::Target;
use truenas_dns::cache::Cache;
use truenas_dns::client::Resolver;
use truenas_krb5::Ccache;
use truenas_ldap::Control;
use truenas_ldap::client::{Attribute, Connector, Entry, Ldap, Loop, Next, Query, Url};
use truenas_ros::net::client::JoinError;

use crate::config::{Ad, Bind, Config, Domain, Kind, LdapSchema, Secrets, Trusted, naming_context};
use crate::error::{Error, Result};
use crate::mirror::{Class, Mirror, Mirrored, State};
use crate::model::User;
use crate::store::{Account, Member, Staged, Staging};

const PAGE: u32 = 1000;

const SYSTEM_CA_FILE: &str = "/etc/ssl/certs/ca-certificates.crt";

pub(crate) type Callback<T> = Box<dyn FnOnce(&mut Loop, Result<T>)>;

pub(crate) type Slot = Rc<RefCell<Option<Staging>>>;

pub(crate) type Served<T> = (Vec<T>, Vec<Sid>);

#[derive(Debug)]
pub(crate) struct Read {
    pub(crate) pass: Pass,
    pub(crate) changed: usize,
    pub(crate) trusts: Option<Trusts>,
}

/// How a read went through a domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    /// It read the domain whole.
    Whole,
    /// It read what changed since the last read.
    Changes,
    /// It read what changed and checked the domain for entries that the directory no longer holds.
    ChangesAndPresence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Intervals {
    pub(crate) presence: u32,
    pub(crate) rebuild: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Whole,
    Changes { mark: Vec<u8>, presence: bool },
}

pub(crate) fn mode(
    state: Option<&State>,
    now: u64,
    intervals: Option<Intervals>,
    settings: &[u8],
    continues: impl FnOnce(&[u8]) -> bool,
) -> Mode {
    let (Some(state), Some(intervals)) = (state, intervals) else {
        return Mode::Whole;
    };
    let due = |last: u64, interval: u32| now < last || now - last >= u64::from(interval);
    if state.mark.is_empty()
        || state.settings != settings
        || due(state.full, intervals.rebuild)
        || !continues(&state.mark)
    {
        return Mode::Whole;
    }
    Mode::Changes {
        mark: state.mark.clone(),
        presence: due(state.presence, intervals.presence),
    }
}

pub(crate) struct Fetched {
    pub(crate) context: Vec<u8>,
    pub(crate) mark: Vec<u8>,
    pub(crate) cas: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub(crate) struct Trusts {
    pub(crate) trusts: Vec<Trust>,
    pub(crate) members: Vec<ForestMember>,
    pub(crate) root: Vec<Trust>,
}

pub(crate) fn trusted_domains(
    joined: &Domain,
    configured: &[Domain],
    trusted: &[Trusted],
    found: &Trusts,
) -> (Vec<Domain>, Vec<String>) {
    let Kind::Ad(ad) = &joined.kind else {
        return (Vec::new(), Vec::new());
    };
    type Reached<'f> = (&'f str, &'f str, Option<&'f Sid>, Option<Vec<Sid>>);
    let mut reachable: Vec<Reached<'_>> = found
        .members
        .iter()
        .filter(|member| !member.netbios_name.eq_ignore_ascii_case(&ad.netbios_name))
        .map(|member| (member.dns_name.as_str(), member.netbios_name.as_str(), None, None))
        .collect();
    let forests = found.root.iter().filter(|trust| trust.is_forest());
    for trust in found
        .trusts
        .iter()
        .chain(forests)
        .filter(|trust| trust.trusts_us())
    {
        let mut routed: Vec<Sid> = trust.sid.iter().cloned().collect();
        for domain in trust.forest.iter().filter(|domain| domain.enabled()) {
            if !routed.contains(&domain.sid) {
                routed.push(domain.sid.clone());
            }
        }
        if trust.kind == TRUST_TYPE_UPLEVEL
            && let Some(netbios) = &trust.netbios_name
        {
            reachable.push((&trust.dns_name, netbios, trust.sid.as_ref(), Some(routed.clone())));
        }
        if trust.is_forest() {
            reachable.extend(
                trust
                    .forest
                    .iter()
                    .filter(|domain| domain.netbios_enabled())
                    .map(|domain| {
                        (
                            domain.dns_name.as_str(),
                            domain.netbios_name.as_str(),
                            Some(&domain.sid),
                            Some(routed.clone()),
                        )
                    }),
            );
        }
    }
    let mut read = Vec::new();
    let mut passed_over = Vec::new();
    for trusted in trusted {
        let Some((dns_name, netbios, sid, routed)) = reachable
            .iter()
            .find(|(_, netbios, _, _)| netbios.eq_ignore_ascii_case(&trusted.netbios_name))
        else {
            passed_over.push(trusted.netbios_name.clone());
            continue;
        };
        let name = dns_name.to_ascii_lowercase();
        if configured.iter().any(|domain| domain.name == name) {
            continue;
        }
        read.push(Domain {
            enumerate: trusted.enumerate,
            certificates: joined.certificates,
            credentials: joined.credentials.clone(),
            timeout: joined.timeout,
            kind: Kind::Ad(Ad {
                realm: name.to_ascii_uppercase(),
                netbios_name: (*netbios).to_owned(),
                servers: Vec::new(),
                site: None,
                base: naming_context(&name),
                default_domain: false,
                trusted_domains: false,
                idmap: trusted.idmap.clone(),
                homedir: trusted.homedir.clone().unwrap_or_else(|| ad.homedir.clone()),
                shell: trusted.shell.clone().unwrap_or_else(|| ad.shell.clone()),
                sid: sid.cloned(),
                history_from: routed.clone(),
            }),
            name,
        });
    }
    (read, passed_over)
}

#[derive(Clone, Debug)]
pub(crate) struct Lookups {
    cache: Cache,
    dcs: DcCache,
}

impl Lookups {
    pub(crate) fn open(dir: &Path) -> Result<Lookups> {
        let cache = Cache::open(dir).map_err(|error| Error::Lookups(error.to_string()))?;
        let dcs = DcCache::new(&cache).map_err(|error| Error::Lookups(error.to_string()))?;
        Ok(Lookups { cache, dcs })
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn read(
    lp: &mut Loop,
    domain: Rc<Domain>,
    config: Rc<Config>,
    secrets: Rc<Secrets>,
    lookups: Option<Lookups>,
    slot: Slot,
    intervals: Option<Intervals>,
    done: Callback<Read>,
) {
    let reader = Rc::clone(&domain);
    let (kept, held, marks) = (Rc::clone(&secrets), lookups.clone(), Rc::clone(&slot));
    let bound: Callback<Bound> = Box::new(move |lp, bound| match bound {
        Ok((ldap, server)) => {
            let reading = Reading {
                domain: reader,
                ldap,
                server,
                slot,
                intervals,
                trusts: None,
                done,
            };
            read_bound(lp, reading, kept, held, config);
        }
        Err(error) => done(lp, Err(error)),
    });
    let discovers = match &domain.kind {
        Kind::Ipa(ipa) => ipa.servers.is_empty(),
        Kind::Ldap(settings) => settings.uris.is_empty(),
        Kind::Ad(_) => false,
    };
    if !discovers {
        return connect(lp, domain, secrets, lookups, None, bound);
    }
    let name = domain.name.clone();
    staged(
        lp,
        &marks,
        "the state of a domain in the mirror",
        move |staging| staging.mirror().state(&name),
        move |lp, state| {
            let marked = state
                .ok()
                .flatten()
                .and_then(|state| marked(&domain, &state.mark));
            connect(lp, domain, secrets, lookups, marked, bound);
        },
    );
}

fn marked(domain: &Domain, mark: &[u8]) -> Option<String> {
    match &domain.kind {
        Kind::Ipa(_) => ipa::marked_server(mark),
        Kind::Ldap(_) => openldap::marked_server(mark),
        Kind::Ad(_) => None,
    }
}

fn connect(
    lp: &mut Loop,
    domain: Rc<Domain>,
    secrets: Rc<Secrets>,
    lookups: Option<Lookups>,
    marked: Option<String>,
    bound: Callback<Bound>,
) {
    let mut resolver = match Resolver::system() {
        Ok(resolver) => resolver,
        Err(error) => return later(lp, bound, Err(Error::Locate(error.to_string()))),
    };
    resolver.set_cache(lookups.as_ref().map(|lookups| lookups.cache.clone()));
    match &domain.kind {
        Kind::Ad(ad) if !ad.servers.is_empty() => {
            let servers = ad.servers.clone();
            connect_kerberos(lp, domain, servers, resolver, bound);
        }
        Kind::Ad(ad) => {
            let site = ad.site.clone();
            let needs = DcFlags(DcFlags::LDAP.0 | DcFlags::DS.0);
            let name = domain.name.clone();
            let dcs = lookups.map(|lookups| lookups.dcs);
            let mut locator = Locator::new(resolver.clone());
            locator.set_cache(dcs.clone());
            locator.find(lp, &name, site.as_deref(), needs, move |lp, found| match found {
                Ok(found) => {
                    let bound = affinity(dcs, domain.name.clone(), found.address, bound);
                    connect_kerberos(lp, domain, vec![found.netlogon.host], resolver, bound)
                }
                Err(error) => bound(lp, Err(Error::Locate(error.to_string()))),
            });
        }
        Kind::Ipa(ipa) if !ipa.servers.is_empty() => {
            let servers = ipa.servers.clone();
            connect_kerberos(lp, domain, servers, resolver, bound);
        }
        Kind::Ipa(_) => {
            let name = domain.name.clone();
            let lookup = resolver.clone();
            lookup.srv(
                lp,
                &format!("_ldap._tcp.{name}"),
                move |lp, targets| match ipa_servers(&name, targets, marked.as_deref()) {
                    Ok(servers) => connect_kerberos(lp, domain, servers, resolver, bound),
                    Err(error) => bound(lp, Err(error)),
                },
            );
        }
        Kind::Ldap(_) => Generic::start(lp, domain, secrets, resolver, marked, bound),
    }
}

fn affinity(
    dcs: Option<DcCache>,
    domain: String,
    address: SocketAddr,
    bound: Callback<Bound>,
) -> Callback<Bound> {
    let Some(dcs) = dcs else {
        return bound;
    };
    Box::new(move |lp, made| match made {
        Ok(made) => lp.offload(
            move || dcs.set_affinity(&domain, address, SystemTime::now()),
            move |lp, _| bound(lp, Ok(made)),
        ),
        Err(error) => bound(lp, Err(error)),
    })
}

pub(crate) type Bound = (Ldap, String);

fn read_bound(
    lp: &mut Loop,
    reading: Reading,
    secrets: Rc<Secrets>,
    lookups: Option<Lookups>,
    config: Rc<Config>,
) {
    let joined = match &reading.domain.kind {
        Kind::Ad(ad) if ad.trusted_domains => Some(ad.base.clone()),
        _ => None,
    };
    let Some(base) = joined else {
        return reading.position(lp);
    };
    let directory = Directory::new(reading.ldap, &base);
    let (members_of, root_of) = (directory.clone(), directory.clone());
    directory.trusts(lp, move |lp, trusts| match trusts {
        Ok(trusts) => members_of.forest_members(lp, move |lp, members| match members {
            Ok(members) => root_of.forest_root(lp, move |lp, root| match root {
                Ok(root) => {
                    let found = Trusts {
                        trusts,
                        members,
                        root: Vec::new(),
                    };
                    match root_domain(&reading.domain, &root, &found, &config.domains, &config.trusted) {
                        None => Reading {
                            trusts: Some(found),
                            ..reading
                        }
                        .position(lp),
                        Some(root) => root_trusts(
                            lp,
                            Rc::new(root),
                            secrets,
                            lookups,
                            Box::new(move |lp, held| match held {
                                Ok(held) => Reading {
                                    trusts: Some(Trusts { root: held, ..found }),
                                    ..reading
                                }
                                .position(lp),
                                Err(error) => reading.fail(lp, error),
                            }),
                        ),
                    }
                }
                Err(error) => reading.fail(lp, Error::Trusts(error.to_string())),
            }),
            Err(error) => reading.fail(lp, Error::Trusts(error.to_string())),
        }),
        Err(error) => reading.fail(lp, Error::Trusts(error.to_string())),
    });
}

fn root_domain(
    joined: &Domain,
    root: &str,
    found: &Trusts,
    configured: &[Domain],
    trusted: &[Trusted],
) -> Option<Domain> {
    let Kind::Ad(ad) = &joined.kind else {
        return None;
    };
    let (_, passed_over) = trusted_domains(joined, configured, trusted, found);
    if passed_over.is_empty() {
        return None;
    }
    let name = truenas_ad::dns_name(root)?;
    if name.eq_ignore_ascii_case(&joined.name) {
        return None;
    }
    let netbios = found
        .members
        .iter()
        .find(|member| member.dns_name.eq_ignore_ascii_case(&name))
        .map(|member| member.netbios_name.clone())?;
    Some(Domain {
        enumerate: false,
        certificates: false,
        credentials: joined.credentials.clone(),
        timeout: joined.timeout,
        kind: Kind::Ad(Ad {
            realm: name.to_ascii_uppercase(),
            netbios_name: netbios,
            servers: Vec::new(),
            site: None,
            base: naming_context(&name),
            default_domain: false,
            trusted_domains: false,
            idmap: ad.idmap.clone(),
            homedir: ad.homedir.clone(),
            shell: ad.shell.clone(),
            sid: None,
            history_from: None,
        }),
        name,
    })
}

fn root_trusts(
    lp: &mut Loop,
    root: Rc<Domain>,
    secrets: Rc<Secrets>,
    lookups: Option<Lookups>,
    done: Callback<Vec<Trust>>,
) {
    let Kind::Ad(ad) = &root.kind else {
        return later(lp, done, Ok(Vec::new()));
    };
    let base = ad.base.clone();
    let bound: Callback<Bound> = Box::new(move |lp, bound| match bound {
        Ok((ldap, _)) => Directory::new(ldap, &base).trusts(lp, move |lp, trusts| {
            ldap.unbind(lp);
            let forests = trusts
                .map(|trusts| trusts.into_iter().filter(Trust::is_forest).collect())
                .map_err(|error| Error::Trusts(error.to_string()));
            done(lp, forests);
        }),
        Err(error) => done(lp, Err(error)),
    });
    connect(lp, root, secrets, lookups, None, bound);
}

struct Reading {
    domain: Rc<Domain>,
    ldap: Ldap,
    server: String,
    slot: Slot,
    intervals: Option<Intervals>,
    trusts: Option<Trusts>,
    done: Callback<Read>,
}

impl Reading {
    fn fail(self, lp: &mut Loop, error: Error) {
        self.ldap.unbind(lp);
        (self.done)(lp, Err(error));
    }

    fn position(self, lp: &mut Loop) {
        let started = seconds(SystemTime::now());
        let (ldap, server, domain) = (self.ldap, self.server.clone(), Rc::clone(&self.domain));
        let found: Callback<Vec<u8>> = Box::new(move |lp, position| match position {
            Ok(position) => self.state(lp, started, position),
            Err(error) => self.fail(lp, error),
        });
        match &domain.kind {
            Kind::Ad(_) => ad::position(lp, ldap, found),
            Kind::Ipa(_) => ipa::position(lp, ldap, server, found),
            Kind::Ldap(_) => later(lp, found, Ok(openldap::position(&server, started))),
        }
    }

    fn state(self, lp: &mut Loop, started: u64, position: Vec<u8>) {
        let name = self.domain.name.clone();
        let slot = Rc::clone(&self.slot);
        staged(
            lp,
            &slot,
            "the state of a domain in the mirror",
            move |staging| {
                staging.take_changed();
                staging.mirror().clear_present()?;
                staging.mirror().state(&name)
            },
            move |lp, state| {
                let state = match state {
                    Ok(state) => state,
                    Err(error) => return self.fail(lp, error),
                };
                let kind = self.domain.kind.clone();
                let settings = crate::mirror::settings(&self.domain);
                let mode = mode(
                    state.as_ref(),
                    started,
                    self.intervals,
                    &settings,
                    |mark| match &kind {
                        Kind::Ad(_) => ad::continues(mark, &position),
                        Kind::Ipa(_) => ipa::continues(mark, &position),
                        Kind::Ldap(_) => openldap::continues(mark, &position),
                    },
                );
                let base = State {
                    settings,
                    mark: Vec::new(),
                    context: Vec::new(),
                    cas: Vec::new(),
                    ..state.unwrap_or_default()
                };
                match mode {
                    Mode::Whole => self.whole(lp, started, position, base),
                    Mode::Changes { mark, presence } => {
                        self.changes(lp, started, position, base, mark, presence)
                    }
                }
            },
        );
    }

    fn whole(self, lp: &mut Loop, started: u64, position: Vec<u8>, base: State) {
        let name = self.domain.name.clone();
        let slot = Rc::clone(&self.slot);
        staged(
            lp,
            &slot,
            "the clearing of a domain from the mirror",
            move |staging| staging.mirror().clear_domain(&name),
            move |lp, cleared| {
                if let Err(error) = cleared {
                    return self.fail(lp, error);
                }
                let base = State {
                    full: started,
                    presence: started,
                    ..base
                };
                self.entries(lp, None, position, Pass::Whole, base);
            },
        );
    }

    fn changes(
        self,
        lp: &mut Loop,
        started: u64,
        position: Vec<u8>,
        base: State,
        mark: Vec<u8>,
        presence: bool,
    ) {
        let pass = if presence {
            Pass::ChangesAndPresence
        } else {
            Pass::Changes
        };
        let checked = if presence { started } else { base.presence };
        let base = State {
            presence: checked,
            ..base
        };
        self.entries(lp, Some(mark), position, pass, base);
    }

    fn entries(self, lp: &mut Loop, since: Option<Vec<u8>>, position: Vec<u8>, pass: Pass, base: State) {
        let domain = Rc::clone(&self.domain);
        let (ldap, slot) = (self.ldap, Rc::clone(&self.slot));
        let fetched: Callback<Fetched> = Box::new(move |lp, fetched| {
            let state = match fetched {
                Ok(fetched) => State {
                    mark: fetched.mark,
                    context: fetched.context,
                    cas: fetched.cas,
                    ..base
                },
                Err(error) => return self.fail(lp, error),
            };
            match pass {
                Pass::ChangesAndPresence => self.presence(lp, state, pass),
                Pass::Whole | Pass::Changes => self.keep(lp, state, pass),
            }
        });
        match &domain.kind {
            Kind::Ad(_) => ad::read(lp, Rc::clone(&domain), ldap, slot, since, position, fetched),
            Kind::Ipa(_) => ipa::read(lp, Rc::clone(&domain), ldap, slot, since, position, fetched),
            Kind::Ldap(_) => openldap::read(lp, Rc::clone(&domain), ldap, slot, since, position, fetched),
        }
    }

    fn presence(self, lp: &mut Loop, state: State, pass: Pass) {
        let domain = Rc::clone(&self.domain);
        let (ldap, slot) = (self.ldap, Rc::clone(&self.slot));
        let walked: Callback<()> = Box::new(move |lp, walked| {
            if let Err(error) = walked {
                return self.fail(lp, error);
            }
            let name = self.domain.name.clone();
            let slot = Rc::clone(&self.slot);
            let renames = follows_renames(&self.domain);
            staged(
                lp,
                &slot,
                "the sweep of a domain",
                move |staging| {
                    let removed = staging.mirror().sweep(&name, Class::Account, renames)?
                        + staging.mirror().sweep(&name, Class::Group, renames)?;
                    staging.add_changed(removed);
                    Ok(())
                },
                move |lp, swept| match swept {
                    Ok(()) => self.keep(lp, state, pass),
                    Err(error) => self.fail(lp, error),
                },
            );
        });
        match &domain.kind {
            Kind::Ad(_) => ad::presence(lp, Rc::clone(&domain), ldap, slot, walked),
            Kind::Ipa(_) => ipa::presence(lp, Rc::clone(&domain), ldap, slot, walked),
            Kind::Ldap(_) => openldap::presence(lp, Rc::clone(&domain), ldap, slot, walked),
        }
    }

    fn keep(self, lp: &mut Loop, state: State, pass: Pass) {
        let name = self.domain.name.clone();
        let slot = Rc::clone(&self.slot);
        staged(
            lp,
            &slot,
            "the state of a domain in the mirror",
            move |staging| {
                let (view, _) = staging.mirror().view(&name)?;
                staging.mirror().set_state(&name, &State { view, ..state })?;
                Ok(staging.take_changed())
            },
            move |lp, kept| {
                let Reading {
                    ldap, trusts, done, ..
                } = self;
                ldap.unbind(lp);
                done(
                    lp,
                    kept.map(|changed| Read {
                        pass,
                        changed,
                        trusts,
                    }),
                );
            },
        );
    }
}

pub(crate) struct Present {
    class: Class,
    key: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn present(
    lp: &mut Loop,
    ldap: Ldap,
    query: &Query<'_>,
    keep: fn(&Entry) -> bool,
    slot: &Slot,
    class: Class,
    id: fn(&Entry) -> Option<Vec<u8>>,
    done: Callback<()>,
) {
    stream(
        lp,
        ldap,
        query,
        keep,
        None,
        slot,
        move |entries| {
            Ok(entries
                .iter()
                .map(|entry| Present {
                    class,
                    key: mirror_key(entry, id),
                })
                .collect())
        },
        |staging, found: Vec<Present>| {
            let keys: Vec<(Class, Vec<u8>)> = found
                .into_iter()
                .map(|present| (present.class, present.key))
                .collect();
            staging.mirror().present(&keys)
        },
        done,
    );
}

pub(crate) fn derive(lp: &mut Loop, domain: &Domain, slot: &Slot, done: Callback<(usize, usize)>) {
    let domain = domain.clone();
    staged(
        lp,
        slot,
        "the derivation of a domain",
        move |staging| derive_domain(staging, &domain),
        done,
    );
}

fn derive_domain(staging: &mut Staging, domain: &Domain) -> Result<(usize, usize)> {
    let mirror = staging.mirror().clone();
    let mut state = mirror
        .state(&domain.name)?
        .ok_or(Error::Record("a domain that the mirror holds no state of"))?;
    let (view, refused) = mirror.view(&domain.name)?;
    if view != state.view {
        return Err(Error::Record(
            "an ID view that is not the one that the domain's read kept",
        ));
    }
    let mut passed_over = staging.unmirrored(&domain.name);
    passed_over.extend(refused);
    match &domain.kind {
        Kind::Ad(ad) => ad::derive(staging, &mirror, domain, ad, &state.context)?,
        Kind::Ipa(_) => ipa::derive(staging, &mirror, domain, &state.context)?,
        Kind::Ldap(_) => openldap::derive(staging, &mirror, domain)?,
    }
    let (users, groups) = staging.end_domain()?;
    passed_over.extend(staging.take_passed_over());
    state.users = u64::try_from(users).unwrap_or(u64::MAX);
    state.groups = u64::try_from(groups).unwrap_or(u64::MAX);
    state.passed_over = passed_over;
    mirror.set_state(&domain.name, &state)?;
    Ok((users, groups))
}

pub(crate) fn each_batch(
    mirror: &Mirror,
    domain: &str,
    class: Class,
    mut each: impl FnMut(Vec<Entry>) -> Result<()>,
) -> Result<()> {
    let mut after: Option<Vec<u8>> = None;
    loop {
        let (entries, last) = mirror.batch(domain, class, after.as_deref(), BATCH.records, BATCH.bytes)?;
        let Some(last) = last else {
            return Ok(());
        };
        each(entries)?;
        after = Some(last);
    }
}

pub(crate) fn certificate_keys(
    entries: &[Entry],
    certificate: &str,
    more: impl Fn(&Entry) -> Vec<Vec<u8>>,
    key: impl Fn(&Entry) -> Option<String>,
) -> std::collections::HashMap<String, Vec<Vec<u8>>> {
    let mut keys = std::collections::HashMap::new();
    for entry in entries {
        let mut held: Vec<Vec<u8>> = Vec::new();
        for attribute in entry
            .attributes
            .iter()
            .filter(|given| of(&given.name, certificate))
        {
            held.extend(
                attribute
                    .values
                    .iter()
                    .map(|der| crate::certificate::published(der)),
            );
        }
        held.extend(more(entry));
        if !held.is_empty()
            && let Some(key) = key(entry)
        {
            keys.insert(key, held);
        }
    }
    keys
}

pub(crate) fn alt_security_keys(
    entry: &Entry,
    holder: Option<&truenas_rds_common::sid::Sid>,
) -> Vec<Vec<u8>> {
    texts(entry, "altSecurityIdentities")
        .iter()
        .filter_map(|value| crate::certificate::alt_security(value, holder))
        .collect()
}

pub(crate) fn attribute_keys(
    entry: &Entry,
    attributes: &std::collections::BTreeSet<crate::certmap::Attr>,
) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    for attr in attributes {
        for given in entry
            .attributes
            .iter()
            .filter(|given| of(&given.name, attr.name()))
        {
            keys.extend(
                given
                    .values
                    .iter()
                    .map(|value| crate::certmap::attribute_key(*attr, value)),
            );
        }
    }
    keys
}

pub(crate) fn mappings<'a>(
    keys: &std::collections::HashMap<String, Vec<Vec<u8>>>,
    users: impl Iterator<Item = (&'a String, &'a String)>,
) -> Vec<(Vec<u8>, String)> {
    users
        .flat_map(|(dn, name)| {
            keys.get(dn)
                .into_iter()
                .flatten()
                .map(move |key| (key.clone(), name.clone()))
        })
        .collect()
}

pub(crate) fn follow_renames(
    mirror: &Mirror,
    domain: &str,
    entries: &mut [Entry],
    attribute: &str,
) -> Result<()> {
    if !mirror.has_renames(domain)? {
        return Ok(());
    }
    for entry in entries {
        for given in entry
            .attributes
            .iter_mut()
            .filter(|given| of(&given.name, attribute))
        {
            for value in &mut given.values {
                let Ok(dn) = std::str::from_utf8(value) else {
                    continue;
                };
                if let Some(now) = mirror.renamed(domain, dn)? {
                    *value = now.into_bytes();
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn mirrored(
    domain: &Arc<str>,
    class: Class,
    entries: Vec<Entry>,
    id: impl Fn(&Entry) -> Option<Vec<u8>>,
) -> Vec<Mirrored> {
    entries
        .into_iter()
        .map(|entry| Mirrored {
            domain: Arc::clone(domain),
            class,
            key: mirror_key(&entry, &id),
            entry: Some(entry),
        })
        .collect()
}

pub(crate) fn mirror_key(entry: &Entry, id: impl Fn(&Entry) -> Option<Vec<u8>>) -> Vec<u8> {
    match id(entry) {
        Some(id) => [b"i".as_slice(), &id].concat(),
        None => [b"d".as_slice(), dn_key(&entry.dn).as_bytes()].concat(),
    }
}

pub(crate) fn follows_renames(domain: &Domain) -> bool {
    match &domain.kind {
        Kind::Ad(_) => false,
        Kind::Ipa(_) => true,
        Kind::Ldap(settings) => settings.schema == LdapSchema::Rfc2307bis,
    }
}

pub(crate) type Store<R> = fn(&mut Staging, Vec<R>) -> Result<()>;

pub(crate) fn into_mirror(domain: &Domain) -> Store<Mirrored> {
    if follows_renames(domain) {
        |staging, batch| mirror_batch(staging, &batch, true)
    } else {
        |staging, batch| mirror_batch(staging, &batch, false)
    }
}

fn mirror_batch(staging: &mut Staging, batch: &[Mirrored], renames: bool) -> Result<()> {
    let applied = staging.mirror().apply(batch, renames)?;
    staging.add_changed(applied.changed);
    staging.add_unmirrored(applied.passed_over);
    Ok(())
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs())
}

pub(crate) use truenas_rds_common::event_loop::later;

pub(crate) fn joined(join: JoinError, what: &'static str) -> Error {
    match join {
        JoinError::Panic(payload) => resume_unwind(payload),
        _ => Error::Busy(what),
    }
}

fn limited(lp: &mut Loop, ldap: Ldap, domain: &Domain) -> truenas_ldap::Result<()> {
    ldap.set_timeout(lp, Some(Duration::from_secs(u64::from(domain.timeout))))
}

fn discovered(
    domain: &Domain,
    targets: truenas_dns::Result<Vec<Target>>,
    marked: Option<&str>,
) -> Result<VecDeque<String>> {
    let mut targets = targets.map_err(|err| Error::Locate(err.to_string()))?;
    let uri = |target: &Target| format!("ldap://{}:{}", target.srv.target, target.srv.port);
    if let Some(marked) = marked {
        marked_first(&mut targets, |target| uri(target) == marked);
    }
    let hosts: Vec<String> = targets.iter().map(|target| target.srv.target.clone()).collect();
    let named = named(domain, &hosts)?;
    let (within, outside): (Vec<&Target>, Vec<&Target>) = targets
        .iter()
        .filter(|target| named.contains(&&target.srv.target))
        .partition(|target| truenas_dns::name::is_in_domain(&target.srv.target, &domain.name));
    if within.is_empty()
        && let Some(target) = outside.last()
    {
        return Err(Error::Locate(format!(
            "{:?} is not in {}, and a server found through DNS must be a host of the domain",
            target.srv.target, domain.name
        )));
    }
    Ok(within.into_iter().map(uri).collect())
}

fn marked_first(targets: &mut [Target], marked: impl Fn(&Target) -> bool) {
    let Some(at) = targets.iter().position(marked) else {
        return;
    };
    let priority = targets[at].srv.priority;
    let first = targets
        .iter()
        .position(|target| target.srv.priority == priority)
        .unwrap_or(at);
    targets[first..=at].rotate_right(1);
}

fn ipa_servers(
    name: &str,
    targets: truenas_dns::Result<Vec<Target>>,
    marked: Option<&str>,
) -> Result<Vec<String>> {
    let mut targets = targets.map_err(|err| Error::Locate(err.to_string()))?;
    if targets.is_empty() {
        return Err(Error::Locate(format!("no LDAP servers of {name}")));
    }
    if let Some(marked) = marked {
        marked_first(&mut targets, |target| target.srv.target == marked);
    }
    Ok(targets.into_iter().map(|target| target.srv.target).collect())
}

pub(crate) struct Ticket {
    name: String,
    cache: Option<Ccache>,
}

impl Ticket {
    pub(crate) fn cache(&self) -> Option<&Ccache> {
        self.cache.as_ref()
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        if let Some(cache) = self.cache.take() {
            let _ = cache.destroy();
        }
    }
}

pub(crate) fn kinit(domain: &Domain) -> Result<Option<Ticket>> {
    static CACHES: AtomicU64 = AtomicU64::new(0);

    let (Some(keytab), Some(principal)) = (&domain.credentials.keytab, &domain.credentials.principal) else {
        return Ok(None);
    };
    let section = format!("domain {}", domain.name);
    let keytab = keytab
        .to_str()
        .ok_or_else(|| Error::config(Some(&section), Some("keytab"), "the path is not UTF-8"))?;
    let name = format!(
        "MEMORY:truenas_ds_cache.{}",
        CACHES.fetch_add(1, Ordering::Relaxed)
    );
    let cache = truenas_krb5::kinit_keytab(principal, Some(keytab), Some(&name))?;
    Ok(Some(Ticket {
        name,
        cache: Some(cache),
    }))
}

fn with_ticket(
    lp: &mut Loop,
    domain: &Domain,
    done: impl FnOnce(&mut Loop, Result<Option<Ticket>>) + 'static,
) {
    if domain.credentials.keytab.is_none() || domain.credentials.principal.is_none() {
        lp.timer(Duration::ZERO, move |lp| done(lp, Ok(None)));
        return;
    }
    let domain = domain.clone();
    lp.offload(
        move || kinit(&domain),
        move |lp, ticket| match ticket {
            Ok(ticket) => done(lp, ticket),
            Err(join) => done(lp, Err(joined(join, "the ticket from the key table"))),
        },
    );
}

fn named<'s>(domain: &Domain, servers: &'s [String]) -> Result<Vec<&'s String>> {
    let mut last = Error::Locate(format!("no servers of {}", domain.name));
    let mut named = Vec::new();
    for server in servers {
        if truenas_dns::name::is_plain_name(server) {
            named.push(server);
        } else {
            last = Error::Locate(format!(
                "{server:?}, a server of {}, is not a DNS name",
                domain.name
            ));
        }
    }
    if named.is_empty() {
        return Err(last);
    }
    Ok(named)
}

fn connect_kerberos(
    lp: &mut Loop,
    domain: Rc<Domain>,
    servers: Vec<String>,
    resolver: Resolver,
    done: Callback<Bound>,
) {
    let servers: VecDeque<String> = match named(&domain, &servers) {
        Ok(named) => named.into_iter().cloned().collect(),
        Err(error) => return later(lp, done, Err(error)),
    };
    let keyed = Rc::clone(&domain);
    with_ticket(lp, &keyed, move |lp, ticket| match ticket {
        Ok(ticket) => Kerberos {
            domain,
            servers,
            resolver,
            ticket,
            last: None,
            done,
        }
        .next(lp),
        Err(error) => done(lp, Err(error)),
    });
}

struct Kerberos {
    domain: Rc<Domain>,
    servers: VecDeque<String>,
    resolver: Resolver,
    ticket: Option<Ticket>,
    last: Option<Error>,
    done: Callback<Bound>,
}

impl Kerberos {
    fn next(mut self, lp: &mut Loop) {
        let Some(server) = self.servers.pop_front() else {
            let error = self
                .last
                .take()
                .unwrap_or_else(|| Error::Locate(format!("no servers of {}", self.domain.name)));
            return (self.done)(lp, Err(error));
        };
        let url: Url = match format!("ldap://{server}").parse() {
            Ok(url) => url,
            Err(error) => return self.failed(lp, error),
        };
        let resolver = self.resolver.clone();
        Ldap::connect(lp, &resolver, &url, None, move |lp, ldap| {
            let ldap = match ldap {
                Ok(ldap) => ldap,
                Err(error) => return self.failed(lp, error),
            };
            if let Err(error) = limited(lp, ldap, &self.domain) {
                ldap.close(lp);
                return self.failed(lp, error);
            }
            let ccache = self.ticket.as_ref().map(|ticket| ticket.name.clone());
            ldap.bind_gssapi(lp, ccache.as_deref(), move |lp, bound| match bound {
                Ok(()) => (self.done)(lp, Ok((ldap, server))),
                Err(error) => {
                    ldap.close(lp);
                    self.failed(lp, error);
                }
            });
        });
    }

    fn failed(mut self, lp: &mut Loop, error: truenas_ldap::Error) {
        self.last = Some(Error::Ldap(error));
        self.next(lp);
    }
}

struct Generic {
    domain: Rc<Domain>,
    secrets: Rc<Secrets>,
    uris: VecDeque<String>,
    resolver: Resolver,
    ticket: Option<Ticket>,
    last: Option<truenas_ldap::Error>,
    done: Callback<Bound>,
}

impl Generic {
    fn start(
        lp: &mut Loop,
        domain: Rc<Domain>,
        secrets: Rc<Secrets>,
        resolver: Resolver,
        marked: Option<String>,
        done: Callback<Bound>,
    ) {
        let Kind::Ldap(settings) = &domain.kind else {
            return later(
                lp,
                done,
                Err(Error::Unsupported("a domain that is not LDAP".to_owned())),
            );
        };
        if matches!(settings.bind, Bind::Simple { .. }) && secrets.password(&domain.name).is_none() {
            let error = Error::config(
                Some(&format!("domain {}", domain.name)),
                Some("bind_dn"),
                "the secrets file holds no bind_password for the domain",
            );
            return later(lp, done, Err(error));
        }
        if settings.uris.is_empty() {
            let name = domain.name.clone();
            let lookup = resolver.clone();
            return lookup.srv(
                lp,
                &format!("_ldap._tcp.{name}"),
                move |lp, targets| match discovered(&domain, targets, marked.as_deref()) {
                    Ok(uris) => Generic::begin(lp, domain, secrets, resolver, uris, done),
                    Err(error) => done(lp, Err(error)),
                },
            );
        }
        let uris = settings.uris.iter().cloned().collect();
        Generic::begin(lp, domain, secrets, resolver, uris, done);
    }

    fn begin(
        lp: &mut Loop,
        domain: Rc<Domain>,
        secrets: Rc<Secrets>,
        resolver: Resolver,
        uris: VecDeque<String>,
        done: Callback<Bound>,
    ) {
        let gssapi = matches!(&domain.kind, Kind::Ldap(settings) if matches!(settings.bind, Bind::Gssapi));
        let keyed = Rc::clone(&domain);
        let begin = move |lp: &mut Loop, ticket: Result<Option<Ticket>>| match ticket {
            Ok(ticket) => Generic {
                domain,
                secrets,
                uris,
                resolver,
                ticket,
                last: None,
                done,
            }
            .next(lp),
            Err(error) => done(lp, Err(error)),
        };
        if gssapi {
            with_ticket(lp, &keyed, begin);
        } else {
            lp.timer(Duration::ZERO, move |lp| begin(lp, Ok(None)));
        }
    }

    fn settings(&self) -> &crate::config::Ldap {
        match &self.domain.kind {
            Kind::Ldap(settings) => settings,
            _ => unreachable!("the domain was LDAP when its connect began"),
        }
    }

    fn connector(&self) -> truenas_ldap::Result<Connector> {
        let settings = self.settings();
        let mut builder = Connector::builder().map_err(truenas_ldap::Error::Tls)?;
        builder = if settings.validate_certificates {
            builder
                .ca_file(Path::new(SYSTEM_CA_FILE))
                .map_err(truenas_ldap::Error::Tls)?
        } else {
            builder.accept_any_certificate()
        };
        if let Bind::Certificate { certificate, key } = &settings.bind {
            builder = builder
                .client_certificate(certificate, key)
                .map_err(truenas_ldap::Error::Tls)?;
        }
        Ok(builder.build())
    }

    fn next(mut self, lp: &mut Loop) {
        let Some(uri) = self.uris.pop_front() else {
            let error = self.last.take().map_or_else(
                || Error::Locate(format!("no servers of {}", self.domain.name)),
                Error::Ldap,
            );
            return (self.done)(lp, Err(error));
        };
        let url: Url = match uri.parse() {
            Ok(url) => url,
            Err(error) => return self.failed(lp, error),
        };
        let start_tls = self.settings().start_tls && uri.starts_with("ldap://");
        let connector = if start_tls || uri.starts_with("ldaps://") {
            match self.connector() {
                Ok(connector) => Some(connector),
                Err(error) => return self.failed(lp, error),
            }
        } else {
            None
        };
        let ldaps = connector.as_ref().filter(|_| !start_tls).cloned();
        let resolver = self.resolver.clone();
        Ldap::connect(lp, &resolver, &url, ldaps.as_ref(), move |lp, ldap| {
            let ldap = match ldap {
                Ok(ldap) => ldap,
                Err(error) => return self.failed(lp, error),
            };
            if let Err(error) = limited(lp, ldap, &self.domain) {
                ldap.close(lp);
                return self.failed(lp, error);
            }
            match connector.filter(|_| start_tls) {
                Some(connector) => ldap.start_tls(lp, &connector, move |lp, started| match started {
                    Ok(()) => self.bind(lp, ldap, uri),
                    Err(error) => {
                        ldap.close(lp);
                        self.failed(lp, error);
                    }
                }),
                None => self.bind(lp, ldap, uri),
            }
        });
    }

    fn bind(self, lp: &mut Loop, ldap: Ldap, uri: String) {
        let bind = self.settings().bind.clone();
        let secrets = Rc::clone(&self.secrets);
        let name = self.domain.name.clone();
        let ccache = self.ticket.as_ref().map(|ticket| ticket.name.clone());
        let done = move |lp: &mut Loop, bound: truenas_ldap::Result<()>| match bound {
            Ok(()) => (self.done)(lp, Ok((ldap, uri))),
            Err(error) => {
                ldap.close(lp);
                self.failed(lp, error);
            }
        };
        match &bind {
            Bind::Anonymous => done(lp, Ok(())),
            Bind::Simple { dn } => {
                let password = secrets.password(&name).unwrap_or_default();
                ldap.bind_simple(lp, dn, password.as_bytes(), done);
            }
            Bind::Certificate { .. } => ldap.bind_external(lp, done),
            Bind::Gssapi => ldap.bind_gssapi(lp, ccache.as_deref(), done),
        }
    }

    fn failed(mut self, lp: &mut Loop, error: truenas_ldap::Error) {
        self.last = Some(error);
        self.next(lp);
    }
}

pub(crate) fn staged<T: Send + 'static>(
    lp: &mut Loop,
    slot: &Slot,
    what: &'static str,
    job: impl FnOnce(&mut Staging) -> Result<T> + Send + 'static,
    done: impl FnOnce(&mut Loop, Result<T>) + 'static,
) {
    let Some(mut staging) = slot.borrow_mut().take() else {
        return later(
            lp,
            Box::new(done),
            Err(Error::Record("a build whose staging is in use")),
        );
    };
    let slot = Rc::clone(slot);
    lp.offload(
        move || {
            let out = job(&mut staging);
            (staging, out)
        },
        move |lp, outcome| match outcome {
            Ok((staging, out)) => {
                *slot.borrow_mut() = Some(staging);
                done(lp, out);
            }
            Err(join) => done(lp, Err(joined(join, what))),
        },
    );
}

pub(crate) trait Weighed {
    fn weight(&self) -> usize;
}

impl Weighed for (String, User) {
    fn weight(&self) -> usize {
        let (dn, user) = self;
        let texts = [&user.domain, &user.name, &user.gecos, &user.home, &user.shell];
        RECORD + dn.len() + texts.iter().map(|text| text.len()).sum::<usize>()
    }
}

impl Weighed for Account {
    fn weight(&self) -> usize {
        let user = self.user.as_ref().map_or(0, |user| {
            let texts = [&user.domain, &user.name, &user.gecos, &user.home, &user.shell];
            RECORD + texts.iter().map(|text| text.len()).sum::<usize>()
        });
        RECORD + self.dn.len() + self.name.len() + user
    }
}

impl Weighed for Present {
    fn weight(&self) -> usize {
        MEMBER + self.key.len()
    }
}

impl Weighed for Mirrored {
    fn weight(&self) -> usize {
        let entry = self.entry.as_ref().map_or(0, |entry| {
            let attributes: usize = entry
                .attributes
                .iter()
                .map(|attribute| {
                    let values: usize = attribute.values.iter().map(|value| MEMBER + value.len()).sum();
                    attribute.name.len() + values
                })
                .sum();
            entry.dn.len() + attributes
        });
        RECORD + self.domain.len() + self.key.len() + entry
    }
}

impl Weighed for Staged {
    fn weight(&self) -> usize {
        let group = self
            .group
            .as_ref()
            .map_or(0, |group| group.domain.len() + group.name.len());
        let members: usize = self
            .members
            .iter()
            .map(|member| match member {
                Member::Dn(text) | Member::Name(text) => MEMBER + text.len(),
            })
            .sum();
        RECORD + self.dn.len() + group + members
    }
}

const RECORD: usize = 256;

const MEMBER: usize = 32;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    records: usize,
    bytes: usize,
}

const BATCH: Limits = Limits {
    records: 10_000,
    bytes: 8 << 20,
};

struct Batching<R> {
    filling: Vec<R>,
    weight: usize,
    putting: bool,
    waiting: Option<(Vec<R>, Next)>,
    ended: Option<Result<()>>,
    failed: Option<Error>,
    done: Option<Callback<()>>,
    slot: Slot,
    store: fn(&mut Staging, Vec<R>) -> Result<()>,
    limits: Limits,
}

type Walk<R> = Rc<RefCell<Batching<R>>>;

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream<R: Weighed + Send + 'static>(
    lp: &mut Loop,
    ldap: Ldap,
    query: &Query<'_>,
    keep: fn(&Entry) -> bool,
    ranged: Option<Rc<str>>,
    slot: &Slot,
    make: impl FnMut(Vec<Entry>) -> Result<Vec<R>> + 'static,
    store: fn(&mut Staging, Vec<R>) -> Result<()>,
    done: Callback<()>,
) {
    stream_with(lp, ldap, query, keep, ranged, slot, make, store, done, BATCH);
}

#[allow(clippy::too_many_arguments)]
fn stream_with<R: Weighed + Send + 'static>(
    lp: &mut Loop,
    ldap: Ldap,
    query: &Query<'_>,
    keep: fn(&Entry) -> bool,
    ranged: Option<Rc<str>>,
    slot: &Slot,
    make: impl FnMut(Vec<Entry>) -> Result<Vec<R>> + 'static,
    store: fn(&mut Staging, Vec<R>) -> Result<()>,
    done: Callback<()>,
    limits: Limits,
) {
    let walk: Walk<R> = Rc::new(RefCell::new(Batching {
        filling: Vec::new(),
        weight: 0,
        putting: false,
        waiting: None,
        ended: None,
        failed: None,
        done: Some(done),
        slot: Rc::clone(slot),
        store,
        limits,
    }));
    let make = Rc::new(RefCell::new(make));
    let ending = Rc::clone(&walk);
    let controls: Rc<[Control<'static>]> = query.controls.iter().cloned().map(Control::into_owned).collect();
    let extended = query
        .controls
        .iter()
        .any(|control| control.oid == extended_dn::OID);
    ldap.pages(
        lp,
        query,
        PAGE,
        move |lp, found, next| {
            if walk.borrow().failed.is_some() {
                return next.stop(lp);
            }
            if let Some(uri) = found.references.first().and_then(|uris| uris.first()) {
                walk.borrow_mut()
                    .failed
                    .get_or_insert(Error::Referred(uri.clone()));
                return next.stop(lp);
            }
            let mut entries = found.entries;
            entries.retain(keep);
            if extended {
                for entry in &mut entries {
                    if let Some(plain) = ExtendedDn::parse(&entry.dn) {
                        entry.dn = plain.dn.to_owned();
                    }
                }
            }
            let (walk, make) = (Rc::clone(&walk), Rc::clone(&make));
            whole_values(
                lp,
                ldap,
                entries,
                ranged.clone(),
                Rc::clone(&controls),
                Box::new(move |lp, entries| {
                    let records = entries.and_then(|entries| (make.borrow_mut())(entries));
                    let records = match records {
                        Ok(records) => records,
                        Err(error) => {
                            walk.borrow_mut().failed.get_or_insert(error);
                            return next.stop(lp);
                        }
                    };
                    let (full, putting) = {
                        let mut batching = walk.borrow_mut();
                        batching.weight += records.iter().map(Weighed::weight).sum::<usize>();
                        batching.filling.extend(records);
                        let limits = batching.limits;
                        let full =
                            batching.filling.len() >= limits.records || batching.weight >= limits.bytes;
                        (full, batching.putting)
                    };
                    if !full {
                        return next.more(lp);
                    }
                    let batch = take(&walk);
                    if putting {
                        walk.borrow_mut().waiting = Some((batch, next));
                    } else {
                        put(lp, &walk, batch);
                        next.more(lp);
                    }
                }),
            );
        },
        move |lp, walked| {
            let putting = {
                let mut batching = ending.borrow_mut();
                batching.ended = Some(walked.map_err(Error::Ldap));
                batching.putting
            };
            if !putting {
                settle(lp, &ending);
            }
        },
    );
}

fn take<R>(walk: &Walk<R>) -> Vec<R> {
    let mut batching = walk.borrow_mut();
    batching.weight = 0;
    std::mem::take(&mut batching.filling)
}

fn put<R: Send + 'static>(lp: &mut Loop, walk: &Walk<R>, batch: Vec<R>) {
    let (slot, store) = {
        let mut batching = walk.borrow_mut();
        batching.putting = true;
        (Rc::clone(&batching.slot), batching.store)
    };
    let walk = Rc::clone(walk);
    staged(
        lp,
        &slot,
        "the store of a batch",
        move |staging| store(staging, batch),
        move |lp, stored| {
            let (waiting, failed, ended) = {
                let mut batching = walk.borrow_mut();
                batching.putting = false;
                if let Err(error) = stored {
                    batching.failed.get_or_insert(error);
                }
                (
                    batching.waiting.take(),
                    batching.failed.is_some(),
                    batching.ended.is_some(),
                )
            };
            match waiting {
                Some((batch, next)) if !failed => {
                    put(lp, &walk, batch);
                    next.more(lp);
                }
                Some((_, next)) => next.stop(lp),
                None if ended => settle(lp, &walk),
                None => {}
            }
        },
    );
}

fn settle<R: Send + 'static>(lp: &mut Loop, walk: &Walk<R>) {
    let last = {
        let batching = walk.borrow();
        batching.failed.is_none() && matches!(batching.ended, Some(Ok(()))) && !batching.filling.is_empty()
    };
    if last {
        let batch = take(walk);
        return put(lp, walk, batch);
    }
    let (outcome, done) = {
        let mut batching = walk.borrow_mut();
        let outcome = match (batching.failed.take(), batching.ended.take()) {
            (Some(error), _) => Err(error),
            (None, Some(ended)) => ended,
            (None, None) => Err(Error::Record("a walk that settled before it ended")),
        };
        (outcome, batching.done.take())
    };
    if let Some(done) = done {
        done(lp, outcome);
    }
}

fn whole_values(
    lp: &mut Loop,
    ldap: Ldap,
    entries: Vec<Entry>,
    attribute: Option<Rc<str>>,
    controls: Rc<[Control<'static>]>,
    done: Callback<Vec<Entry>>,
) {
    let Some(attribute) = attribute else {
        return done(lp, Ok(entries));
    };
    let next = entries.iter().position(|entry| entry.range(&attribute).is_some());
    rest_from(lp, ldap, entries, next, attribute, controls, done);
}

fn rest_from(
    lp: &mut Loop,
    ldap: Ldap,
    mut entries: Vec<Entry>,
    at: Option<usize>,
    attribute: Rc<str>,
    controls: Rc<[Control<'static>]>,
    done: Callback<Vec<Entry>>,
) {
    let Some(at) = at else {
        return done(lp, Ok(entries));
    };
    let entry = &entries[at];
    let part = Entry {
        dn: entry.dn.clone(),
        attributes: entry
            .attributes
            .iter()
            .filter(|given| of(&given.name, &attribute))
            .cloned()
            .collect(),
    };
    let name = Rc::clone(&attribute);
    let asked = Rc::clone(&controls);
    ldap.rest_of_values(lp, part, &attribute, &asked, move |lp, values| match values {
        Ok(values) => {
            let entry = &mut entries[at];
            entry.attributes.retain(|given| !of(&given.name, &name));
            entry.attributes.push(Attribute {
                name: name.to_string(),
                values,
            });
            let next = entries[at + 1..]
                .iter()
                .position(|entry| entry.range(&name).is_some())
                .map(|after| at + 1 + after);
            rest_from(lp, ldap, entries, next, name, controls, done);
        }
        Err(err) => done(lp, Err(Error::Ldap(err))),
    });
}

pub(crate) fn of(given: &str, attribute: &str) -> bool {
    let head = given.split_once(';').map_or(given, |(head, _)| head);
    head.eq_ignore_ascii_case(attribute)
}

fn text(entry: &Entry, name: &str) -> Option<String> {
    entry.first(name).map(str::to_owned)
}

fn number(entry: &Entry, name: &str) -> Option<u32> {
    entry.first(name).and_then(|value| value.trim().parse().ok())
}

fn texts(entry: &Entry, name: &str) -> Vec<String> {
    entry
        .get(name)
        .map(|attribute| {
            attribute
                .values
                .iter()
                .filter_map(|value| std::str::from_utf8(value).ok().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn never_served(name: &str) -> bool {
    name == "root"
}

fn aliases(entry: &Entry, attribute: &str, name: &str) -> Vec<String> {
    texts(entry, attribute)
        .into_iter()
        .filter(|value| value != name && !never_served(value))
        .collect()
}

fn entry_name(entry: &Entry, attribute: &str) -> Option<String> {
    let mut values = texts(entry, attribute);
    if values.len() < 2 {
        return values.pop();
    }
    let dn = truenas_ldap::Dn::parse_received(&entry.dn).ok();
    let in_rdn = dn
        .as_ref()
        .and_then(|dn| dn.rdns.first())
        .and_then(|rdn| {
            rdn.values
                .iter()
                .find(|value| !value.ber && value.attribute.eq_ignore_ascii_case(attribute))
        })
        .map(|value| String::from_utf8_lossy(&value.value).into_owned());
    match in_rdn {
        None => values.into_iter().next(),
        Some(in_rdn) => values
            .into_iter()
            .find(|value| value.eq_ignore_ascii_case(&in_rdn)),
    }
}

fn dn_key(dn: &str) -> String {
    dn.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::cell::RefCell;
    use std::io::Write;
    use std::net::TcpListener;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    use truenas_ldap::client::{Attribute, Entry, Ldap, Query, Resolver, Url};
    use truenas_ldap::extended::PagedResults;
    use truenas_ldap::{LdapResult, Message, Op, PartialAttribute, ResultCode, Scope, SearchResultEntry};

    use std::net::SocketAddr;
    use std::time::SystemTime;

    use truenas_ad::cache::DcCache;
    use truenas_ad::{
        ForestDomain, ForestMember, TRUST_ATTRIBUTE_FOREST_TRANSITIVE, TRUST_ATTRIBUTE_WITHIN_FOREST,
        TRUST_TYPE_UPLEVEL, Trust,
    };

    use super::{Limits, Trusts, named, root_domain, stream_with, text, texts, trusted_domains};
    use crate::config::Config;
    use crate::config::Kind;
    use crate::error::Error;
    use crate::model::{Identity, User};
    use crate::store::{Cache, Page, Staging};
    use truenas_ad::extended_dn;

    pub(super) fn entry_of(dn: &str, attributes: &[(&str, &[&str])]) -> Entry {
        Entry {
            dn: dn.to_owned(),
            attributes: attributes
                .iter()
                .map(|(name, values)| Attribute {
                    name: (*name).to_owned(),
                    values: values.iter().map(|value| value.as_bytes().to_vec()).collect(),
                })
                .collect(),
        }
    }

    /// RFC 2782: the hosts of `_ldap._tcp` in the order that DNS gives them, each at the port of its record,
    /// with a host whose name is not a DNS name left out.
    #[test]
    fn a_generic_domains_servers_from_dns() {
        let config = Config::parse("[cache]\npath = /c\n[domain l.example]\nkind = ldap\n").unwrap();
        let mut b = srv_target("b.l.example", 0);
        b.srv.port = 3389;
        let found = super::discovered(
            &config.domains[0],
            Ok(vec![b, srv_target("x/y", 0), srv_target("a.l.example", 0)]),
            None,
        )
        .unwrap();
        assert_eq!(found, ["ldap://b.l.example:3389", "ldap://a.l.example:389"]);
        for none in [Vec::new(), vec![srv_target("x@y", 0)]] {
            let found = super::discovered(&config.domains[0], Ok(none), None);
            assert!(matches!(found, Err(Error::Locate(_))), "{found:?}");
        }
        let failed = super::discovered(
            &config.domains[0],
            Err(truenas_dns::Error::Malformed("a reply that does not decode")),
            None,
        );
        assert!(matches!(failed, Err(Error::Locate(_))), "{failed:?}");
    }

    fn srv_target(target: &str, priority: u16) -> truenas_dns::Target {
        truenas_dns::Target {
            srv: truenas_dns::Srv {
                priority,
                weight: 0,
                port: 389,
                target: target.to_owned(),
            },
            addresses: Vec::new(),
        }
    }

    /// RFC 2782: a target of `_ldap._tcp` is taken only where it is the domain or a host in it, whatever the
    /// bind, since DNS answers unauthenticated.
    #[test]
    fn a_discovered_server_is_a_host_of_the_domain() {
        let parse = |bind: &str| {
            Config::parse(&format!(
                "[cache]\npath = /c\n[domain l.example]\nkind = ldap\n{bind}"
            ))
            .unwrap()
        };
        let simple = parse("bind = simple\nbind_dn = cn=reader,dc=l,dc=example\n");
        let anonymous = parse("");
        let targets = || {
            [
                "ldap.attacker.example",
                "A.L.Example",
                "l.example",
                "xl.example",
                "l.example.net",
            ]
            .iter()
            .map(|target| srv_target(target, 0))
            .collect::<Vec<_>>()
        };
        for config in [&simple, &anonymous] {
            let found = super::discovered(&config.domains[0], Ok(targets()), None).unwrap();
            assert_eq!(found, ["ldap://A.L.Example:389", "ldap://l.example:389"]);
            let refused = super::discovered(
                &config.domains[0],
                Ok(vec![srv_target("ldap.attacker.example", 0)]),
                None,
            );
            let Err(Error::Locate(reason)) = refused else {
                panic!("{refused:?}");
            };
            assert!(reason.contains("\"ldap.attacker.example\""), "{reason}");
        }
    }

    /// RFC 2782: among the targets of one priority, the server that the domain's mark was taken from is
    /// tried first, and the order of the rest stands.
    #[test]
    fn the_marked_server_is_tried_first() {
        let config = Config::parse("[cache]\npath = /c\n[domain l.example]\nkind = ldap\n").unwrap();
        let targets = || {
            vec![
                srv_target("a.l.example", 0),
                srv_target("b.l.example", 0),
                srv_target("c.l.example", 0),
                srv_target("d.l.example", 10),
                srv_target("e.l.example", 10),
            ]
        };
        let found = |marked: Option<&str>| {
            super::discovered(&config.domains[0], Ok(targets()), marked)
                .unwrap()
                .into_iter()
                .map(|uri| uri["ldap://".len()..uri.len() - ".l.example:389".len()].to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(found(None), ["a", "b", "c", "d", "e"]);
        assert_eq!(found(Some("ldap://c.l.example:389")), ["c", "a", "b", "d", "e"]);
        assert_eq!(found(Some("ldap://e.l.example:389")), ["a", "b", "c", "e", "d"]);
        assert_eq!(found(Some("ldap://c.l.example:636")), ["a", "b", "c", "d", "e"]);
        let servers = super::ipa_servers("l.example", Ok(targets()), Some("b.l.example")).unwrap();
        assert_eq!(
            servers,
            [
                "b.l.example",
                "a.l.example",
                "c.l.example",
                "d.l.example",
                "e.l.example"
            ]
        );
        let ipa = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        let mark = [0, 0, 0, 3, b'i', b'p', b'a', 0, 0, 0, 0, 0, 0, 0, 1, 44];
        assert_eq!(super::marked(&ipa.domains[0], &mark).as_deref(), Some("ipa"));
        assert_eq!(super::marked(&ipa.domains[0], &[1, 2]), None);
        let held = super::openldap::position("ldap://c.l.example:389", 1000);
        assert_eq!(
            super::marked(&config.domains[0], &held).as_deref(),
            Some("ldap://c.l.example:389")
        );
    }

    #[test]
    fn servers_are_dns_names() {
        let config = Config::parse("[cache]\npath = /c\n[domain ipa.example]\nkind = ipa\n").unwrap();
        for server in [
            "ipa.example:636",
            "ipa.example/x",
            "ipa.example?x",
            "x@ipa.example",
            "ipa.example.",
            "ipa..example",
            "",
            &"a".repeat(64),
        ] {
            let servers = [server.to_owned()];
            let found = named(&config.domains[0], &servers);
            let Err(Error::Locate(reason)) = found else {
                panic!("{server:?} was tried");
            };
            assert!(reason.contains("is not a DNS name"), "{reason}");
        }
    }

    const PAGES: usize = 12;

    static PUTTING: AtomicBool = AtomicBool::new(false);
    static OVERLAPPED: AtomicBool = AtomicBool::new(false);
    static PUT: AtomicUsize = AtomicUsize::new(0);

    fn put_slowly(staging: &mut Staging, users: Vec<(String, User)>) -> crate::error::Result<()> {
        if PUTTING.swap(true, Ordering::SeqCst) {
            OVERLAPPED.store(true, Ordering::SeqCst);
        }
        thread::sleep(Duration::from_millis(30));
        let put = staging.add_users(&users, &[]);
        PUT.fetch_add(1, Ordering::SeqCst);
        PUTTING.store(false, Ordering::SeqCst);
        put
    }

    #[test]
    fn batches_wait_for_the_one_being_put() {
        let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            while let Some(bytes) = truenas_testkit::ber_message(&mut stream) {
                let message = Message::decode(&bytes).unwrap();
                if !matches!(message.op, Op::SearchRequest(_)) {
                    break;
                }
                let paging = PagedResults::find(&message.controls).unwrap().unwrap();
                let page: usize = match &paging.cookie[..] {
                    b"" => 0,
                    cookie => std::str::from_utf8(cookie).unwrap().parse().unwrap(),
                };
                let mut out = Vec::new();
                for at in page * 3..page * 3 + 3 {
                    let entry = SearchResultEntry {
                        dn: Cow::Owned(format!("uid=u{at:02},dc=x")),
                        attributes: vec![PartialAttribute {
                            name: Cow::Borrowed("uid"),
                            values: vec![Cow::Owned(format!("u{at:02}").into_bytes())],
                        }],
                    };
                    out.extend(
                        Message {
                            id: message.id,
                            op: Op::SearchResultEntry(entry),
                            controls: Vec::new(),
                        }
                        .encode(),
                    );
                }
                let cookie = if page + 1 < PAGES {
                    (page + 1).to_string().into_bytes()
                } else {
                    Vec::new()
                };
                let done = Message {
                    id: message.id,
                    op: Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS)),
                    controls: vec![
                        PagedResults {
                            size: 0,
                            cookie: Cow::Owned(cookie),
                        }
                        .control(false),
                    ],
                };
                out.extend(done.encode());
                stream.write_all(&out).unwrap();
            }
        });
        let url: Url = format!("ldap://127.0.0.1:{port}").parse().unwrap();
        let up: Rc<RefCell<Option<Ldap>>> = Rc::default();
        let put_up = Rc::clone(&up);
        Ldap::connect(&mut lp, &Resolver::new(Vec::new()), &url, None, move |_, ldap| {
            *put_up.borrow_mut() = Some(ldap.unwrap())
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while up.borrow().is_none() {
            assert!(Instant::now() < deadline, "no connection");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        let ldap = up.take().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache");
        let slot = Rc::new(RefCell::new(Some(Staging::begin(&path).unwrap())));
        let ended: Rc<RefCell<Option<crate::error::Result<()>>>> = Rc::default();
        let end = Rc::clone(&ended);
        let make = |entries: Vec<Entry>| {
            Ok(entries
                .iter()
                .map(|entry| {
                    let name = text(entry, "uid").unwrap();
                    let uid = 1000 + name[1..].parse::<u32>().unwrap();
                    let user = User {
                        domain: "x".to_owned(),
                        name,
                        uid,
                        gid: 1000,
                        gecos: String::new(),
                        home: String::new(),
                        shell: String::new(),
                        display_name: None,
                        principal: None,
                        identity: Identity::Ldap { entry_uuid: None },
                    };
                    (entry.dn.clone(), user)
                })
                .collect())
        };
        let query = Query::new("dc=x", Scope::Subtree, "(objectClass=*)");
        let limits = Limits { records: 1, bytes: 1 };
        stream_with(
            &mut lp,
            ldap,
            &query,
            |_| true,
            None,
            &slot,
            make,
            put_slowly,
            Box::new(move |_, walked| *end.borrow_mut() = Some(walked)),
            limits,
        );
        while ended.borrow().is_none() {
            assert!(Instant::now() < deadline, "the walk did not end");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        ended.take().unwrap().unwrap();
        ldap.unbind(&mut lp);
        while !server.is_finished() {
            assert!(Instant::now() < deadline, "the unbind did not go out");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        server.join().unwrap();
        assert_eq!(PUT.load(Ordering::SeqCst), PAGES);
        assert!(!OVERLAPPED.load(Ordering::SeqCst), "two batches were put at once");
        let mut staging = slot.take().unwrap();
        staging.index_users().unwrap();
        staging.end_domain().unwrap();
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = Cache::open(&path).unwrap();
        let all = Page {
            limit: usize::MAX,
            ..Page::default()
        };
        assert_eq!(cache.users(&all).unwrap().len(), PAGES * 3);
    }

    fn put_nothing(_: &mut Staging, _: Vec<(String, User)>) -> crate::error::Result<()> {
        Ok(())
    }

    /// [MS-ADTS] 3.1.1.3.4.1.5 and 3.1.1.3.1.3.3, an extended DN on the entry of a search that gives a part
    /// of an attribute.
    #[test]
    fn an_extended_dn_is_read_as_its_dn_and_the_rest_with_the_controls_of_its_search() {
        let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
            return;
        };
        let extended = "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;CN=Ops,DC=x";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
            let asked = [
                (
                    "dc=x",
                    "member",
                    vec![("member", vec![]), ("member;range=0-0", vec!["a"])],
                ),
                (
                    "CN=Ops,DC=x",
                    "member;range=1-*",
                    vec![("member;range=1-*", vec!["b"])],
                ),
            ];
            for (base, attribute, attributes) in asked {
                let bytes = truenas_testkit::ber_message(&mut stream).unwrap();
                let message = Message::decode(&bytes).unwrap();
                let Op::SearchRequest(request) = &message.op else {
                    panic!("{message:?}");
                };
                assert_eq!(
                    (request.base.as_ref(), &request.attributes[..]),
                    (base, &[Cow::Borrowed(attribute)][..])
                );
                assert!(
                    message
                        .controls
                        .iter()
                        .any(|control| control.oid == extended_dn::OID),
                    "{message:?}"
                );
                let entry = SearchResultEntry {
                    dn: Cow::Borrowed(extended),
                    attributes: attributes
                        .into_iter()
                        .map(|(name, values)| PartialAttribute {
                            name: Cow::Borrowed(name),
                            values: values
                                .into_iter()
                                .map(|value| Cow::Borrowed(value.as_bytes()))
                                .collect(),
                        })
                        .collect(),
                };
                let controls = match PagedResults::find(&message.controls) {
                    Some(_) => vec![
                        PagedResults {
                            size: 0,
                            cookie: Cow::Borrowed(&b""[..]),
                        }
                        .control(false),
                    ],
                    None => Vec::new(),
                };
                let mut out = Message {
                    id: message.id,
                    op: Op::SearchResultEntry(entry),
                    controls: Vec::new(),
                }
                .encode();
                out.extend(
                    Message {
                        id: message.id,
                        op: Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS)),
                        controls,
                    }
                    .encode(),
                );
                stream.write_all(&out).unwrap();
            }
            while truenas_testkit::ber_message(&mut stream).is_some() {}
        });
        let url: Url = format!("ldap://127.0.0.1:{port}").parse().unwrap();
        let up: Rc<RefCell<Option<Ldap>>> = Rc::default();
        let put_up = Rc::clone(&up);
        Ldap::connect(&mut lp, &Resolver::new(Vec::new()), &url, None, move |_, ldap| {
            *put_up.borrow_mut() = Some(ldap.unwrap())
        });
        let deadline = Instant::now() + Duration::from_secs(30);
        while up.borrow().is_none() {
            assert!(Instant::now() < deadline, "no connection");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        let ldap = up.take().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let slot = Rc::new(RefCell::new(Some(Staging::begin(dir.path()).unwrap())));
        let seen: Rc<RefCell<Vec<Entry>>> = Rc::default();
        let into = Rc::clone(&seen);
        let make = move |entries: Vec<Entry>| {
            into.borrow_mut().extend(entries);
            Ok(Vec::new())
        };
        let controls = [extended_dn::control()];
        let query = Query {
            attributes: &["member"],
            controls: &controls,
            ..Query::new("dc=x", Scope::Subtree, "(objectClass=group)")
        };
        let ended: Rc<RefCell<Option<crate::error::Result<()>>>> = Rc::default();
        let end = Rc::clone(&ended);
        stream_with(
            &mut lp,
            ldap,
            &query,
            |_| true,
            Some(Rc::from("member")),
            &slot,
            make,
            put_nothing,
            Box::new(move |_, walked| *end.borrow_mut() = Some(walked)),
            Limits { records: 1, bytes: 1 },
        );
        while ended.borrow().is_none() {
            assert!(Instant::now() < deadline, "the walk did not end");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        ended.take().unwrap().unwrap();
        ldap.unbind(&mut lp);
        while !server.is_finished() {
            assert!(Instant::now() < deadline, "the unbind did not go out");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        server.join().unwrap();
        let seen = seen.take();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].dn, "CN=Ops,DC=x");
        assert_eq!(texts(&seen[0], "member"), ["a", "b"]);
    }

    fn trust(
        dns_name: &str,
        netbios: &str,
        direction: u32,
        attributes: u32,
        forest: Vec<ForestDomain>,
    ) -> Trust {
        Trust {
            dns_name: dns_name.to_owned(),
            netbios_name: Some(netbios.to_owned()),
            sid: None,
            direction,
            kind: TRUST_TYPE_UPLEVEL,
            attributes,
            forest,
        }
    }

    /// [MS-ADTS] 6.1.6.9.3.1: a forest's trust information with the top-level name `forest.example` and a
    /// record of each domain, its DNS name, NetBIOS name and flags, under the SID S-1-5-21-7-8-9.
    fn forest(domains: &[(&str, &str, u8)]) -> Vec<ForestDomain> {
        let sid = [
            1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0, 9, 0, 0, 0,
        ];
        let top = b"forest.example";
        let mut bytes = vec![1, 0, 0, 0, (1 + domains.len()) as u8, 0, 0, 0];
        bytes.extend_from_slice(&[(4 + 8 + 1 + 4 + top.len()) as u8, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(&[0; 8]);
        bytes.push(0);
        bytes.extend_from_slice(&[top.len() as u8, 0, 0, 0]);
        bytes.extend_from_slice(top);
        for (dns_name, netbios, flags) in domains {
            let mut data = vec![sid.len() as u8, 0, 0, 0];
            data.extend_from_slice(&sid);
            data.extend_from_slice(&[dns_name.len() as u8, 0, 0, 0]);
            data.extend_from_slice(dns_name.as_bytes());
            data.extend_from_slice(&[netbios.len() as u8, 0, 0, 0]);
            data.extend_from_slice(netbios.as_bytes());
            bytes.extend_from_slice(&[(4 + 8 + 1 + data.len()) as u8, 0, 0, 0, *flags, 0, 0, 0]);
            bytes.extend_from_slice(&[0; 8]);
            bytes.push(2);
            bytes.extend(data);
        }
        truenas_ad::forest_domains(&bytes).unwrap()
    }

    fn member(dns_name: &str, netbios: &str) -> ForestMember {
        ForestMember {
            dns_name: dns_name.to_owned(),
            netbios_name: netbios.to_owned(),
        }
    }

    fn joined(trusted: &str) -> Config {
        Config::parse(&format!(
            "[cache]\npath = /c\n\
             [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 100-199\ntimeout = 7\n\
             trusted_domains = yes\nhomedir = /mnt/tank/homes/%D/%U\nshell = /usr/bin/zsh\n\
             keytab = /etc/krb5.keytab\nprincipal = HOST$\n{trusted}"
        ))
        .unwrap()
    }

    #[test]
    fn which_trusted_domains_are_read() {
        let config = joined(
            "[trusted BROOK]\nidmap = rid\nrange = 200-299\n\
             [trusted ONEWAY]\nidmap = rid\nrange = 300-399\n\
             [trusted CHILD]\nidmap = rid\nrange = 400-499\nhomedir = /mnt/tank/child/%D/%U\n\
             shell = /bin/sh\n\
             [trusted OTHERCHILD]\nidmap = rid\nrange = 500-599\n\
             [trusted GONE]\nidmap = rid\nrange = 600-699\n\
             [trusted NOPE]\nidmap = rid\nrange = 700-799\nenumerate = no\n",
        );
        let mut brook = trust("Brook.Example", "brook", 3, 0, Vec::new());
        brook.sid = Some("S-1-5-21-4-5-6".parse().unwrap());
        let found = Trusts {
            trusts: vec![
                brook,
                trust("oneway.example", "ONEWAY", 2, 0, Vec::new()),
                trust(
                    "forest.example",
                    "FOREST",
                    1,
                    TRUST_ATTRIBUTE_FOREST_TRANSITIVE,
                    forest(&[
                        ("child.forest.example", "OTHERCHILD", 0),
                        ("gone.forest.example", "GONE", 2),
                    ]),
                ),
            ],
            members: vec![member("ad.example", "AD"), member("child.ad.example", "CHILD")],
            root: Vec::new(),
        };
        let (read, passed_over) =
            trusted_domains(&config.domains[0], &config.domains, &config.trusted, &found);
        let names: Vec<&str> = read.iter().map(|domain| domain.name.as_str()).collect();
        assert_eq!(
            names,
            ["brook.example", "child.ad.example", "child.forest.example"]
        );
        assert_eq!(passed_over, ["ONEWAY", "GONE", "NOPE"]);
        let Kind::Ad(brook) = &read[0].kind else { panic!() };
        assert_eq!(
            (
                brook.realm.as_str(),
                brook.netbios_name.as_str(),
                brook.base.as_str()
            ),
            ("BROOK.EXAMPLE", "brook", "dc=brook,dc=example")
        );
        assert_eq!(brook.idmap.range(), config.trusted[0].idmap.range());
        assert_eq!(
            (brook.homedir.as_str(), brook.shell.as_str()),
            ("/mnt/tank/homes/%D/%U", "/usr/bin/zsh")
        );
        let Kind::Ad(child) = &read[1].kind else { panic!() };
        assert_eq!(
            (child.homedir.as_str(), child.shell.as_str()),
            ("/mnt/tank/child/%D/%U", "/bin/sh")
        );
        assert!(!brook.default_domain && !brook.trusted_domains && brook.servers.is_empty());
        assert_eq!(read[0].credentials, config.domains[0].credentials);
        assert!(read[0].enumerate);
        assert_eq!(read[0].timeout, 7);
        let sids: Vec<Option<String>> = read
            .iter()
            .map(|domain| match &domain.kind {
                Kind::Ad(ad) => ad.sid.as_ref().map(ToString::to_string),
                _ => panic!(),
            })
            .collect();
        assert_eq!(
            sids,
            [
                Some("S-1-5-21-4-5-6".to_owned()),
                None,
                Some("S-1-5-21-7-8-9".to_owned())
            ]
        );
        let routed: Vec<Option<Vec<String>>> = read
            .iter()
            .map(|domain| match &domain.kind {
                Kind::Ad(ad) => ad
                    .history_from
                    .as_ref()
                    .map(|sids| sids.iter().map(ToString::to_string).collect()),
                _ => panic!(),
            })
            .collect();
        assert_eq!(
            routed,
            [
                Some(vec!["S-1-5-21-4-5-6".to_owned()]),
                None,
                Some(vec!["S-1-5-21-7-8-9".to_owned()])
            ]
        );
    }

    /// [MS-ADTS] 6.1.6.9.3: a member of a child domain reaches the domains of a forest whose trust is held on
    /// the forest's root, and not those of a trust of the root's with another domain alone.
    #[test]
    fn a_child_domain_reaches_the_forests_that_trust_its_root() {
        let config = Config::parse(
            "[cache]\npath = /c\n\
             [domain child.ad.example]\nkind = ad\nnetbios_name = CHILD\nidmap = rid\nrange = 100-199\n\
             trusted_domains = yes\n\
             [trusted OTHERCHILD]\nidmap = rid\nrange = 200-299\n\
             [trusted SIDE]\nidmap = rid\nrange = 300-399\n",
        )
        .unwrap();
        let found = Trusts {
            trusts: vec![trust(
                "ad.example",
                "AD",
                3,
                TRUST_ATTRIBUTE_WITHIN_FOREST,
                Vec::new(),
            )],
            members: vec![member("ad.example", "AD"), member("child.ad.example", "CHILD")],
            root: vec![
                trust(
                    "forest.example",
                    "FOREST",
                    3,
                    TRUST_ATTRIBUTE_FOREST_TRANSITIVE,
                    forest(&[("child.forest.example", "OTHERCHILD", 0)]),
                ),
                trust("side.example", "SIDE", 3, 0, Vec::new()),
            ],
        };
        let (read, passed_over) =
            trusted_domains(&config.domains[0], &config.domains, &config.trusted, &found);
        let names: Vec<&str> = read.iter().map(|domain| domain.name.as_str()).collect();
        assert_eq!(names, ["child.forest.example"]);
        assert_eq!(passed_over, ["SIDE"]);
    }

    /// [MS-ADTS] 3.1.1.3.2.16 and 6.1.6.9.3: the root of the forest is read only where it is not the joined
    /// domain and a trusted domain that the file names is not reached through the joined domain's own trusts
    /// and forest, under the joined domain's credentials, with the NetBIOS name that its `crossRef` gives.
    #[test]
    fn the_root_of_a_child_domains_forest() {
        let found = Trusts {
            trusts: vec![trust("side.example", "SIDE", 3, 0, Vec::new())],
            members: vec![member("ad.example", "AD"), member("child.ad.example", "CHILD")],
            root: Vec::new(),
        };
        let child = |trusted: &str| {
            Config::parse(&format!(
                "[cache]\npath = /c\n\
                 [domain child.ad.example]\nkind = ad\nnetbios_name = CHILD\nidmap = rid\nrange = 100-199\n\
                 trusted_domains = yes\ntimeout = 9\nkeytab = /etc/krb5.keytab\nprincipal = HOST$\n{trusted}"
            ))
            .unwrap()
        };
        let far = child("[trusted FAR]\nidmap = rid\nrange = 200-299\n");
        let joined = &far.domains[0];
        let root = |root: &str| root_domain(joined, root, &found, &far.domains, &far.trusted);
        let held = root("DC=ad,DC=example").unwrap();
        assert_eq!(held.name, "ad.example");
        assert_eq!(
            (held.credentials.clone(), held.timeout),
            (joined.credentials.clone(), 9)
        );
        let Kind::Ad(ad) = &held.kind else { panic!() };
        assert_eq!(
            (ad.realm.as_str(), ad.netbios_name.as_str(), ad.base.as_str()),
            ("AD.EXAMPLE", "AD", "dc=ad,dc=example")
        );
        assert!(!held.enumerate);
        assert_eq!(root("DC=Child,DC=AD,DC=example"), None);
        assert_eq!(root("OU=x,DC=example"), None);
        assert_eq!(root("DC=other,DC=example"), None);
        for reached in [
            "",
            "[trusted SIDE]\nidmap = rid\nrange = 200-299\n",
            "[trusted AD]\nidmap = rid\nrange = 200-299\n",
        ] {
            let config = child(reached);
            let joined = &config.domains[0];
            assert_eq!(
                root_domain(
                    joined,
                    "DC=ad,DC=example",
                    &found,
                    &config.domains,
                    &config.trusted
                ),
                None,
                "{reached}"
            );
        }
    }

    #[test]
    fn a_trusted_domain_configured_on_its_own_is_read_once() {
        let mut config = joined("[trusted BROOK]\nidmap = rid\nrange = 200-299\n");
        let own = Config::parse(
            "[cache]\npath = /c\n[domain brook.example]\nkind = ad\nnetbios_name = BROOK\nidmap = rid\n\
             range = 900-999\n",
        )
        .unwrap();
        config.domains.extend(own.domains);
        let found = Trusts {
            trusts: vec![trust("brook.example", "BROOK", 3, 0, Vec::new())],
            members: Vec::new(),
            root: Vec::new(),
        };
        let (read, passed_over) =
            trusted_domains(&config.domains[0], &config.domains, &config.trusted, &found);
        assert!(read.is_empty() && passed_over.is_empty());
    }

    #[test]
    fn the_dc_that_a_bind_used_is_kept() {
        let Some(mut lp) = truenas_testkit::event_loop::new_loop() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let dcs = DcCache::new(&truenas_dns::cache::Cache::open(dir.path()).unwrap()).unwrap();
        let address: SocketAddr = "192.0.2.1:389".parse().unwrap();
        let outcomes: Rc<RefCell<Vec<bool>>> = Rc::default();
        let bound = |outcomes: &Rc<RefCell<Vec<bool>>>| -> super::Callback<super::Bound> {
            let outcomes = Rc::clone(outcomes);
            Box::new(move |_, bound| outcomes.borrow_mut().push(bound.is_ok()))
        };
        let failed = super::affinity(Some(dcs.clone()), "ad.example".into(), address, bound(&outcomes));
        failed(&mut lp, Err(Error::Locate("refused".into())));
        assert_eq!(*outcomes.borrow(), [false]);
        assert_eq!(dcs.first("ad.example", SystemTime::now()).unwrap(), []);
        let url: Url = "ldap://127.0.0.1:1".parse().unwrap();
        let ldap = Ldap::connect(&mut lp, &Resolver::new(Vec::new()), &url, None, |_, _| {});
        let made = super::affinity(Some(dcs.clone()), "ad.example".into(), address, bound(&outcomes));
        made(&mut lp, Ok((ldap, "dc1.ad.example".to_owned())));
        let deadline = Instant::now() + Duration::from_secs(30);
        while outcomes.borrow().len() < 2 {
            assert!(Instant::now() < deadline, "the bind's callback did not run");
            lp.turn(Some(Duration::from_millis(20))).unwrap();
        }
        assert_eq!(*outcomes.borrow(), [false, true]);
        assert_eq!(dcs.first("ad.example", SystemTime::now()).unwrap(), [address]);
        ldap.close(&mut lp);
    }

    #[test]
    fn how_a_read_goes() {
        use crate::mirror::State;
        let intervals = Some(super::Intervals {
            presence: 3600,
            rebuild: 86_400,
        });
        let state = State {
            mark: vec![1],
            settings: vec![7],
            full: 100_000,
            presence: 100_000,
            ..State::default()
        };
        let changes = |presence| super::Mode::Changes {
            mark: vec![1],
            presence,
        };
        let mode = |state: Option<&State>, now, intervals, continues: bool| {
            super::mode(state, now, intervals, &[7], |_| continues)
        };
        assert_eq!(mode(Some(&state), 100_010, None, true), super::Mode::Whole);
        assert_eq!(mode(None, 100_010, intervals, true), super::Mode::Whole);
        let unmarked = State {
            mark: Vec::new(),
            ..state.clone()
        };
        assert_eq!(
            mode(Some(&unmarked), 100_010, intervals, true),
            super::Mode::Whole
        );
        assert_eq!(mode(Some(&state), 100_010, intervals, false), super::Mode::Whole);
        let other_settings = State {
            settings: vec![8],
            ..state.clone()
        };
        assert_eq!(
            mode(Some(&other_settings), 100_010, intervals, true),
            super::Mode::Whole
        );
        assert_eq!(mode(Some(&state), 100_010, intervals, true), changes(false));
        assert_eq!(mode(Some(&state), 103_599, intervals, true), changes(false));
        assert_eq!(mode(Some(&state), 103_600, intervals, true), changes(true));
        assert_eq!(mode(Some(&state), 186_399, intervals, true), changes(true));
        assert_eq!(mode(Some(&state), 186_400, intervals, true), super::Mode::Whole);
        assert_eq!(mode(Some(&state), 99_999, intervals, true), super::Mode::Whole);
        let checked_later = State {
            presence: 100_500,
            ..state.clone()
        };
        assert_eq!(
            mode(Some(&checked_later), 100_400, intervals, true),
            changes(true)
        );
    }

    /// The `passed_over` record in the crate doc: what a read passed over for a NUL in an entry's DN is
    /// reported by the derivation of that entry's domain alone, since every domain is read before any is
    /// derived.
    #[test]
    fn what_a_read_passed_over_is_its_domains() {
        use crate::build::PassedOver;
        use crate::mirror::{Class, Mirrored, State};
        let dir = tempfile::tempdir().unwrap();
        let text = format!(
            "[cache]\npath = {}\n[domain a.example]\nkind = ldap\nuris = ldap://127.0.0.1:1\n\
             [domain b.example]\nkind = ldap\nuris = ldap://127.0.0.1:1\n",
            dir.path().join("cache").display()
        );
        let config = Config::parse(&text).unwrap();
        let mut staging = Staging::begin(&config.cache.path).unwrap();
        let nul = Mirrored {
            domain: "a.example".into(),
            class: Class::Account,
            key: b"k".to_vec(),
            entry: Some(Entry {
                dn: "uid=\0,dc=a".to_owned(),
                attributes: Vec::new(),
            }),
        };
        super::into_mirror(&config.domains[0])(&mut staging, vec![nul]).unwrap();
        for domain in &config.domains {
            let (view, _) = staging.mirror().view(&domain.name).unwrap();
            let state = State {
                view,
                ..State::default()
            };
            staging.mirror().set_state(&domain.name, &state).unwrap();
        }
        staging.prepare().unwrap();
        let mut passed = |at: usize| {
            let domain = &config.domains[at];
            super::derive_domain(&mut staging, domain).unwrap();
            staging.mirror().state(&domain.name).unwrap().unwrap().passed_over
        };
        assert_eq!(passed(1), []);
        let reported = PassedOver {
            entry: "uid=\0,dc=a".to_owned(),
            reason: "its DN holds a NUL".to_owned(),
        };
        assert_eq!(passed(0), [reported]);
    }

    fn viewed(
        dir: &std::path::Path,
        overrides: &[crate::mirror::Override],
    ) -> (crate::config::Config, crate::store::Staging) {
        use crate::mirror::{Class, Mirrored, State};
        let text = format!(
            "[cache]\npath = {}\n[domain ipa.example]\nkind = ipa\nunix_nss_info = yes\n",
            dir.join("cache").display()
        );
        let config = crate::config::Config::parse(&text).unwrap();
        let mut staging = crate::store::Staging::begin(&config.cache.path).unwrap();
        let alice = entry_of(
            "uid=alice,cn=users,cn=accounts,dc=ipa,dc=example",
            &[
                ("uid", &["alice"]),
                ("uidNumber", &["2001"]),
                ("gidNumber", &["2001"]),
                ("loginShell", &["/bin/sh"]),
                ("ipaUniqueID", &["u1"]),
            ],
        );
        let mirrored = Mirrored {
            domain: "ipa.example".into(),
            class: Class::Account,
            key: b"iu1".to_vec(),
            entry: Some(alice),
        };
        staging.mirror().apply(&[mirrored], true).unwrap();
        staging.mirror().put_view("ipa.example", overrides).unwrap();
        let (view, _) = staging.mirror().view("ipa.example").unwrap();
        let state = State {
            view,
            ..State::default()
        };
        staging.mirror().set_state("ipa.example", &state).unwrap();
        staging.prepare().unwrap();
        (config, staging)
    }

    fn shell_of_alice(config: &crate::config::Config, mut staging: crate::store::Staging) -> String {
        staging.finish().unwrap();
        staging.commit(&[], &[], &[]).unwrap();
        let cache = crate::Cache::open(&config.cache.path).unwrap();
        let alice = cache.user_by_name("alice", crate::Case::Sensitive).unwrap();
        alice.map(|alice| alice.shell).unwrap_or_default()
    }

    /// The `id_override` record in the crate doc: the derivation passes over an override whose text holds a
    /// NUL, says why, and serves the entry that it names as the directory gives it.
    #[test]
    fn an_override_that_holds_a_nul_is_passed_over() {
        use crate::mirror::Override;
        let dir = tempfile::tempdir().unwrap();
        let view = Override {
            anchor: "u1".to_owned(),
            shell: Some("/bin/\0zsh".to_owned()),
            ..Override::default()
        };
        let (config, mut staging) = viewed(dir.path(), &[view]);
        assert_eq!(
            super::derive_domain(&mut staging, &config.domains[0]).unwrap(),
            (1, 0)
        );
        let held = staging.mirror().state("ipa.example").unwrap().unwrap();
        let passed: Vec<(&str, &str)> = held
            .passed_over
            .iter()
            .map(|passed| (passed.entry.as_str(), passed.reason.as_str()))
            .collect();
        assert_eq!(passed, [("u1", "the shell of its override holds a NUL")]);
        assert_eq!(shell_of_alice(&config, staging), "/bin/sh");
    }

    /// The `id_override` record in the crate doc: a derivation looks an entry's override up in
    /// `mirror_overrides` by the entry's `ipaUniqueID`, whatever the case of the override's anchor.
    #[test]
    fn a_derivation_finds_an_override_by_its_key() {
        use crate::mirror::Override;
        let dir = tempfile::tempdir().unwrap();
        let view = Override {
            anchor: "U1".to_owned(),
            shell: Some("/bin/zsh".to_owned()),
            ..Override::default()
        };
        let other = Override {
            anchor: "u1".to_owned(),
            group: true,
            name: Some("ops".to_owned()),
            ..Override::default()
        };
        let (config, mut staging) = viewed(dir.path(), &[view, other]);
        super::derive_domain(&mut staging, &config.domains[0]).unwrap();
        assert_eq!(shell_of_alice(&config, staging), "/bin/zsh");
    }

    /// The `domain_state` record in the crate doc: a derivation refuses an ID view whose SHA-256 is not the
    /// one that the domain's read kept, so it never uses a view that a read cleared and stopped writing
    /// partway, or a mix of two views.
    #[test]
    fn a_view_that_its_read_did_not_keep_whole_is_not_used() {
        use crate::mirror::Override;
        let dir = tempfile::tempdir().unwrap();
        let at = |anchor: &str, shell: &str| Override {
            anchor: anchor.to_owned(),
            shell: Some(shell.to_owned()),
            ..Override::default()
        };
        let (config, mut staging) = viewed(dir.path(), &[at("u1", "/bin/zsh"), at("u2", "/bin/zsh")]);
        staging.mirror().clear_view("ipa.example").unwrap();
        staging
            .mirror()
            .put_view("ipa.example", &[at("u1", "/bin/ksh")])
            .unwrap();
        let refused = super::derive_domain(&mut staging, &config.domains[0]);
        assert!(matches!(refused, Err(Error::Record(_))), "{refused:?}");
    }
}
