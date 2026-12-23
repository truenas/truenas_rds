// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use truenas_ldap::client::Loop;
use truenas_nss::Source;

use crate::config::{Config, Domain, Kind, Secrets};
use crate::error::{Error, Result};
use crate::model::User;
use crate::read::{self, Intervals, Lookups, Pass, Slot};
use crate::store::{Naming, NamingKind, Staging};

/// What a build or a refresh kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The domains read whole, in the order of the configuration, and then the trusted domains read.
    pub domains: Vec<Built>,
    /// The NetBIOS names of the trusted domains that the configuration names and that no trust of the joined
    /// domain lets this host into, so that they were not read.
    pub passed_over: Vec<String>,
    /// Whether the cache that readers see was derived again. A refresh that changed nothing keeps the last.
    pub derived: bool,
}

/// What a build kept of one domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
    /// The domain's DNS name.
    pub domain: String,
    /// How many users it holds.
    pub users: usize,
    /// How many groups it holds.
    pub groups: usize,
    /// How the domain was read.
    pub pass: Pass,
    /// How many of the mirror's entries the read put in, changed or took out.
    pub changed: usize,
}

/// Read every domain that is configured to be read whole on `lp` into the store, check `verify` users of
/// each against its daemon, and then make what was read the cache that readers see. `done` runs with what
/// the build kept, or with why it stopped, and never before this call returns. Readers see the last build
/// until every domain has been read and checked.
///
/// The domains are read one after another. Once every domain is read, a domain that the mirror holds and that
/// the build did not read is cleared from it, and each domain read is derived from the mirror, a batch at a
/// time. A simple bind's password goes into its request from the memory of `secrets`. Another build of the
/// same cache that is under way is [`Error::Building`].
///
/// A domain whose configuration names a key table binds with a ticket from it, which a credential cache of
/// the domain's own holds in the process's memory until the bind is done. Any other Kerberos bind is from
/// the process's default credential cache, which a build leaves as it was.
pub fn build(
    lp: &mut Loop,
    config: &Config,
    secrets: Rc<Secrets>,
    done: impl FnOnce(&mut Loop, Result<Report>) + 'static,
) {
    run(lp, config, secrets, None, Box::new(done));
}

/// Bring the cache up to date on `lp` with what changed in each domain that is read whole since the last
/// build or refresh, as a build does, and run `done` with what was kept. A domain is read whole where the
/// mirror holds no mark of it, where its server cannot go on from the mark, or once `rebuild` seconds have
/// passed since it was last read whole. Otherwise what changed since the mark is read, and once `presence`
/// seconds have passed since the last check, the domain is checked for entries that the directory no longer
/// holds. Where nothing in the mirror changed, the cache that readers see stays as it was, and the report's
/// counts are those of the last derivation. Where the derivation finds two entries of one name or key, as an
/// account deleted and made again before that check leaves them, the refresh runs once more with the check.
/// The owner of the cache calls this every `refresh` seconds.
pub fn refresh(
    lp: &mut Loop,
    config: &Config,
    secrets: Rc<Secrets>,
    done: impl FnOnce(&mut Loop, Result<Report>) + 'static,
) {
    let intervals = Intervals {
        presence: config.cache.presence,
        rebuild: config.cache.rebuild,
    };
    run(lp, config, secrets, Some(intervals), Box::new(done));
}

fn run(lp: &mut Loop, config: &Config, secrets: Rc<Secrets>, intervals: Option<Intervals>, done: Kept) {
    let config = Rc::new(config.clone());
    let path = config.cache.path.clone();
    let resolve_cache = config.cache.resolve_cache.clone();
    lp.offload(
        move || {
            let lookups = resolve_cache.map(|dir| Lookups::open(&dir)).transpose()?;
            Ok((Staging::begin(&path)?, lookups))
        },
        move |lp, begun| match begun {
            Ok(Ok((staging, lookups))) => Building {
                config,
                secrets,
                lookups,
                slot: Rc::new(RefCell::new(Some(staging))),
                intervals,
                next: 0,
                pending: VecDeque::new(),
                read: Vec::new(),
                passes: Vec::new(),
                report: Report::default(),
                done,
            }
            .step(lp),
            Ok(Err(error)) => done(lp, Err(error)),
            Err(join) => done(lp, Err(read::joined(join, "the start of a build"))),
        },
    );
}

type Kept = Box<dyn FnOnce(&mut Loop, Result<Report>)>;

struct Building {
    config: Rc<Config>,
    secrets: Rc<Secrets>,
    lookups: Option<Lookups>,
    slot: Slot,
    intervals: Option<Intervals>,
    next: usize,
    pending: VecDeque<Rc<Domain>>,
    read: Vec<Rc<Domain>>,
    passes: Vec<(Pass, usize)>,
    report: Report,
    done: Kept,
}

impl Building {
    fn step(mut self, lp: &mut Loop) {
        let config = Rc::clone(&self.config);
        let domain = match (self.next..config.domains.len()).find(|at| config.domains[*at].enumerate) {
            Some(at) => {
                self.next = at + 1;
                Rc::new(config.domains[at].clone())
            }
            None => match self.pending.pop_front() {
                Some(domain) => domain,
                None => return self.derive(lp),
            },
        };
        let (secrets, slot) = (Rc::clone(&self.secrets), Rc::clone(&self.slot));
        read::read(
            lp,
            Rc::clone(&domain),
            secrets,
            self.lookups.clone(),
            slot,
            self.intervals,
            Box::new(move |lp, read| match read {
                Ok(read) => {
                    if let Some(found) = &read.trusts {
                        let (trusted, passed_over) =
                            read::trusted_domains(&domain, &config.domains, &config.trusted, found);
                        self.pending
                            .extend(trusted.into_iter().filter(|domain| domain.enumerate).map(Rc::new));
                        self.report.passed_over.extend(passed_over);
                    }
                    self.read.push(domain);
                    self.passes.push((read.pass, read.changed));
                    self.step(lp);
                }
                Err(error) => (self.done)(lp, Err(error)),
            }),
        );
    }

    fn derive(self, lp: &mut Loop) {
        let names: Vec<String> = self.read.iter().map(|domain| domain.name.clone()).collect();
        let build = self.intervals.is_none();
        let slot = Rc::clone(&self.slot);
        read::staged(
            lp,
            &slot,
            "the clearing of domains no longer read",
            move |staging| {
                let mirror = staging.mirror().clone();
                for held in mirror.domains()? {
                    if !names.contains(&held) {
                        mirror.clear_domain(&held)?;
                    }
                }
                if !build && !mirror.pending()? {
                    let mut counts = Vec::with_capacity(names.len());
                    for name in &names {
                        let state = mirror.state(name)?.unwrap_or_default();
                        counts.push((state.users, state.groups));
                    }
                    return Ok(Some(counts));
                }
                staging.prepare()?;
                Ok(None)
            },
            move |lp, cleared| match cleared {
                Ok(None) => self.derive_from(lp, 0),
                Ok(Some(counts)) => self.unchanged(lp, &counts),
                Err(error) => self.failed(lp, error),
            },
        );
    }

    fn unchanged(mut self, lp: &mut Loop, counts: &[(u64, u64)]) {
        for ((domain, (pass, changed)), (users, groups)) in self.read.iter().zip(&self.passes).zip(counts) {
            self.report.domains.push(Built {
                domain: domain.name.clone(),
                users: usize::try_from(*users).unwrap_or(usize::MAX),
                groups: usize::try_from(*groups).unwrap_or(usize::MAX),
                pass: *pass,
                changed: *changed,
            });
        }
        let Building { report, done, .. } = self;
        read::later(lp, done, Ok(report));
    }

    fn derive_from(mut self, lp: &mut Loop, at: usize) {
        let Some(domain) = self.read.get(at).map(Rc::clone) else {
            return self.finish(lp);
        };
        let slot = Rc::clone(&self.slot);
        let name = domain.name.clone();
        let (pass, changed) = self.passes[at];
        read::derive(
            lp,
            &domain,
            &slot,
            Box::new(move |lp, derived| match derived {
                Ok((users, groups)) => {
                    self.report.domains.push(Built {
                        domain: name,
                        users,
                        groups,
                        pass,
                        changed,
                    });
                    self.derive_from(lp, at + 1);
                }
                Err(error) => self.failed(lp, error),
            }),
        );
    }

    fn finish(self, lp: &mut Loop) {
        let slot = Rc::clone(&self.slot);
        read::staged(
            lp,
            &slot,
            "the merge of a build",
            Staging::finish,
            move |lp, merged| match merged {
                Ok(()) => self.check(lp, 0),
                Err(error) => self.failed(lp, error),
            },
        );
    }

    fn check(self, lp: &mut Loop, at: usize) {
        let (Some(built), Some(read)) = (self.report.domains.get(at), self.read.get(at)) else {
            return self.keep(lp);
        };
        let count = usize::try_from(self.config.cache.verify).unwrap_or(usize::MAX);
        if count == 0 || built.users == 0 {
            return self.check(lp, at + 1);
        }
        let domain = Domain::clone(read);
        let held = built.users;
        let slot = Rc::clone(&self.slot);
        read::staged(
            lp,
            &slot,
            "the check against the domain's daemon",
            move |staging| verify(&domain, &staging.sample(&domain.name, held, count)?),
            move |lp, verified| match verified {
                Ok(()) => self.check(lp, at + 1),
                Err(error) => (self.done)(lp, Err(error)),
            },
        );
    }

    fn failed(self, lp: &mut Loop, error: Error) {
        let again = matches!(error, Error::Shared { .. })
            && self.intervals.is_some_and(|intervals| intervals.presence != 0);
        let Building {
            config,
            secrets,
            slot,
            intervals,
            done,
            ..
        } = self;
        drop(slot.borrow_mut().take());
        match intervals {
            Some(intervals) if again => {
                let checking = Intervals {
                    presence: 0,
                    ..intervals
                };
                run(lp, &config, secrets, Some(checking), done);
            }
            _ => done(lp, Err(error)),
        }
    }

    fn keep(self, lp: &mut Loop) {
        let Building {
            slot,
            read: kept,
            report,
            done,
            ..
        } = self;
        let Some(staging) = slot.borrow_mut().take() else {
            return read::later(lp, done, Err(Error::Record("a build whose staging is in use")));
        };
        let domains: Vec<Naming> = kept.iter().map(|domain| naming(domain)).collect();
        let reading: Vec<String> = kept
            .iter()
            .filter(|domain| domain.certificates)
            .map(|domain| domain.name.clone())
            .collect();
        lp.offload(
            move || {
                let mirror = staging.mirror().clone();
                let mut cas = Vec::with_capacity(reading.len());
                for name in reading {
                    let held = mirror.state(&name)?.map(|state| state.cas).unwrap_or_default();
                    cas.push((name, held));
                }
                staging.commit(&domains, &cas)?;
                mirror.derived()
            },
            move |lp, committed| {
                let kept = match committed {
                    Ok(Ok(())) => Ok(Report {
                        derived: true,
                        ..report
                    }),
                    Ok(Err(error)) => Err(error),
                    Err(join) => Err(read::joined(join, "the commit of a build")),
                };
                done(lp, kept);
            },
        );
    }
}

fn naming(domain: &Domain) -> Naming {
    Naming {
        domain: domain.name.clone(),
        kind: match &domain.kind {
            Kind::Ad(ad) => NamingKind::Ad {
                netbios: ad.netbios_name.clone(),
                realm: ad.realm.clone(),
                bare: ad.default_domain,
            },
            Kind::Ipa(_) => NamingKind::Ipa,
            Kind::Ldap(_) => NamingKind::Ldap,
        },
    }
}

fn verify(domain: &Domain, sample: &[User]) -> Result<()> {
    let source = match domain.kind {
        Kind::Ad(_) => Source::Winbind,
        Kind::Ipa(_) | Kind::Ldap(_) => Source::Sss,
    };
    for user in sample {
        let differ = |difference: String| Error::Verify {
            domain: domain.name.clone(),
            name: user.name.clone(),
            difference,
        };
        let answer = source
            .getpwnam(&user.name)
            .map_err(|err| differ(format!("an answer: the daemon failed with {err}")))?
            .ok_or_else(|| differ("presence: known vs unknown".to_owned()))?;
        let fields = [
            ("name", user.name.clone(), answer.name),
            ("uid", user.uid.to_string(), answer.uid.to_string()),
            ("gid", user.gid.to_string(), answer.gid.to_string()),
            ("gecos", user.gecos.clone(), answer.gecos),
            ("home", user.home.clone(), answer.dir),
            ("shell", user.shell.clone(), answer.shell),
        ];
        for (field, ours, theirs) in fields {
            if ours != theirs {
                return Err(differ(format!("{field}: {ours:?} vs {theirs:?}")));
            }
        }
    }
    Ok(())
}
