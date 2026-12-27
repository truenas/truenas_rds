// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;

use truenas_ldap::client::Loop;
use truenas_nss::Source;

use crate::config::{Config, Domain, Kind, Secrets};
use crate::error::{Error, Result};
use crate::map::lowered_from;
use crate::model::User;
use crate::read::{self, Intervals, Lookups, Pass, Slot};
use crate::store::{Naming, NamingKind, Staging, Trusted};

/// What a build or a refresh kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The domains read whole, in the order of the configuration, and then the trusted domains read.
    pub domains: Vec<Built>,
    /// The NetBIOS names of the trusted domains that the configuration names and that were not read. No trust
    /// of the joined domain lets this host into such a domain, or the joined domain is not read, so that its
    /// trusts are not known. A trusted domain that the configuration gives a section of its own goes by that
    /// section and is not named here.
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
    /// What the domain's last derivation passed over. Entries that share a name, an id, a SID or a UUID are
    /// none of them served. A record holds no text with a NUL, so an entry with one in a text, in its DN or
    /// in an attribute's name is not served, a member's name with one is left out of its group, and an
    /// override of the ID view with one is not applied. An entry whose DN or attribute name holds one is
    /// reported by the derivation that follows the read that met it.
    pub passed_over: Vec<PassedOver>,
}

/// What a derivation passed over, which is an entry that it does not serve or a part of an entry that it
/// serves without that part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassedOver {
    /// The entry's name, the DN of an entry that a read passed over, or the `ipaUniqueID` of the entry that
    /// an override of the ID view is anchored to.
    pub entry: String,
    /// Why, such as which of its texts holds a NUL.
    pub reason: String,
}

/// Read every domain that is configured to be read whole on `lp` into the store, check `verify` users of
/// each against its daemon, and then make what was read the cache that readers see. `done` runs with what
/// the build kept, or with why it stopped, and never before this call returns. Readers see the last build
/// until every domain has been read and checked.
///
/// In an Active Directory domain the check compares a user's name, uid, home and shell, since winbindd
/// answers the GECOS and the primary gid of a user who has logged on from the logon that it cached. winbindd
/// keeps some capitals beyond ASCII that the cache lowers, so its name or home matches the cache's where the
/// cache's holds the small letters of such capitals. The check asks winbindd about a user by the account name
/// of its principal, since a DC may hold the folded name apart from the account's.
///
/// The domains are read one after another. Once every domain is read, a domain that the mirror holds and that
/// the build did not read is cleared from it, and each domain read is derived from the mirror, a batch at a
/// time. A simple bind's password goes into its request from the memory of `secrets`. Another build of the
/// same cache that is under way is [`Error::Building`]. The build lets the cache go before `done` runs,
/// whether it was kept or stopped, so a build that `done` starts is not refused.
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
    run(lp, config, secrets, None, Vec::new(), Box::new(done));
}

/// Bring the cache up to date on `lp` with what changed in each domain that is read whole since the last
/// build or refresh, as a build does, and run `done` with what was kept. A domain is read whole where the
/// mirror holds no mark of it, where its server cannot go on from the mark, where its settings differ from
/// those that it was last read under, or once `rebuild` seconds have passed since it was last read whole.
/// Otherwise what changed since the mark is read, and once `presence` seconds have passed since the last
/// check, the domain is checked for entries that the directory no longer holds. Where nothing in the mirror
/// changed and no read passed over an entry that the last derivation did not report, the cache that readers
/// see stays as it was, and the report's counts are those of the last derivation. Where the derivation passes
/// over entries, or drops aliases, that share a name or key in a domain that this refresh did not check, and
/// whose last kept derivation passed none over for that, the refresh runs once more with the check, which
/// takes out an account deleted and made again under its name before the check. The owner of the cache calls
/// this every `refresh` seconds.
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
    run(lp, config, secrets, Some(intervals), Vec::new(), Box::new(done));
}

fn run(
    lp: &mut Loop,
    config: &Config,
    secrets: Rc<Secrets>,
    intervals: Option<Intervals>,
    unmirrored: Vec<(Arc<str>, PassedOver)>,
    done: Kept,
) {
    let config = Rc::new(config.clone());
    let path = config.cache.path.clone();
    let resolve_cache = config.cache.resolve_cache.clone();
    let report = Report {
        passed_over: unknown_trusts(&config),
        ..Report::default()
    };
    lp.offload(
        move || {
            let lookups = resolve_cache.map(|dir| Lookups::open(&dir)).transpose()?;
            let mut staging = Staging::begin(&path)?;
            staging.add_unmirrored(unmirrored);
            Ok((staging, lookups))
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
                report,
                shared: Vec::new(),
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
    shared: Vec<(String, PassedOver)>,
    done: Kept,
}

struct Merged {
    shared: Vec<(String, PassedOver)>,
    counts: Option<HashMap<String, (usize, usize)>>,
    again: bool,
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
            Rc::clone(&config),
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
                Err(error) => self.failed(lp, error),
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
                    let mut unreported = false;
                    for name in &names {
                        let state = mirror.state(name)?.unwrap_or_default();
                        unreported |= staging
                            .unmirrored(name)
                            .iter()
                            .any(|passed| !state.passed_over.contains(passed));
                        counts.push((state.users, state.groups, state.passed_over));
                    }
                    if !unreported {
                        return Ok(Some(counts));
                    }
                }
                staging.prepare()?;
                Ok(None)
            },
            move |lp, cleared| match cleared {
                Ok(None) => self.derive_from(lp, 0),
                Ok(Some(counts)) => self.unchanged(lp, counts),
                Err(error) => self.failed(lp, error),
            },
        );
    }

    fn unchanged(mut self, lp: &mut Loop, counts: Vec<(u64, u64, Vec<PassedOver>)>) {
        for ((domain, (pass, changed)), (users, groups, passed_over)) in
            self.read.iter().zip(&self.passes).zip(counts)
        {
            self.report.domains.push(Built {
                domain: domain.name.clone(),
                users: usize::try_from(users).unwrap_or(usize::MAX),
                groups: usize::try_from(groups).unwrap_or(usize::MAX),
                pass: *pass,
                changed: *changed,
                passed_over,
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
                        passed_over: Vec::new(),
                    });
                    self.derive_from(lp, at + 1);
                }
                Err(error) => self.failed(lp, error),
            }),
        );
    }

    fn finish(self, lp: &mut Loop) {
        let slot = Rc::clone(&self.slot);
        let refresh = self.intervals.is_some();
        let unchecked: Vec<String> = self
            .read
            .iter()
            .zip(&self.passes)
            .filter(|(_, (pass, _))| *pass == Pass::Changes)
            .map(|(domain, _)| domain.name.clone())
            .collect();
        read::staged(
            lp,
            &slot,
            "the merge of a build",
            move |staging| {
                staging.finish()?;
                let shared = staging.take_shared();
                let mut again = false;
                for name in unchecked
                    .iter()
                    .filter(|name| refresh && shared.iter().any(|(of, _)| of == *name))
                {
                    again |= !staging.mirror().state(name)?.unwrap_or_default().shared;
                }
                let counts = if shared.is_empty() {
                    None
                } else {
                    Some(staging.counts()?)
                };
                Ok(Merged {
                    shared,
                    counts,
                    again,
                })
            },
            move |lp, merged| match merged {
                Ok(merged) if merged.again => self.again(lp),
                Ok(merged) => self.merged(lp, merged),
                Err(error) => self.failed(lp, error),
            },
        );
    }

    fn merged(mut self, lp: &mut Loop, merged: Merged) {
        if let Some(counts) = &merged.counts {
            for built in &mut self.report.domains {
                (built.users, built.groups) = counts.get(&built.domain).copied().unwrap_or_default();
            }
        }
        self.shared = merged.shared;
        self.check(lp, 0);
    }

    fn again(self, lp: &mut Loop) {
        let Building {
            config,
            secrets,
            slot,
            intervals,
            done,
            ..
        } = self;
        let unmirrored = slot
            .borrow_mut()
            .take()
            .map(|mut staging| staging.take_unmirrored())
            .unwrap_or_default();
        let checking = intervals.map(|intervals| Intervals {
            presence: 0,
            ..intervals
        });
        run(lp, &config, secrets, checking, unmirrored, done);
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
                Err(error) => self.failed(lp, error),
            },
        );
    }

    fn failed(self, lp: &mut Loop, error: Error) {
        let Building { slot, done, .. } = self;
        drop(slot.borrow_mut().take());
        done(lp, Err(error));
    }

    fn keep(self, lp: &mut Loop) {
        let Building {
            slot,
            read: kept,
            report,
            shared,
            done,
            ..
        } = self;
        let Some(staging) = slot.borrow_mut().take() else {
            return read::later(lp, done, Err(Error::Record("a build whose staging is in use")));
        };
        let domains: Vec<Naming> = kept.iter().map(|domain| naming(domain)).collect();
        let derived: Vec<(String, u64, u64, Vec<PassedOver>)> = report
            .domains
            .iter()
            .map(|built| {
                let of = shared
                    .iter()
                    .filter(|(domain, _)| *domain == built.domain)
                    .map(|(_, passed)| passed.clone())
                    .collect();
                let count = |count: usize| u64::try_from(count).unwrap_or(u64::MAX);
                (built.domain.clone(), count(built.users), count(built.groups), of)
            })
            .collect();
        let reading: Vec<(String, bool)> = kept
            .iter()
            .filter(|domain| domain.certificates)
            .map(|domain| (domain.name.clone(), matches!(domain.kind, Kind::Ipa(_))))
            .collect();
        lp.offload(
            move || {
                let mirror = staging.mirror();
                let mut states = Vec::with_capacity(derived.len());
                for (name, users, groups, shared) in derived {
                    let mut state = mirror.state(&name)?.unwrap_or_default();
                    state.users = users;
                    state.groups = groups;
                    state.shared = !shared.is_empty();
                    state.passed_over.extend(shared);
                    states.push((name, state));
                }
                let trusted: Vec<Trusted> = states
                    .iter()
                    .filter_map(|(name, state)| {
                        let (_, ipa) = reading.iter().find(|(reading, _)| reading == name)?;
                        Some(Trusted {
                            domain: name.clone(),
                            cas: state.cas.clone(),
                            rules: if *ipa { state.context.clone() } else { Vec::new() },
                        })
                    })
                    .collect();
                staging.commit(&domains, &trusted, &states)?;
                Ok(states
                    .into_iter()
                    .map(|(_, state)| state.passed_over)
                    .collect::<Vec<_>>())
            },
            move |lp, committed| {
                let kept = match committed {
                    Ok(Ok(passed_over)) => {
                        let mut report = report;
                        for (built, passed_over) in report.domains.iter_mut().zip(passed_over) {
                            built.passed_over = passed_over;
                        }
                        Ok(Report {
                            derived: true,
                            ..report
                        })
                    }
                    Ok(Err(error)) => Err(error),
                    Err(join) => Err(read::joined(join, "the commit of a build")),
                };
                done(lp, kept);
            },
        );
    }
}

fn unknown_trusts(config: &Config) -> Vec<String> {
    let joined = config
        .domains
        .iter()
        .find(|domain| matches!(&domain.kind, Kind::Ad(ad) if ad.trusted_domains));
    if joined.is_none_or(|joined| joined.enumerate) {
        return Vec::new();
    }
    let configured = |netbios: &str| {
        config.domains.iter().any(
            |domain| matches!(&domain.kind, Kind::Ad(ad) if ad.netbios_name.eq_ignore_ascii_case(netbios)),
        )
    };
    config
        .trusted
        .iter()
        .filter(|trusted| !configured(&trusted.netbios_name))
        .map(|trusted| trusted.netbios_name.clone())
        .collect()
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
            .getpwnam(&asked(domain, user))
            .map_err(|err| differ(format!("an answer: the daemon failed with {err}")))?
            .ok_or_else(|| differ("presence: known vs unknown".to_owned()))?;
        let theirs = Answer {
            name: answer.name,
            uid: answer.uid,
            gid: answer.gid,
            gecos: answer.gecos,
            home: answer.dir,
            shell: answer.shell,
        };
        if let Some(difference) = difference(domain, user, &theirs) {
            return Err(differ(difference));
        }
    }
    Ok(())
}

#[derive(Clone)]
struct Answer {
    name: String,
    uid: u32,
    gid: u32,
    gecos: String,
    home: String,
    shell: String,
}

fn asked(domain: &Domain, user: &User) -> String {
    let account = user
        .principal
        .as_deref()
        .and_then(|principal| principal.rsplit_once('@'));
    match (&domain.kind, account) {
        (Kind::Ad(ad), Some((account, _))) => format!("{}\\{account}", ad.netbios_name),
        _ => user.name.clone(),
    }
}

fn difference(domain: &Domain, ours: &User, theirs: &Answer) -> Option<String> {
    let ad = matches!(domain.kind, Kind::Ad(_));
    [
        ("name", ours.name.clone(), theirs.name.clone(), true, ad),
        ("uid", ours.uid.to_string(), theirs.uid.to_string(), true, false),
        ("gid", ours.gid.to_string(), theirs.gid.to_string(), !ad, false),
        ("gecos", ours.gecos.clone(), theirs.gecos.clone(), !ad, false),
        ("home", ours.home.clone(), theirs.home.clone(), true, ad),
        ("shell", ours.shell.clone(), theirs.shell.clone(), true, false),
    ]
    .into_iter()
    .find(|(_, ours, theirs, compared, lowered)| {
        *compared && ours != theirs && !(*lowered && lowered_from(ours, theirs))
    })
    .map(|(field, ours, theirs, _, _)| format!("{field}: {ours:?} vs {theirs:?}"))
}

#[cfg(test)]
mod tests {
    use super::{Answer, asked, difference};
    use crate::config::Config;
    use crate::model::{Identity, User};

    /// The doc of `build`: in an Active Directory domain the check compares a user's name, uid, home and
    /// shell, and in a domain of another kind every field. An Active Directory name or home matches where the
    /// cache's holds the small letter of a capital beyond ASCII that winbindd's keeps, and winbindd is asked
    /// about an Active Directory user by the account name of its principal.
    #[test]
    fn what_the_check_compares() {
        let config = Config::parse(
            "[cache]\npath = /c\n\
             [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 100000-199999\n\
             [domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n",
        )
        .unwrap();
        let ours = User {
            domain: "ad.example".to_owned(),
            name: "AD\\alice".to_owned(),
            uid: 101_104,
            gid: 100_513,
            gecos: String::new(),
            home: "/var/empty".to_owned(),
            shell: "/bin/sh".to_owned(),
            display_name: Some("Alice Liddell".to_owned()),
            principal: None,
            identity: Identity::Ldap { entry_uuid: None },
        };
        let logged_on = Answer {
            name: "AD\\alice".to_owned(),
            uid: 101_104,
            gid: 101_200,
            gecos: "Alice Liddell".to_owned(),
            home: "/var/empty".to_owned(),
            shell: "/bin/sh".to_owned(),
        };
        let (ad, ldap) = (&config.domains[0], &config.domains[1]);
        assert_eq!(difference(ad, &ours, &logged_on), None);
        assert_eq!(
            difference(ldap, &ours, &logged_on).as_deref(),
            Some("gid: \"100513\" vs \"101200\"")
        );
        let gecos = Answer {
            gid: 100_513,
            ..logged_on.clone()
        };
        assert_eq!(
            difference(ldap, &ours, &gecos).as_deref(),
            Some("gecos: \"\" vs \"Alice Liddell\"")
        );
        let moved = Answer {
            home: "/home/alice".to_owned(),
            ..logged_on
        };
        assert_eq!(
            difference(ad, &ours, &moved).as_deref(),
            Some("home: \"/var/empty\" vs \"/home/alice\"")
        );

        let stefan = User {
            name: "AD\\ștefan".to_owned(),
            home: "/home/AD/ștefan".to_owned(),
            principal: Some("Ștefan@AD.EXAMPLE".to_owned()),
            ..ours.clone()
        };
        assert_eq!(
            (asked(ad, &stefan), asked(ldap, &stefan), asked(ad, &ours)),
            (
                "AD\\Ștefan".to_owned(),
                "AD\\ștefan".to_owned(),
                "AD\\alice".to_owned()
            )
        );
        let capital = Answer {
            name: "AD\\Ștefan".to_owned(),
            home: "/home/AD/Ștefan".to_owned(),
            ..moved.clone()
        };
        assert_eq!(difference(ad, &stefan, &capital), None);
        assert_eq!(
            difference(ldap, &stefan, &capital).as_deref(),
            Some("name: \"AD\\\\ștefan\" vs \"AD\\\\Ștefan\"")
        );
        let shouted = |ours: &User, name: &str| {
            let theirs = Answer {
                name: name.to_owned(),
                ..capital.clone()
            };
            difference(ad, ours, &theirs)
        };
        let unlowered = User {
            name: "AD\\Ștefan".to_owned(),
            ..stefan.clone()
        };
        assert_eq!(
            shouted(&unlowered, "AD\\ștefan").as_deref(),
            Some("name: \"AD\\\\Ștefan\" vs \"AD\\\\ștefan\"")
        );
        assert_eq!(
            shouted(&stefan, "AD\\Stefan").as_deref(),
            Some("name: \"AD\\\\ștefan\" vs \"AD\\\\Stefan\"")
        );
        assert_eq!(
            shouted(&ours, "AD\\ALICE").as_deref(),
            Some("name: \"AD\\\\alice\" vs \"AD\\\\ALICE\"")
        );
    }
}
