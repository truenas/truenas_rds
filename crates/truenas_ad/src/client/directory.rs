// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;

use truenas_ldap::client::{Entry, Ldap, Loop, Query, Stream, Streamed};
use truenas_ldap::syntax::{AttributeType, GeneralizedTime};
use truenas_ldap::{ResultCode, Scope};

use crate::Sid;
use crate::directory::{
    Account, DirSync, ForestMember, Group, Trust, current_time, dirsync, notification, required,
};
use crate::error::{Error, Result};
use crate::schema;

const NO_ATTRIBUTES: &str = "1.1";

const ANY_ENTRY: &str = "(objectClass=*)";

/// A domain's directory, read and changed through one connection on a loop that is bound as whoever reads or
/// changes it. Each operation runs its callback once it ends, as the connection's operations do.
#[derive(Clone, Debug)]
pub struct Directory {
    ldap: Ldap,
    base: Rc<str>,
}

impl Directory {
    /// Read the domain whose naming context is `base` through `ldap`.
    pub fn new(ldap: Ldap, base: &str) -> Directory {
        Directory {
            ldap,
            base: Rc::from(base),
        }
    }

    /// The connection, for what this type does not read.
    pub fn ldap(&self) -> Ldap {
        self.ldap
    }

    /// The domain's naming context.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Run `done` with the domain's SID, the `objectSid` of its naming context.
    pub fn domain_sid(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<Sid>) + 'static) {
        self.read(lp, &self.base, &[schema::OBJECT_SID.name()], move |lp, entry| {
            let sid = entry.and_then(|entry| {
                let entry = entry.ok_or(Error::Malformed("the domain's own entry is missing"))?;
                required(&entry, schema::OBJECT_SID)
            });
            done(lp, sid);
        });
    }

    /// Run `done` with the account named `name`, a user's name or a computer's with its `$`. Its lockout and
    /// the expiry of its password are worked out by the DC as it answers. An attribute that its state rests
    /// on and that the DC does not give is [`Error::Missing`], as when the reader may not read it.
    pub fn account(
        &self,
        lp: &mut Loop,
        name: &str,
        done: impl FnOnce(&mut Loop, Result<Option<Account>>) + 'static,
    ) {
        let directory = self.clone();
        self.find(lp, &Account::filter(name), move |lp, dn| match dn {
            Ok(Some(dn)) => directory.read(lp, &dn, Account::ATTRIBUTES, move |lp, entry| {
                done(
                    lp,
                    entry.and_then(|entry| entry.map(Account::from_entry).transpose()),
                );
            }),
            Ok(None) => done(lp, Ok(None)),
            Err(error) => done(lp, Err(error)),
        });
    }

    /// Run `done` with the group named `name`.
    pub fn group(
        &self,
        lp: &mut Loop,
        name: &str,
        done: impl FnOnce(&mut Loop, Result<Option<Group>>) + 'static,
    ) {
        let directory = self.clone();
        self.find(lp, &Group::filter(name), move |lp, dn| match dn {
            Ok(Some(dn)) => directory.read(lp, &dn, Group::ATTRIBUTES, move |lp, entry| {
                done(
                    lp,
                    entry.and_then(|entry| entry.map(Group::from_entry).transpose()),
                );
            }),
            Ok(None) => done(lp, Ok(None)),
            Err(error) => done(lp, Err(error)),
        });
    }

    /// Run `done` with the SIDs of the groups that the object `dn` is in, directly or through other groups,
    /// its primary group among them, or with `None` where there is no such object. This is `tokenGroups` of
    /// [MS-ADTS] 3.1.1.4.5.19, which the DC works out and gives only to a search of the object itself. A DC
    /// that no global catalog answers gives none, which is [`Error::Missing`]. A DC gives the SIDs in ranges
    /// of MaxValRange values unless its dSHeuristics say otherwise, [MS-ADTS] 6.1.1.2.4.1.2, and the ranges
    /// after the first are read as [MS-ADTS] 3.1.1.3.1.3.3 has it.
    pub fn token_groups(
        &self,
        lp: &mut Loop,
        dn: &str,
        done: impl FnOnce(&mut Loop, Result<Option<Vec<Sid>>>) + 'static,
    ) {
        self.token_sids(lp, dn, schema::TOKEN_GROUPS.name(), done);
    }

    /// Run `done` with the SIDs of `tokenGroupsNoGCAcceptable` of the object `dn`, [MS-ADTS] 3.1.1.4.5.19, or
    /// with `None` where there is no such object. They are the SIDs of [`Directory::token_groups`], but a DC
    /// gives them where no global catalog answers it, and then the groups of other domains may be missing.
    /// Ranges are read as [`Directory::token_groups`] reads them.
    pub fn token_groups_without_gc(
        &self,
        lp: &mut Loop,
        dn: &str,
        done: impl FnOnce(&mut Loop, Result<Option<Vec<Sid>>>) + 'static,
    ) {
        self.token_sids(lp, dn, schema::TOKEN_GROUPS_NO_GC_ACCEPTABLE.name(), done);
    }

    fn token_sids(
        &self,
        lp: &mut Loop,
        dn: &str,
        attribute: &'static str,
        done: impl FnOnce(&mut Loop, Result<Option<Vec<Sid>>>) + 'static,
    ) {
        let ldap = self.ldap;
        self.read(lp, dn, &[attribute], move |lp, entry| match entry {
            Ok(Some(entry)) if entry.range(attribute).is_some() => {
                ldap.rest_of_values(lp, entry, attribute, &[], move |lp, values| {
                    done(
                        lp,
                        values
                            .map_err(Error::from)
                            .and_then(|values| token_group_sids(attribute, &values))
                            .map(Some),
                    );
                });
            }
            Ok(Some(entry)) => {
                let values = entry
                    .get(attribute)
                    .map_or(&[][..], |found| found.values.as_slice());
                done(lp, token_group_sids(attribute, values).map(Some));
            }
            Ok(None) => done(lp, Ok(None)),
            Err(error) => done(lp, Err(error)),
        });
    }

    /// Run `done` with the domains of this forest, the `crossRef` objects of their naming contexts under the
    /// `CN=Partitions` of the configuration naming context that the root DSE names.
    pub fn forest_members(
        &self,
        lp: &mut Loop,
        done: impl FnOnce(&mut Loop, Result<Vec<ForestMember>>) + 'static,
    ) {
        const CONFIGURATION: &str = "configurationNamingContext";
        let root = Query {
            attributes: &[CONFIGURATION],
            ..Query::new("", Scope::Base, "(objectClass=*)")
        };
        let ldap = self.ldap;
        ldap.search(lp, &root, move |lp, found| {
            let configuration = found.map_err(Error::from).and_then(|found| {
                found
                    .entries
                    .first()
                    .and_then(|entry| entry.get(CONFIGURATION))
                    .and_then(|attribute| attribute.values.first())
                    .and_then(|value| String::from_utf8(value.clone()).ok())
                    .ok_or(Error::Missing(CONFIGURATION))
            });
            let configuration = match configuration {
                Ok(configuration) => configuration,
                Err(error) => return done(lp, Err(error)),
            };
            let container = ForestMember::container(&configuration);
            let query = Query {
                attributes: ForestMember::ATTRIBUTES,
                ..Query::new(&container, Scope::OneLevel, ForestMember::FILTER)
            };
            ldap.search(lp, &query, move |lp, found| {
                let members = found
                    .map_err(Error::from)
                    .and_then(|found| found.entries.iter().map(ForestMember::from_entry).collect());
                done(lp, members);
            });
        });
    }

    /// Run `done` with the naming context of the forest's root domain, `rootDomainNamingContext` of the root
    /// DSE, [MS-ADTS] 3.1.1.3.2.16. The trusts of the forest with other forests are held there, 6.1.6.9.3.
    pub fn forest_root(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<String>) + 'static) {
        const ROOT: &str = "rootDomainNamingContext";
        self.read(lp, "", &[ROOT], move |lp, entry| {
            let root = entry.and_then(|entry| {
                entry
                    .as_ref()
                    .and_then(|entry| entry.get(ROOT))
                    .and_then(|attribute| attribute.values.first())
                    .and_then(|value| String::from_utf8(value.clone()).ok())
                    .ok_or(Error::Missing(ROOT))
            });
            done(lp, root);
        });
    }

    /// Run `done` with the domain's trusts, the `trustedDomain` objects under its `CN=System`.
    pub fn trusts(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<Vec<Trust>>) + 'static) {
        let container = Trust::container(&self.base);
        let query = Query {
            attributes: Trust::ATTRIBUTES,
            ..Query::new(&container, Scope::OneLevel, Trust::FILTER)
        };
        self.ldap.search(lp, &query, move |lp, found| {
            let trusts = found
                .map_err(Error::from)
                .and_then(|found| found.entries.iter().map(Trust::from_entry).collect());
            done(lp, trusts);
        });
    }

    fn find(
        &self,
        lp: &mut Loop,
        filter: &str,
        done: impl FnOnce(&mut Loop, Result<Option<String>>) + 'static,
    ) {
        let query = Query {
            attributes: &[NO_ATTRIBUTES],
            ..Query::new(&self.base, Scope::Subtree, filter)
        };
        self.ldap.search(lp, &query, move |lp, found| {
            let dn = found
                .map_err(Error::from)
                .and_then(|found| match found.entries.as_slice() {
                    [] => Ok(None),
                    [entry] => Ok(Some(entry.dn.clone())),
                    _ => Err(Error::Malformed("a name that more than one entry has")),
                });
            done(lp, dn);
        });
    }

    /// Run `done` with a page of the changes since `cookie` to the objects of the domain's naming context
    /// that `filter` finds, read with the DirSync control of [MS-ADTS] 3.1.1.3.4.1.3 under `flags`, and with
    /// what the page's response control said. An empty cookie reads every object. Each entry holds the
    /// attributes of `attributes` that changed, and `objectGUID` and `instanceType` always. A page is of 1
    /// MiB at most, the least MaxBytes that a DC takes, and one whose [`DirSync::more`] is set is followed by
    /// asking again with its cookie.
    pub fn dirsync(
        &self,
        lp: &mut Loop,
        filter: &str,
        attributes: &[&str],
        flags: u32,
        cookie: &[u8],
        done: impl FnOnce(&mut Loop, Result<(Vec<Entry>, DirSync)>) + 'static,
    ) {
        const MAX_BYTES: u32 = 0x10_0000;
        let controls = [dirsync(flags, MAX_BYTES, cookie)];
        let query = Query {
            attributes,
            controls: &controls,
            ..Query::new(&self.base, Scope::Subtree, filter)
        };
        self.ldap.search(lp, &query, move |lp, found| {
            let page = found
                .map_err(Error::from)
                .and_then(|found| Ok((DirSync::from_controls(&found.controls)?, found.entries)));
            done(lp, page.map(|(dirsync, entries)| (entries, dirsync)));
        });
    }

    /// Run `changed` with each object under `base` within `scope` that changes, as the DC sends it under the
    /// change notification control of [MS-ADTS] 3.1.1.3.4.1.9, until [`Stream::abandon`] stops the search
    /// that this gives, or `done` runs with why it ended. The filter is `(objectClass=*)`, the only one that
    /// a DC takes. Each entry holds `attributes` as they now are, which need not be those that changed. It
    /// gives `None` where the search could not start, and `done` then runs with the error.
    pub fn watch(
        &self,
        lp: &mut Loop,
        base: &str,
        scope: Scope,
        attributes: &[&str],
        mut changed: impl FnMut(&mut Loop, Entry) + 'static,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) -> Option<Stream> {
        let controls = [notification()];
        let query = Query {
            attributes,
            controls: &controls,
            ..Query::new(base, scope, ANY_ENTRY)
        };
        self.ldap.search_each(
            lp,
            &query,
            move |lp, streamed| {
                if let Streamed::Entry { entry, .. } = streamed {
                    changed(lp, entry);
                }
            },
            move |lp, ended| done(lp, ended.map(|_| ()).map_err(Error::from)),
        )
    }

    /// Run `done` with the DC's clock less this host's, in whole seconds, from the `currentTime` of its
    /// root DSE, [MS-ADTS] 3.1.1.3.2.2. A positive offset is a DC ahead of this host.
    pub fn clock_offset(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<i64>) + 'static) {
        const CURRENT_TIME: AttributeType<GeneralizedTime> = AttributeType::new("currentTime");
        self.read(lp, "", &[CURRENT_TIME.name()], move |lp, entry| {
            let dc = entry.and_then(|entry| {
                let entry = entry.ok_or(Error::Missing(CURRENT_TIME.name()))?;
                current_time(&required(&entry, CURRENT_TIME)?)
            });
            let here = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(i64::MAX));
            done(lp, dc.map(|dc| dc - here));
        });
    }

    pub(crate) fn read(
        &self,
        lp: &mut Loop,
        dn: &str,
        attributes: &[&str],
        done: impl FnOnce(&mut Loop, Result<Option<Entry>>) + 'static,
    ) {
        let query = Query {
            attributes,
            ..Query::new(dn, Scope::Base, ANY_ENTRY)
        };
        self.ldap.search(lp, &query, move |lp, found| {
            let entry = match found {
                Ok(mut found) => Ok(found.entries.pop()),
                Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => Ok(None),
                Err(err) => Err(err.into()),
            };
            done(lp, entry);
        });
    }
}

fn token_group_sids(attribute: &'static str, values: &[Vec<u8>]) -> Result<Vec<Sid>> {
    if values.is_empty() {
        return Err(Error::Missing(attribute));
    }
    values
        .iter()
        .map(|value| Sid::from_bytes(value).map_err(Error::from))
        .collect()
}
