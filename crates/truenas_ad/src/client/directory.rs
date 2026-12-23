// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;

use truenas_ldap::client::{Entry, Ldap, Loop, Query};
use truenas_ldap::{ResultCode, Scope};

use crate::Sid;
use crate::directory::{Account, ForestMember, Group, Trust, required, token_groups};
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
        let ldap = self.ldap;
        self.read(
            lp,
            dn,
            &[schema::TOKEN_GROUPS.name()],
            move |lp, entry| match entry {
                Ok(Some(entry)) if entry.range(schema::TOKEN_GROUPS.name()).is_some() => {
                    ldap.rest_of_values(lp, entry, schema::TOKEN_GROUPS.name(), &[], move |lp, values| {
                        done(
                            lp,
                            values.map_err(Error::from).and_then(token_group_sids).map(Some),
                        );
                    });
                }
                entry => done(
                    lp,
                    entry.and_then(|entry| entry.map(|entry| token_groups(&entry)).transpose()),
                ),
            },
        );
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

/// The SIDs of the values of `tokenGroups`, of which there is at least the primary group's, so that none is
/// [`Error::Missing`].
fn token_group_sids(values: Vec<Vec<u8>>) -> Result<Vec<Sid>> {
    if values.is_empty() {
        return Err(Error::Missing(schema::TOKEN_GROUPS.name()));
    }
    values
        .iter()
        .map(|value| Sid::from_bytes(value).map_err(Error::from))
        .collect()
}
