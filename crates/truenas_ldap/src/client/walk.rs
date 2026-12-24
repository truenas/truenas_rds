// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use super::ldap::{Callback, later};
use super::range::{Parts, Taken, parse};
use super::{Attribute, Entry, Found, Ldap, Loop, Query};
use crate::error::{Error, Result};
use crate::extended::PagedResults;
use crate::{Control, Scope};
use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

const ANY_ENTRY: &str = "(objectClass=*)";

struct Held {
    base: String,
    scope: Scope,
    filter: String,
    attributes: Vec<String>,
    controls: Vec<Control<'static>>,
    size_limit: u32,
}

impl Held {
    fn new(query: &Query<'_>) -> Held {
        Held {
            base: query.base.to_owned(),
            scope: query.scope,
            filter: query.filter.to_owned(),
            attributes: query.attributes.iter().map(|name| (*name).to_owned()).collect(),
            controls: query.controls.iter().cloned().map(Control::into_owned).collect(),
            size_limit: query.size_limit,
        }
    }

    fn with<T>(&self, with: impl FnOnce(&Query<'_>) -> T) -> T {
        let attributes: Vec<&str> = self.attributes.iter().map(String::as_str).collect();
        with(&Query {
            base: &self.base,
            scope: self.scope,
            filter: &self.filter,
            attributes: &attributes,
            controls: &[],
            size_limit: self.size_limit,
        })
    }
}

impl Ldap {
    /// Search `query` `size` entries at a time with the paged results control of RFC 2696, and run `page`
    /// with what each page found, its entries and its continuation references, in turn and the rest of the
    /// walk. The walk asks for no further page until `page` hands the rest back through [`Next::more`] or
    /// [`Next::stop`], which it may do in a later pass of the loop, so no more than one page is held at a
    /// time. `done` runs once the walk ends, with the error that ended it where one did, and a walk whose
    /// [`Next`] is dropped ends with `done` never run. Neither `page` nor `done` runs inside [`Next::more`]
    /// or [`Next::stop`], so a caller may hold a borrow across either call.
    ///
    /// The control is critical, so a server without it refuses the search. A search whose size limit is
    /// above 0 and no more than `size` may come back without the control, since RFC 2696 §3 has a server
    /// ignore it then, and what comes back is the walk's one page. [`Next::stop`] ends the walk early by
    /// asking for a page of no entries, which releases the server's place (RFC 2696 §3). A page of no entries
    /// that hands back the cookie it was asked with ends the walk with an error, because the walk would not
    /// move on. A last page that holds neither entries nor references is not given to `page`.
    pub fn pages(
        self,
        lp: &mut Loop,
        query: &Query<'_>,
        size: u32,
        page: impl FnMut(&mut Loop, Found, Next) + 'static,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let done: Callback<()> = Box::new(done);
        if size == 0 {
            return later(lp, done, Err(Error::Refused("a page of no entries")));
        }
        let size = i32::try_from(size).unwrap_or(i32::MAX);
        let walk = Paging {
            ldap: self,
            query: Rc::new(Held::new(query)),
            size,
            cookie: Vec::new(),
            page: Rc::new(RefCell::new(page)),
            done,
        };
        walk.ask(lp, size);
    }

    /// Run `done` with every value of the attribute `attribute` of the entry `dn`.
    ///
    /// The attribute is asked for without a range, so a server that does not give ranges gives it whole.
    /// Where the server gives a part, as [MS-ADTS] 3.1.1.3.1.3.3 has it, the rest is asked for from the value
    /// after it until the part that holds the last. An attribute that the entry does not have has no values.
    /// A part that does not follow the last, a part whose values do not fill its range and a server that
    /// stops giving parts are [`Error::Malformed`], so a read never ends with values left out.
    pub fn values(
        self,
        lp: &mut Loop,
        dn: &str,
        attribute: &str,
        done: impl FnOnce(&mut Loop, Result<Vec<Vec<u8>>>) + 'static,
    ) {
        self.read_parts(lp, dn, attribute, None, Box::new(done));
    }

    /// Run `done` with every value of the attribute `attribute` of the entry `dn`, asked for `step` values at
    /// a time from the first.
    ///
    /// The server may give fewer values than asked for, and the next part is asked for from the value after
    /// the last that it gave. A server that does not give ranges gives nothing for a range, so this is for a
    /// server that does.
    pub fn values_in_steps(
        self,
        lp: &mut Loop,
        dn: &str,
        attribute: &str,
        step: u32,
        done: impl FnOnce(&mut Loop, Result<Vec<Vec<u8>>>) + 'static,
    ) {
        self.read_parts(lp, dn, attribute, Some(step), Box::new(done));
    }

    /// Run `done` with every value of the attribute `attribute` of `entry`, which a search returned with the
    /// attribute whole or with a part of it. The parts that the entry lacks are asked for from the value
    /// after the part that it holds, as [`values`](Self::values) asks for them. Each of those searches
    /// carries `controls`, which are to be the controls of the search that gave `entry`, so that every part
    /// is given in the form that the first was.
    pub fn rest_of_values(
        self,
        lp: &mut Loop,
        entry: Entry,
        attribute: &str,
        controls: &[Control<'_>],
        done: impl FnOnce(&mut Loop, Result<Vec<Vec<u8>>>) + 'static,
    ) {
        let done: Callback<Vec<Vec<u8>>> = Box::new(done);
        let mut parts = match Parts::new(attribute, None) {
            Ok(parts) => parts,
            Err(error) => return later(lp, done, Err(error)),
        };
        let dn = Rc::from(entry.dn.as_str());
        match parts.take(Some(entry)) {
            Ok(Taken::All(values)) => later(lp, done, Ok(values)),
            Ok(Taken::More) => Reading {
                ldap: self,
                dn,
                parts,
                controls: controls.iter().cloned().map(Control::into_owned).collect(),
                done,
            }
            .ask(lp),
            Err(error) => later(lp, done, Err(error)),
        }
    }

    pub(super) fn whole_attributes(
        self,
        lp: &mut Loop,
        mut entry: Entry,
        names: &'static [&'static str],
        done: Callback<Entry>,
    ) {
        let Some(at) = names.iter().position(|name| entry.range(name).is_some()) else {
            return done(lp, Ok(entry));
        };
        let (name, rest) = (names[at], &names[at + 1..]);
        let (given, kept): (Vec<Attribute>, Vec<Attribute>) = std::mem::take(&mut entry.attributes)
            .into_iter()
            .partition(|given| given.name.eq_ignore_ascii_case(name) || parse(&given.name, name).is_some());
        entry.attributes = kept;
        let part = Entry {
            dn: entry.dn.clone(),
            attributes: given,
        };
        self.rest_of_values(lp, part, name, &[], move |lp, values| match values {
            Ok(values) => {
                entry.attributes.push(Attribute {
                    name: name.to_owned(),
                    values,
                });
                self.whole_attributes(lp, entry, rest, done);
            }
            Err(error) => done(lp, Err(error)),
        });
    }

    fn read_parts(
        self,
        lp: &mut Loop,
        dn: &str,
        attribute: &str,
        step: Option<u32>,
        done: Callback<Vec<Vec<u8>>>,
    ) {
        match Parts::new(attribute, step) {
            Ok(parts) => Reading {
                ldap: self,
                dn: Rc::from(dn),
                parts,
                controls: Rc::from([]),
                done,
            }
            .ask(lp),
            Err(error) => later(lp, done, Err(error)),
        }
    }
}

type Page = Rc<RefCell<dyn FnMut(&mut Loop, Found, Next)>>;

/// The rest of a walk of [`Ldap::pages`], which the callback of a page hands back once it has dealt with the
/// page.
pub struct Next {
    walk: Paging,
    last: bool,
}

impl std::fmt::Debug for Next {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Next")
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

impl Next {
    /// Ask for the next page, or end the walk where the page was the last.
    pub fn more(self, lp: &mut Loop) {
        if self.last {
            return later(lp, self.walk.done, Ok(()));
        }
        let size = self.walk.size;
        self.walk.ask(lp, size);
    }

    /// End the walk. Where the page was not the last, the walk first asks for a page of no entries, which
    /// releases the server's place (RFC 2696 §3).
    pub fn stop(self, lp: &mut Loop) {
        if self.last {
            return later(lp, self.walk.done, Ok(()));
        }
        self.walk.ask(lp, 0);
    }
}

struct Paging {
    ldap: Ldap,
    query: Rc<Held>,
    size: i32,
    cookie: Vec<u8>,
    page: Page,
    done: Callback<()>,
}

impl Paging {
    fn ask(self, lp: &mut Loop, size: i32) {
        let paging = PagedResults {
            size,
            cookie: Cow::Owned(self.cookie.clone()),
        };
        let mut controls = self.query.controls.clone();
        controls.push(paging.control(true));
        let ldap = self.ldap;
        let query = Rc::clone(&self.query);
        query.with(|query| {
            ldap.search_with(
                lp,
                query,
                &controls,
                Box::new(move |lp, found| self.answered(lp, size, found)),
            );
        });
    }

    fn answered(mut self, lp: &mut Loop, asked: i32, found: Result<Found>) {
        if asked == 0 {
            return (self.done)(lp, Ok(()));
        }
        let found = match found {
            Ok(found) => found,
            Err(error) => return (self.done)(lp, Err(error)),
        };
        let cookie = match PagedResults::find(&found.controls) {
            Some(Ok(paging)) => paging.cookie.into_owned(),
            Some(Err(error)) => return (self.done)(lp, Err(error)),
            None if self.query.size_limit > 0 && i64::from(self.query.size_limit) <= i64::from(self.size) => {
                Vec::new()
            }
            None => {
                return (self.done)(
                    lp,
                    Err(Error::Malformed("a page without the paged results control")),
                );
            }
        };
        if found.entries.is_empty() && !cookie.is_empty() && cookie == self.cookie {
            return (self.done)(
                lp,
                Err(Error::Malformed(
                    "a page of no entries that hands back the cookie it was asked with",
                )),
            );
        }
        let last = cookie.is_empty();
        self.cookie = cookie;
        if found.entries.is_empty() && found.references.is_empty() && last {
            return (self.done)(lp, Ok(()));
        }
        let page = Rc::clone(&self.page);
        (page.borrow_mut())(lp, found, Next { walk: self, last });
    }
}

struct Reading {
    ldap: Ldap,
    dn: Rc<str>,
    parts: Parts,
    controls: Rc<[Control<'static>]>,
    done: Callback<Vec<Vec<u8>>>,
}

impl Reading {
    fn ask(self, lp: &mut Loop) {
        let asked = self.parts.asked();
        let attributes = [asked.as_str()];
        let dn = Rc::clone(&self.dn);
        let controls = Rc::clone(&self.controls);
        let query = Query {
            attributes: &attributes,
            ..Query::new(&dn, Scope::Base, ANY_ENTRY)
        };
        let ldap = self.ldap;
        ldap.search_with(
            lp,
            &query,
            &controls,
            Box::new(move |lp, found| self.answered(lp, found)),
        );
    }

    fn answered(mut self, lp: &mut Loop, found: Result<Found>) {
        let entry = match found {
            Ok(found) => found.entries.into_iter().next(),
            Err(error) => return (self.done)(lp, Err(error)),
        };
        match self.parts.take(entry) {
            Ok(Taken::All(values)) => (self.done)(lp, Ok(values)),
            Ok(Taken::More) => self.ask(lp),
            Err(error) => (self.done)(lp, Err(error)),
        }
    }
}
