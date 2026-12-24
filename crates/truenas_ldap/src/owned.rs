// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::{Control, Scope};

/// A search's base, scope and filter, and what it asks for.
#[derive(Clone, Copy, Debug)]
pub struct Query<'a> {
    /// The DN that the search starts from.
    pub base: &'a str,
    /// How far below the base the search goes.
    pub scope: Scope,
    /// The filter in the string form of RFC 4515.
    pub filter: &'a str,
    /// The attributes to return, or every user attribute where none are named.
    pub attributes: &'a [&'a str],
    /// The controls to send with the search.
    pub controls: &'a [Control<'a>],
    /// The most entries that the server is to return, or no limit for 0.
    pub size_limit: u32,
}

impl<'a> Query<'a> {
    /// A search of `base` under `scope` for `filter` that returns every user attribute.
    pub fn new(base: &'a str, scope: Scope, filter: &'a str) -> Query<'a> {
        Query {
            base,
            scope,
            filter,
            attributes: &[],
            controls: &[],
            size_limit: 0,
        }
    }
}

/// What a search returned.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The entries, in the order that the server sent them.
    pub entries: Vec<Entry>,
    /// The URIs of each continuation reference, RFC 4511 §4.5.3, in the order that the server sent them.
    /// Each names servers that hold more of what the search asked for, which the client does not follow.
    pub references: Vec<Vec<String>>,
    /// The controls of the search's done.
    pub controls: Vec<Control<'static>>,
}

/// An entry that a search returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The entry's DN.
    pub dn: String,
    /// The attributes that the server returned.
    pub attributes: Vec<Attribute>,
}

impl Entry {
    /// The attribute whose description is `name`, without regard to case.
    pub fn get(&self, name: &str) -> Option<&Attribute> {
        self.attributes
            .iter()
            .find(|attribute| attribute.name.eq_ignore_ascii_case(name))
    }

    /// The first value of the attribute `name`, where it is UTF-8.
    pub fn first(&self, name: &str) -> Option<&str> {
        std::str::from_utf8(self.get(name)?.values.first()?).ok()
    }
}

/// An attribute and its values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// The attribute's description, which is its name and any options.
    pub name: String,
    /// The values in the order that the server gave them.
    pub values: Vec<Vec<u8>>,
}

/// One change of a modify (RFC 4511 §4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Modification {
    /// Add the values, and the attribute where the entry lacks it.
    Add(Attribute),
    /// Delete the values, or the whole attribute where none are given.
    Delete(Attribute),
    /// Replace every value of the attribute with these, or delete the attribute where none are given.
    Replace(Attribute),
}

/// The response of an extended operation that succeeded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extended {
    /// The response's name, where the server sent one.
    pub oid: Option<String>,
    /// The response's value, where the server sent one.
    pub value: Option<Vec<u8>>,
    /// The controls of the response.
    pub controls: Vec<Control<'static>>,
}
