// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(unsafe_code, non_camel_case_types)]

use std::ffi::c_char;
use std::ptr;

use truenas_dsd_client::{Domain, Group, User};

/// A domain whose users and groups the daemon answers for.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_domain {
    /// The DNS name.
    pub name: *const c_char,
}

/// The domains.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_domains {
    /// An array of `count` domains.
    pub entries: *const dsd_domain,
    /// How many domains there are.
    pub count: usize,
}

/// A user.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_user {
    /// The DNS name of the user's domain.
    pub domain: *const c_char,
    /// The name, as the domain's daemon writes it.
    pub name: *const c_char,
    /// The uid.
    pub uid: u32,
    /// The gid of the primary group.
    pub gid: u32,
    /// The GECOS field.
    pub gecos: *const c_char,
    /// The home directory.
    pub home: *const c_char,
    /// The login shell.
    pub shell: *const c_char,
    /// The name for display, or NULL where the directory gives none.
    pub display_name: *const c_char,
    /// The principal in which the KDC issues the user's tickets, or NULL where there is none.
    pub principal: *const c_char,
    /// The SID, such as "S-1-5-21-1-2-3-1104", or NULL where the directory gives none.
    pub sid: *const c_char,
    /// The UUID, an `objectGUID`, `ipaUniqueID` or `entryUUID`, or NULL where the directory gives none.
    pub uuid: *const c_char,
}

/// Users in the order of their names.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_users {
    /// An array of `count` users.
    pub entries: *const dsd_user,
    /// How many users there are.
    pub count: usize,
    /// The `after` with which `dsd_users_page` gives the next page, or NULL where no user follows.
    pub next: *const c_char,
}

/// A group.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_group {
    /// The DNS name of the group's domain.
    pub domain: *const c_char,
    /// The name, as the domain's daemon writes it.
    pub name: *const c_char,
    /// The gid.
    pub gid: u32,
    /// The SID, such as "S-1-5-21-1-2-3-513", or NULL where the directory gives none.
    pub sid: *const c_char,
    /// The UUID, an `objectGUID`, `ipaUniqueID` or `entryUUID`, or NULL where the directory gives none.
    pub uuid: *const c_char,
    /// An array of the names of the `member_count` users that are members, sorted.
    pub members: *const *const c_char,
    /// How many members there are.
    pub member_count: usize,
}

/// Groups in the order of their names.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_groups {
    /// An array of `count` groups.
    pub entries: *const dsd_group,
    /// How many groups there are.
    pub count: usize,
    /// The `after` with which `dsd_groups_page` gives the next page, or NULL where no group follows.
    pub next: *const c_char,
}

/// The gids of a user's groups.
#[repr(C)]
#[derive(Debug)]
pub struct dsd_gids {
    /// An array of `count` gids. The first is the gid of the user's primary group. The gids of the other
    /// groups that list the user among their members follow it in rising order.
    pub entries: *const u32,
    /// How many gids there are.
    pub count: usize,
}

pub(crate) trait Answer {
    type Entry;
}

impl Answer for dsd_domains {
    type Entry = dsd_domain;
}

impl Answer for dsd_users {
    type Entry = dsd_user;
}

impl Answer for dsd_groups {
    type Entry = dsd_group;
}

impl Answer for dsd_gids {
    type Entry = u32;
}

#[repr(C)]
struct Owned<A: Answer> {
    answer: A,
    _entries: Vec<A::Entry>,
    _members: Vec<*const c_char>,
    _texts: Texts,
}

fn give<A: Answer>(answer: A, entries: Vec<A::Entry>, members: Vec<*const c_char>, texts: Texts) -> *mut A {
    let owned = Owned {
        answer,
        _entries: entries,
        _members: members,
        _texts: texts,
    };
    Box::into_raw(Box::new(owned)).cast()
}

pub(crate) unsafe fn free<A: Answer>(answer: *mut A) {
    if !answer.is_null() {
        // SAFETY: the caller passes what `give` gave, and passes it once. It is the start of a box of
        // `Owned<A>`, where `repr(C)` puts the answer.
        drop(unsafe { Box::from_raw(answer.cast::<Owned<A>>()) });
    }
}

struct Texts(Vec<u8>);

impl Texts {
    fn with_room_for<'a>(texts: impl Iterator<Item = Option<&'a str>>) -> Texts {
        Texts(Vec::with_capacity(
            texts.flatten().map(|text| text.len() + 1).sum(),
        ))
    }

    fn put(&mut self, text: Option<&str>) -> *const c_char {
        let Some(text) = text else { return ptr::null() };
        let start = self.0.len();
        assert!(
            text.len() < self.0.capacity() - start,
            "no room is left for a text"
        );
        self.0.extend_from_slice(text.as_bytes());
        self.0.push(0);
        self.0[start..].as_ptr().cast()
    }
}

pub(crate) fn domains(domains: &[Domain<'_>]) -> *mut dsd_domains {
    let mut texts = Texts::with_room_for(domains.iter().map(|domain| Some(domain.name)));
    let entries: Vec<_> = domains
        .iter()
        .map(|domain| dsd_domain {
            name: texts.put(Some(domain.name)),
        })
        .collect();
    let answer = dsd_domains {
        entries: entries.as_ptr(),
        count: entries.len(),
    };
    give(answer, entries, Vec::new(), texts)
}

fn texts_of_user<'a>(user: &User<'a>) -> [Option<&'a str>; 9] {
    [
        Some(user.domain),
        Some(user.name),
        Some(user.gecos),
        Some(user.home),
        Some(user.shell),
        user.display_name,
        user.principal,
        user.sid,
        user.uuid,
    ]
}

pub(crate) fn users(users: &[User<'_>], next: Option<&str>) -> *mut dsd_users {
    let mut texts = Texts::with_room_for(users.iter().flat_map(texts_of_user).chain([next]));
    let entries: Vec<_> = users
        .iter()
        .map(|user| {
            let [
                domain,
                name,
                gecos,
                home,
                shell,
                display_name,
                principal,
                sid,
                uuid,
            ] = texts_of_user(user).map(|text| texts.put(text));
            dsd_user {
                domain,
                name,
                uid: user.uid,
                gid: user.gid,
                gecos,
                home,
                shell,
                display_name,
                principal,
                sid,
                uuid,
            }
        })
        .collect();
    let answer = dsd_users {
        entries: entries.as_ptr(),
        count: entries.len(),
        next: texts.put(next),
    };
    give(answer, entries, Vec::new(), texts)
}

fn texts_of_group<'a>(group: &Group<'a>) -> [Option<&'a str>; 4] {
    [Some(group.domain), Some(group.name), group.sid, group.uuid]
}

pub(crate) fn groups(groups: &[Group<'_>], next: Option<&str>) -> *mut dsd_groups {
    let names = groups.iter().flat_map(|group| &group.members).copied().map(Some);
    let own = groups.iter().flat_map(texts_of_group);
    let mut texts = Texts::with_room_for(own.chain(names.clone()).chain([next]));
    let members: Vec<_> = names.map(|name| texts.put(name)).collect();
    let mut rest = &members[..];
    let entries: Vec<_> = groups
        .iter()
        .map(|group| {
            let [domain, name, sid, uuid] = texts_of_group(group).map(|text| texts.put(text));
            let (members, others) = rest.split_at(group.members.len());
            rest = others;
            dsd_group {
                domain,
                name,
                gid: group.gid,
                sid,
                uuid,
                members: members.as_ptr(),
                member_count: members.len(),
            }
        })
        .collect();
    let answer = dsd_groups {
        entries: entries.as_ptr(),
        count: entries.len(),
        next: texts.put(next),
    };
    give(answer, entries, members, texts)
}

pub(crate) fn gids(entries: Vec<u32>) -> *mut dsd_gids {
    let answer = dsd_gids {
        entries: entries.as_ptr(),
        count: entries.len(),
    };
    give(answer, entries, Vec::new(), Texts(Vec::new()))
}
