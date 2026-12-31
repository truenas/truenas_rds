// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(unsafe_code, non_camel_case_types)]
#![allow(
    clippy::missing_safety_doc,
    reason = "the header says once what every function asks of its caller"
)]

use std::ffi::{CStr, CString, OsStr, c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::slice;
use std::time::Duration;

use libc::{EINVAL, EIO};
use truenas_dsd_client::{Client, Error, Key, Range, SOCKET};
use truenas_rds_common::cancel::uncancelled;

use crate::answer::{self, dsd_domains, dsd_gids, dsd_groups, dsd_users};

/// A client of the daemon.
#[derive(Debug)]
pub struct dsd_client {
    client: Client,
    error: CString,
}

enum Failure {
    Argument(&'static str),
    Client(Error),
    Panic,
}

impl From<Error> for Failure {
    fn from(err: Error) -> Failure {
        Failure::Client(err)
    }
}

impl Failure {
    fn errno(&self) -> c_int {
        match self {
            Failure::Argument(_) => EINVAL,
            Failure::Client(err) => err.errno(),
            Failure::Panic => EIO,
        }
    }

    fn reason(&self) -> CString {
        let reason = match self {
            Failure::Argument(why) => (*why).to_owned(),
            Failure::Client(err) => err.to_string(),
            Failure::Panic => "the library failed, and standard error has the reason".to_owned(),
        };
        CString::new(reason).unwrap_or_default()
    }
}

unsafe fn ask<A>(
    client: *mut dsd_client,
    found: *mut *mut A,
    call: impl FnOnce(&mut Client) -> Result<*mut A, Failure>,
) -> c_int {
    if !found.is_null() {
        // SAFETY: `found` is not NULL, so the caller passes a place for a pointer.
        unsafe { found.write(ptr::null_mut()) };
    }
    // SAFETY: the caller passes NULL or a client that `dsd_client_new` gave, that is not freed and that no
    // other call uses until this one ends.
    let Some(client) = (unsafe { client.as_mut() }) else {
        return EINVAL;
    };
    let failure = match found.is_null() {
        true => Failure::Argument("the place for the answer is NULL"),
        false => match uncancelled(|| catch_unwind(AssertUnwindSafe(|| call(&mut client.client)))) {
            Ok(Ok(answer)) => {
                // SAFETY: `found` is not NULL, so it is the place that was written to above.
                unsafe { found.write(answer) };
                return 0;
            }
            Ok(Err(failure)) => failure,
            Err(_) => Failure::Panic,
        },
    };
    client.error = failure.reason();
    failure.errno()
}

unsafe fn given<'a>(text: *const c_char) -> Result<&'a str, Failure> {
    if text.is_null() {
        return Err(Failure::Argument("a text is NULL that may not be"));
    }
    // SAFETY: `text` is not NULL, so the caller passes bytes that end in a NUL and stay for the call.
    let text = unsafe { CStr::from_ptr(text) };
    text.to_str()
        .map_err(|_| Failure::Argument("a text is not UTF-8"))
}

unsafe fn range<'a>(after: *const c_char, prefix: *const c_char, limit: u32) -> Result<Range<'a>, Failure> {
    let or_empty = |text: *const c_char| match text.is_null() {
        true => Ok(""),
        // SAFETY: the caller passes texts as `given` takes them.
        false => unsafe { given(text) },
    };
    Ok(Range {
        after: or_empty(after)?,
        prefix: or_empty(prefix)?,
        limit,
    })
}

unsafe fn user<'a>(
    client: *mut dsd_client,
    key: impl FnOnce() -> Result<Key<'a>, Failure>,
    found: *mut *mut dsd_users,
) -> c_int {
    let call = |client: &mut Client| {
        Ok(match client.user(key()?)? {
            Some(user) => answer::users(slice::from_ref(&user), None),
            None => ptr::null_mut(),
        })
    };
    // SAFETY: the caller passes what `ask` takes.
    unsafe { ask(client, found, call) }
}

unsafe fn group<'a>(
    client: *mut dsd_client,
    key: impl FnOnce() -> Result<Key<'a>, Failure>,
    found: *mut *mut dsd_groups,
) -> c_int {
    let call = |client: &mut Client| {
        Ok(match client.group(key()?)? {
            Some(group) => answer::groups(slice::from_ref(&group), None),
            None => ptr::null_mut(),
        })
    };
    // SAFETY: the caller passes what `ask` takes.
    unsafe { ask(client, found, call) }
}

unsafe fn user_gids<'a>(
    client: *mut dsd_client,
    key: impl FnOnce() -> Result<Key<'a>, Failure>,
    found: *mut *mut dsd_gids,
) -> c_int {
    let call = |client: &mut Client| {
        Ok(match client.user_gids(key()?)? {
            Some(gids) => answer::gids(gids),
            None => ptr::null_mut(),
        })
    };
    // SAFETY: the caller passes what `ask` takes.
    unsafe { ask(client, found, call) }
}

/// Set `client` to a client of the daemon that takes requests at `path`, or at its usual socket where `path`
/// is NULL. A call of the client that takes longer than `timeout_ms` milliseconds fails, and 0 is refused.
/// The client connects at its first call, and every call of a client whose `path` is empty fails with EINVAL.
///
/// The client believes whoever listens at `path`, so no user but the daemon's own and root may be able to put
/// a socket there.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_client_new(
    path: *const c_char,
    timeout_ms: u32,
    client: *mut *mut dsd_client,
) -> c_int {
    if client.is_null() {
        return EINVAL;
    }
    // SAFETY: `client` is not NULL, so the caller passes a place for a pointer.
    unsafe { client.write(ptr::null_mut()) };
    if timeout_ms == 0 {
        return EINVAL;
    }
    let path = match path.is_null() {
        true => Path::new(SOCKET),
        // SAFETY: `path` is not NULL, so the caller passes bytes that end in a NUL and stay for the call.
        false => Path::new(OsStr::from_bytes(unsafe { CStr::from_ptr(path) }.to_bytes())),
    };
    let made = dsd_client {
        client: Client::new(path, Duration::from_millis(u64::from(timeout_ms))),
        error: CString::default(),
    };
    // SAFETY: `client` is the place that was written to above.
    unsafe { client.write(Box::into_raw(Box::new(made))) };
    0
}

/// Free `client`, which may be NULL. The answers that it gave stay.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_client_free(client: *mut dsd_client) {
    if !client.is_null() {
        // SAFETY: the caller passes what `dsd_client_new` made of a box, and passes it once.
        uncancelled(|| drop(unsafe { Box::from_raw(client) }));
    }
}

/// The reason why a call of `client` last failed, in a line for a person to read. It holds until the next
/// call of `client`. It is empty where no call has failed, and where `client` is NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_client_error(client: *const dsd_client) -> *const c_char {
    // SAFETY: the caller passes NULL or a client that `dsd_client_new` gave, that is not freed and that no
    // call uses meanwhile.
    match unsafe { client.as_ref() } {
        Some(client) => client.error.as_ptr(),
        None => c"".as_ptr(),
    }
}

/// Set `found` to every domain whose users and groups the daemon answers for.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_domains_all(client: *mut dsd_client, found: *mut *mut dsd_domains) -> c_int {
    // SAFETY: the caller passes what `ask` takes.
    unsafe { ask(client, found, |client| Ok(answer::domains(&client.domains()?))) }
}

/// Free `domains`, which may be NULL, and all that they point to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_domains_free(domains: *mut dsd_domains) {
    // SAFETY: the caller passes NULL or what `dsd_domains_all` gave, and passes it once.
    unsafe { answer::free(domains) };
}

/// Set `found` to the user named `name`, in any form of the name that the daemon of the user's domain takes,
/// or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_by_name(
    client: *mut dsd_client,
    name: *const c_char,
    found: *mut *mut dsd_users,
) -> c_int {
    // SAFETY: the caller passes what `user` and `given` take.
    unsafe { user(client, || given(name).map(Key::Name), found) }
}

/// Set `found` to the user of the uid `uid`, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_by_uid(
    client: *mut dsd_client,
    uid: u32,
    found: *mut *mut dsd_users,
) -> c_int {
    // SAFETY: the caller passes what `user` takes.
    unsafe { user(client, || Ok(Key::Id(uid)), found) }
}

/// Set `found` to the user of the SID `sid`, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_by_sid(
    client: *mut dsd_client,
    sid: *const c_char,
    found: *mut *mut dsd_users,
) -> c_int {
    // SAFETY: the caller passes what `user` and `given` take.
    unsafe { user(client, || given(sid).map(Key::Sid), found) }
}

/// Set `found` to the user of the UUID `uuid`, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_by_uuid(
    client: *mut dsd_client,
    uuid: *const c_char,
    found: *mut *mut dsd_users,
) -> c_int {
    // SAFETY: the caller passes what `user` and `given` take.
    unsafe { user(client, || given(uuid).map(Key::Uuid), found) }
}

/// Set `page` to the users whose names come after `after`, in the order of the names. `after` is the `next`
/// of the page before, or NULL for the first page. Where `prefix` is not NULL, every name on the page begins
/// with it. The page holds no more than `limit` users, and as many as the daemon gives where `limit` is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_users_page(
    client: *mut dsd_client,
    after: *const c_char,
    prefix: *const c_char,
    limit: u32,
    page: *mut *mut dsd_users,
) -> c_int {
    let call = |client: &mut Client| {
        // SAFETY: the caller passes what `range` takes.
        let page = client.users(unsafe { range(after, prefix, limit) }?)?;
        Ok(answer::users(&page.entries, page.next))
    };
    // SAFETY: the caller passes what `ask` takes.
    unsafe { ask(client, page, call) }
}

/// Free `users`, which may be NULL, and all that they point to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_users_free(users: *mut dsd_users) {
    // SAFETY: the caller passes NULL or what a call for users gave, and passes it once.
    unsafe { answer::free(users) };
}

/// Set `found` to the group named `name`, in any form of the name that the daemon of the group's domain
/// takes, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_group_by_name(
    client: *mut dsd_client,
    name: *const c_char,
    found: *mut *mut dsd_groups,
) -> c_int {
    // SAFETY: the caller passes what `group` and `given` take.
    unsafe { group(client, || given(name).map(Key::Name), found) }
}

/// Set `found` to the group of the gid `gid`, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_group_by_gid(
    client: *mut dsd_client,
    gid: u32,
    found: *mut *mut dsd_groups,
) -> c_int {
    // SAFETY: the caller passes what `group` takes.
    unsafe { group(client, || Ok(Key::Id(gid)), found) }
}

/// Set `found` to the group of the SID `sid`, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_group_by_sid(
    client: *mut dsd_client,
    sid: *const c_char,
    found: *mut *mut dsd_groups,
) -> c_int {
    // SAFETY: the caller passes what `group` and `given` take.
    unsafe { group(client, || given(sid).map(Key::Sid), found) }
}

/// Set `found` to the group of the UUID `uuid`, or to NULL where there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_group_by_uuid(
    client: *mut dsd_client,
    uuid: *const c_char,
    found: *mut *mut dsd_groups,
) -> c_int {
    // SAFETY: the caller passes what `group` and `given` take.
    unsafe { group(client, || given(uuid).map(Key::Uuid), found) }
}

/// Set `page` to the groups whose names come after `after`, as `dsd_users_page` does for users.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_groups_page(
    client: *mut dsd_client,
    after: *const c_char,
    prefix: *const c_char,
    limit: u32,
    page: *mut *mut dsd_groups,
) -> c_int {
    let call = |client: &mut Client| {
        // SAFETY: the caller passes what `range` takes.
        let page = client.groups(unsafe { range(after, prefix, limit) }?)?;
        Ok(answer::groups(&page.entries, page.next))
    };
    // SAFETY: the caller passes what `ask` takes.
    unsafe { ask(client, page, call) }
}

/// Free `groups`, which may be NULL, and all that they point to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_groups_free(groups: *mut dsd_groups) {
    // SAFETY: the caller passes NULL or what a call for groups gave, and passes it once.
    unsafe { answer::free(groups) };
}

/// Set `found` to the gids of the groups of the user named `name`, in any form of the name that the daemon of
/// the user's domain takes, or to NULL where there is no such user.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_gids_by_name(
    client: *mut dsd_client,
    name: *const c_char,
    found: *mut *mut dsd_gids,
) -> c_int {
    // SAFETY: the caller passes what `user_gids` and `given` take.
    unsafe { user_gids(client, || given(name).map(Key::Name), found) }
}

/// Set `found` to the gids of the groups of the user of the uid `uid`, or to NULL where there is no such
/// user.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_gids_by_uid(
    client: *mut dsd_client,
    uid: u32,
    found: *mut *mut dsd_gids,
) -> c_int {
    // SAFETY: the caller passes what `user_gids` takes.
    unsafe { user_gids(client, || Ok(Key::Id(uid)), found) }
}

/// Set `found` to the gids of the groups of the user of the SID `sid`, or to NULL where there is no such
/// user.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_gids_by_sid(
    client: *mut dsd_client,
    sid: *const c_char,
    found: *mut *mut dsd_gids,
) -> c_int {
    // SAFETY: the caller passes what `user_gids` and `given` take.
    unsafe { user_gids(client, || given(sid).map(Key::Sid), found) }
}

/// Set `found` to the gids of the groups of the user of the UUID `uuid`, or to NULL where there is no such
/// user.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_user_gids_by_uuid(
    client: *mut dsd_client,
    uuid: *const c_char,
    found: *mut *mut dsd_gids,
) -> c_int {
    // SAFETY: the caller passes what `user_gids` and `given` take.
    unsafe { user_gids(client, || given(uuid).map(Key::Uuid), found) }
}

/// Free `gids`, which may be NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dsd_gids_free(gids: *mut dsd_gids) {
    // SAFETY: the caller passes NULL or what a call for gids gave, and passes it once.
    unsafe { answer::free(gids) };
}
