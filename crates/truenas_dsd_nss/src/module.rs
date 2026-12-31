// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(unsafe_code, non_upper_case_globals)]
#![allow(
    clippy::missing_safety_doc,
    reason = "glibc says what the caller of a module's function passes"
)]

use std::ffi::{CStr, OsStr, c_char, c_int, c_long};
use std::os::unix::ffi::OsStrExt;
use std::panic::{self, AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::time::{Duration, Instant};

use libc::{EAGAIN, EINVAL, EIO, ENOENT, ENOMEM, ERANGE, gid_t, uid_t};
use truenas_dsd_client::{Key, SOCKET};
use truenas_rds_common::cancel::uncancelled;

use crate::ask::{self, Failure, Page};
use crate::entry::{Grp, Passwd};
use crate::state::{self, Asked, Kept, Listing, State};
use crate::{fill, local};

const NSS_STATUS_TRYAGAIN: c_int = -2;
const NSS_STATUS_UNAVAIL: c_int = -1;
const NSS_STATUS_NOTFOUND: c_int = 0;
const NSS_STATUS_SUCCESS: c_int = 1;

const KEEP: Duration = Duration::from_secs(10);

/// The path of the daemon's request socket where it is not NULL. It is for a test of the module, which sets
/// it before the process's first lookup to bytes that end in a NUL and stay.
#[unsafe(no_mangle)]
pub static truenas_dsd_nss_socket: AtomicPtr<c_char> = AtomicPtr::new(ptr::null_mut());

static QUIET: AtomicBool = AtomicBool::new(false);

fn socket() -> PathBuf {
    let given = truenas_dsd_nss_socket.load(Ordering::Relaxed);
    if given.is_null() {
        return PathBuf::from(SOCKET);
    }
    // SAFETY: whoever set it gave bytes that end in a NUL and stay.
    PathBuf::from(OsStr::from_bytes(unsafe { CStr::from_ptr(given) }.to_bytes()))
}

unsafe fn bytes<'a>(text: *const c_char) -> Option<&'a [u8]> {
    if text.is_null() {
        return None;
    }
    // SAFETY: `text` is not NULL, so the caller passes bytes that end in a NUL and stay for the call.
    Some(unsafe { CStr::from_ptr(text) }.to_bytes())
}

fn quiet() {
    if cfg!(not(test)) && !QUIET.swap(true, Ordering::Relaxed) {
        panic::set_hook(Box::new(|_| {}));
    }
}

unsafe fn answer(errnop: *mut c_int, run: impl FnOnce() -> Result<(), Failure>) -> c_int {
    let outcome = uncancelled(|| {
        quiet();
        catch_unwind(AssertUnwindSafe(run))
    });
    let Err(failure) = outcome.unwrap_or(Err(Failure::Unavailable(EIO))) else {
        return NSS_STATUS_SUCCESS;
    };
    let (status, errno) = match failure {
        Failure::NotFound => (NSS_STATUS_NOTFOUND, ENOENT),
        Failure::Again => (NSS_STATUS_TRYAGAIN, EAGAIN),
        Failure::TooSmall => (NSS_STATUS_TRYAGAIN, ERANGE),
        Failure::NoMemory => (NSS_STATUS_TRYAGAIN, ENOMEM),
        Failure::Unavailable(errno) => (NSS_STATUS_UNAVAIL, errno),
    };
    if !errnop.is_null() {
        // SAFETY: `errnop` is not NULL, so the caller passes a place for an errno.
        unsafe { errnop.write(errno) };
    }
    status
}

unsafe fn user(
    key: Option<Key<'_>>,
    result: *mut libc::passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let run = || {
        if result.is_null() {
            return Err(Failure::Unavailable(EINVAL));
        }
        let entry = ask::user(&socket(), key.ok_or(Failure::NotFound)?)?;
        // SAFETY: the caller passes a place for a `passwd` and `buflen` bytes at `buffer`.
        unsafe { fill::passwd(&entry, result, buffer, buflen) }
    };
    // SAFETY: the caller passes NULL or a place for an errno.
    unsafe { answer(errnop, run) }
}

fn kept(asked: &Asked) -> Option<Kept> {
    let kept = state::with(|state| state.kept.take()).flatten()?;
    (kept.asked == *asked && kept.since.elapsed() < KEEP).then_some(kept)
}

fn asked_for(asked: Asked) -> Result<Kept, Failure> {
    if let Some(kept) = kept(&asked) {
        return Ok(kept);
    }
    let key = match &asked {
        Asked::Name(name) => Key::Name(str::from_utf8(name).map_err(|_| Failure::NotFound)?),
        Asked::Gid(gid) => Key::Id(*gid),
    };
    let group = ask::group(&socket(), key)?;
    let since = Instant::now();
    Ok(Kept { asked, since, group })
}

unsafe fn group(
    asked: Option<Asked>,
    result: *mut libc::group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let run = || {
        if result.is_null() {
            return Err(Failure::Unavailable(EINVAL));
        }
        let kept = asked_for(asked.ok_or(Failure::NotFound)?)?;
        // SAFETY: the caller passes a place for a `group` and `buflen` bytes at `buffer`.
        unsafe { fill::group(&kept.group, result, buffer, buflen) }.inspect_err(|_| {
            state::with(|state| state.kept = Some(kept));
        })
    };
    // SAFETY: the caller passes NULL or a place for an errno.
    unsafe { answer(errnop, run) }
}

fn next<T>(
    listing: &mut Listing<T>,
    page: impl Fn(&Path, &str) -> Result<Page<T>, Failure>,
    put: impl Fn(&T) -> Result<(), Failure>,
) -> Result<(), Failure> {
    loop {
        if let Some(entry) = listing.entries.get(listing.at) {
            put(entry)?;
            listing.at += 1;
            return Ok(());
        }
        let after = listing.after.as_deref().ok_or(Failure::NotFound)?;
        let page = page(&socket(), after)?;
        listing.after = page.next.filter(|_| !page.entries.is_empty());
        (listing.entries, listing.at) = (page.entries, 0);
    }
}

fn listed(run: impl FnOnce(&mut State) -> Result<(), Failure>) -> Result<(), Failure> {
    state::with(run).unwrap_or(Err(Failure::Unavailable(EIO)))
}

fn begin(reset: impl FnOnce(&mut State)) -> c_int {
    let run = || {
        listed(|state| {
            reset(state);
            Ok(())
        })
    };
    // SAFETY: NULL is passed for the place of the errno.
    unsafe { answer(ptr::null_mut(), run) }
}

unsafe fn add(
    gids: &[u32],
    group: gid_t,
    start: *mut c_long,
    size: *mut c_long,
    groupsp: *mut *mut gid_t,
    limit: c_long,
) -> Result<(), Failure> {
    // SAFETY: the caller passes the places of the count, of the room and of the list.
    let (start_at, room_at, list_at) = unsafe { (start.read(), size.read(), groupsp.read()) };
    let (Ok(mut count), Ok(mut room)) = (usize::try_from(start_at), usize::try_from(room_at)) else {
        return Err(Failure::Unavailable(EINVAL));
    };
    if count > room || (list_at.is_null() && room > 0) {
        return Err(Failure::Unavailable(EINVAL));
    }
    let limit = usize::try_from(limit).ok().filter(|limit| *limit > 0);
    let mut list = list_at;
    let mut outcome = Ok(());
    for gid in gids.iter().filter(|gid| **gid != group) {
        if count == room {
            if limit.is_some_and(|limit| room >= limit) {
                break;
            }
            let more = room.saturating_mul(2).max(1).min(limit.unwrap_or(usize::MAX));
            let grown = match (more.checked_mul(size_of::<gid_t>()), c_long::try_from(more)) {
                // SAFETY: the list is NULL or one of `malloc`, as the caller passes it, and `bytes` is not 0.
                (Some(bytes), Ok(_)) => unsafe { libc::realloc(list.cast(), bytes) }.cast::<gid_t>(),
                _ => ptr::null_mut(),
            };
            if grown.is_null() {
                outcome = Err(Failure::NoMemory);
                break;
            }
            (list, room) = (grown, more);
        }
        // SAFETY: the list has room for more than `count` gids.
        unsafe { list.add(count).write(*gid) };
        count += 1;
    }
    // SAFETY: the places are those that were read above, and both numbers came from a `c_long` or passed
    // `c_long::try_from`.
    unsafe {
        start.write(count as c_long);
        size.write(room as c_long);
        groupsp.write(list);
    }
    outcome
}

/// Set `result` to the user named `name`, in any form of the name that the daemon takes for the user's
/// domain. The texts of the user go into the `buflen` bytes at `buffer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_getpwnam_r(
    name: *const c_char,
    result: *mut libc::passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    // SAFETY: the caller passes NULL or bytes that end in a NUL and stay for the call.
    let name = unsafe { bytes(name) }.and_then(|name| str::from_utf8(name).ok());
    // SAFETY: the caller passes what `user` takes.
    unsafe { user(name.map(Key::Name), result, buffer, buflen, errnop) }
}

/// Set `result` to the user of the uid `uid`, as `_nss_truenas_dsd_getpwnam_r` does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_getpwuid_r(
    uid: uid_t,
    result: *mut libc::passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    // SAFETY: the caller passes what `user` takes.
    unsafe { user(Some(Key::Id(uid)), result, buffer, buflen, errnop) }
}

/// Begin the calling thread's listing of the users anew.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_truenas_dsd_setpwent(_stayopen: c_int) -> c_int {
    begin(|state| state.users = Listing::default())
}

/// Set `result` to the next user of the calling thread's listing, which is in the order of the names. A call
/// whose buffer is too small leaves the listing where it is.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_getpwent_r(
    result: *mut libc::passwd,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let run = || {
        if result.is_null() {
            return Err(Failure::Unavailable(EINVAL));
        }
        // SAFETY: the caller passes a place for a `passwd` and `buflen` bytes at `buffer`.
        let put = |entry: &Passwd| unsafe { fill::passwd(entry, result, buffer, buflen) };
        listed(|state| next(&mut state.users, ask::users, put))
    };
    // SAFETY: the caller passes NULL or a place for an errno.
    unsafe { answer(errnop, run) }
}

/// End the calling thread's listing of the users.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_truenas_dsd_endpwent() -> c_int {
    begin(|state| state.users = Listing::default())
}

/// Set `result` to the group named `name`, in any form of the name that the daemon takes for the group's
/// domain. The texts of the group and the array of its members go into the `buflen` bytes at `buffer`. A
/// group that they are too small for is kept for the calling thread's next call for it, for 10 seconds at
/// most.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_getgrnam_r(
    name: *const c_char,
    result: *mut libc::group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    // SAFETY: the caller passes NULL or bytes that end in a NUL and stay for the call.
    let asked = unsafe { bytes(name) }.map(|name| Asked::Name(name.to_vec()));
    // SAFETY: the caller passes what `group` takes.
    unsafe { group(asked, result, buffer, buflen, errnop) }
}

/// Set `result` to the group of the gid `gid`, as `_nss_truenas_dsd_getgrnam_r` does.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_getgrgid_r(
    gid: gid_t,
    result: *mut libc::group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    // SAFETY: the caller passes what `group` takes.
    unsafe { group(Some(Asked::Gid(gid)), result, buffer, buflen, errnop) }
}

/// Begin the calling thread's listing of the groups anew.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_truenas_dsd_setgrent(_stayopen: c_int) -> c_int {
    begin(|state| state.groups = Listing::default())
}

/// Set `result` to the next group of the calling thread's listing, as `_nss_truenas_dsd_getpwent_r` does for
/// users.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_getgrent_r(
    result: *mut libc::group,
    buffer: *mut c_char,
    buflen: usize,
    errnop: *mut c_int,
) -> c_int {
    let run = || {
        if result.is_null() {
            return Err(Failure::Unavailable(EINVAL));
        }
        // SAFETY: the caller passes a place for a `group` and `buflen` bytes at `buffer`.
        let put = |entry: &Grp| unsafe { fill::group(entry, result, buffer, buflen) };
        listed(|state| next(&mut state.groups, ask::groups, put))
    };
    // SAFETY: the caller passes NULL or a place for an errno.
    unsafe { answer(errnop, run) }
}

/// End the calling thread's listing of the groups.
#[unsafe(no_mangle)]
pub extern "C" fn _nss_truenas_dsd_endgrent() -> c_int {
    begin(|state| state.groups = Listing::default())
}

/// Add the gids of the groups of the user named `user` behind the `*start` gids of the list at `*groupsp`,
/// which is one of `malloc` with room for `*size` gids. The gid `group` is left out. The list grows to
/// `limit` gids at most where `limit` is more than 0. A user of `/etc/passwd` gets no gid, and the daemon is
/// not asked for one.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _nss_truenas_dsd_initgroups_dyn(
    user: *const c_char,
    group: gid_t,
    start: *mut c_long,
    size: *mut c_long,
    groupsp: *mut *mut gid_t,
    limit: c_long,
    errnop: *mut c_int,
) -> c_int {
    // SAFETY: the caller passes NULL or bytes that end in a NUL and stay for the call.
    let user = unsafe { bytes(user) }.and_then(|user| str::from_utf8(user).ok());
    let run = || {
        if start.is_null() || size.is_null() || groupsp.is_null() {
            return Err(Failure::Unavailable(EINVAL));
        }
        let user = user.filter(|user| !local::has_user(Path::new(local::PASSWD), user));
        let gids = ask::gids(&socket(), user.ok_or(Failure::NotFound)?)?;
        // SAFETY: the caller passes the places of the count, of the room and of the list.
        unsafe { add(&gids, group, start, size, groupsp, limit) }
    };
    // SAFETY: the caller passes NULL or a place for an errno.
    unsafe { answer(errnop, run) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn added(
        have: &[gid_t],
        room: c_long,
        gids: &[u32],
        group: gid_t,
        limit: c_long,
    ) -> (Vec<gid_t>, c_long) {
        // SAFETY: the test asks for room for one gid at least.
        let mut list = unsafe { libc::malloc((room.max(1) as usize) * size_of::<gid_t>()) }.cast::<gid_t>();
        assert!(!list.is_null());
        for (at, gid) in have.iter().enumerate() {
            // SAFETY: the test gives no more gids than the list has room for.
            unsafe { list.add(at).write(*gid) };
        }
        let (mut start, mut size) = (have.len() as c_long, room);
        // SAFETY: the three places are those of the count, of the room and of the list.
        unsafe { add(gids, group, &mut start, &mut size, &mut list, limit) }.unwrap();
        // SAFETY: the list holds `start` gids.
        let all = unsafe { std::slice::from_raw_parts(list, start as usize) }.to_vec();
        // SAFETY: `malloc` or `realloc` gave the list.
        unsafe { libc::free(list.cast()) };
        (all, size)
    }

    /// initgroups(3) and getgrouplist(3): the gids go behind those that the list holds, and the one that the
    /// caller names is left out. A list that is full doubles, and it never passes a limit that is more than
    /// 0.
    #[test]
    fn the_gids_that_a_list_takes() {
        assert_eq!(added(&[7], 4, &[7, 3, 5], 7, 0), (vec![7, 3, 5], 4));
        assert_eq!(added(&[7], 1, &[7, 3, 5, 9], 7, 0), (vec![7, 3, 5, 9], 4));
        assert_eq!(added(&[7], 1, &[3, 5, 9, 11], 7, -1), (vec![7, 3, 5, 9, 11], 8));
        assert_eq!(added(&[7], 1, &[7, 3, 5, 9], 7, 3), (vec![7, 3, 5], 3));
        assert_eq!(added(&[7], 2, &[3, 5, 9], 7, 2), (vec![7, 3], 2));
        assert_eq!(added(&[7], 1, &[3, 5], 7, 1), (vec![7], 1));
        assert_eq!(added(&[7], 4, &[], 7, 0), (vec![7], 4));
        assert_eq!(added(&[7], 4, &[7], 7, 0), (vec![7], 4));
    }

    /// A count that is negative or beyond the room is refused, and the list is left as it is.
    #[test]
    fn a_list_that_is_none() {
        for (count, room) in [(-1, 4), (5, 4), (1, -1)] {
            let mut list: [gid_t; 4] = [7; 4];
            let mut at = list.as_mut_ptr();
            let (mut start, mut size): (c_long, c_long) = (count, room);
            // SAFETY: the three places are valid, and the list has room for four gids.
            let outcome = unsafe { add(&[3], 7, &mut start, &mut size, &mut at, 0) };
            assert_eq!(outcome, Err(Failure::Unavailable(EINVAL)));
            assert_eq!((start, size), (count, room));
            assert_eq!(list, [7; 4]);
        }
    }

    /// The table in the crate's doc, and a panic, which does not leave the module.
    #[test]
    fn what_a_caller_is_told() {
        let told = |outcome: fn() -> Result<(), Failure>| {
            let mut errno = 0;
            // SAFETY: `errno` is a place for one.
            (unsafe { answer(&mut errno, outcome) }, errno)
        };
        assert_eq!(told(|| Ok(())), (1, 0));
        assert_eq!(told(|| Err(Failure::TooSmall)), (-2, ERANGE));
        assert_eq!(told(|| Err(Failure::NoMemory)), (-2, ENOMEM));
        assert_eq!(told(|| Err(Failure::NotFound)), (0, ENOENT));
        assert_eq!(told(|| Err(Failure::Again)), (-2, EAGAIN));
        assert_eq!(
            told(|| Err(Failure::Unavailable(libc::EPROTO))),
            (-1, libc::EPROTO)
        );
        assert_eq!(told(|| panic!("a panic of the test")), (-1, EIO));
        // SAFETY: NULL is passed for the place of the errno.
        assert_eq!(unsafe { answer(ptr::null_mut(), || Err(Failure::TooSmall)) }, -2);
    }

    /// The daemon's own path of its request socket.
    #[test]
    fn where_the_daemon_is_asked() {
        assert_eq!(socket(), Path::new("/run/truenas_dsd/request"));
    }
}
