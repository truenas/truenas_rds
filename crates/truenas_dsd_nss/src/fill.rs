// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(unsafe_code)]

use std::ffi::c_char;
use std::ptr;

use crate::ask::Failure;
use crate::entry::{Grp, Passwd, starts};

pub(crate) unsafe fn passwd(
    entry: &Passwd,
    result: *mut libc::passwd,
    buffer: *mut c_char,
    room: usize,
) -> Result<(), Failure> {
    if entry.texts.len() > room {
        return Err(Failure::TooSmall);
    }
    // SAFETY: the caller passes `room` bytes at `buffer`, which hold the texts, and the texts are this
    // module's own memory.
    unsafe { ptr::copy_nonoverlapping(entry.texts.as_ptr().cast(), buffer, entry.texts.len()) };
    let mut texts = starts(&entry.texts).map(|start| {
        // SAFETY: each start is within the texts, which are within the buffer.
        unsafe { buffer.add(start) }
    });
    let mut text = || texts.next().unwrap_or(ptr::null_mut());
    let filled = libc::passwd {
        pw_name: text(),
        pw_passwd: text(),
        pw_uid: entry.uid,
        pw_gid: entry.gid,
        pw_gecos: text(),
        pw_dir: text(),
        pw_shell: text(),
    };
    // SAFETY: the caller passes a place for a `passwd`.
    unsafe { result.write(filled) };
    Ok(())
}

pub(crate) unsafe fn group(
    entry: &Grp,
    result: *mut libc::group,
    buffer: *mut c_char,
    room: usize,
) -> Result<(), Failure> {
    let texts = entry.texts.len();
    if texts > room {
        return Err(Failure::TooSmall);
    }
    // SAFETY: the caller passes `room` bytes at `buffer`, and the texts are no longer.
    let behind = unsafe { buffer.add(texts) };
    let pad = behind.addr().wrapping_neg() % align_of::<*mut c_char>();
    let needed = (entry.members.checked_add(1))
        .and_then(|pointers| pointers.checked_mul(size_of::<*mut c_char>()))
        .and_then(|pointers| pointers.checked_add(pad))
        .and_then(|rest| rest.checked_add(texts));
    if needed.is_none_or(|needed| needed > room) {
        return Err(Failure::TooSmall);
    }
    // SAFETY: the buffer holds the texts, which are this module's own memory.
    unsafe { ptr::copy_nonoverlapping(entry.texts.as_ptr().cast(), buffer, texts) };
    // SAFETY: the pad and the pointers behind it are within the buffer, as `needed` holds, and the pad makes
    // the place one for a pointer.
    let members = unsafe { behind.add(pad) }.cast::<*mut c_char>();
    let mut texts = starts(&entry.texts).map(|start| {
        // SAFETY: each start is within the texts, which are within the buffer.
        unsafe { buffer.add(start) }
    });
    let name = texts.next().unwrap_or(ptr::null_mut());
    let password = texts.next().unwrap_or(ptr::null_mut());
    let mut count = 0;
    for member in texts.take(entry.members) {
        // SAFETY: the buffer has room for a pointer to each member and one more.
        unsafe { members.add(count).write(member) };
        count += 1;
    }
    // SAFETY: as above, and this is the one more.
    unsafe { members.add(count).write(ptr::null_mut()) };
    let filled = libc::group {
        gr_name: name,
        gr_passwd: password,
        gr_gid: entry.gid,
        gr_mem: members,
    };
    // SAFETY: the caller passes a place for a `group`.
    unsafe { result.write(filled) };
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::mem::MaybeUninit;

    use super::*;

    fn text<'a>(text: *const c_char) -> &'a str {
        // SAFETY: the test passes a text that the module wrote, which ends in a NUL.
        unsafe { CStr::from_ptr(text) }.to_str().unwrap()
    }

    fn within(text: *const c_char, buffer: &[u8]) -> bool {
        buffer.as_ptr_range().contains(&text.cast())
    }

    /// getpwnam_r(3): the strings of the result are in the buffer, and one that is too small is refused.
    #[test]
    fn a_passwd_in_its_buffer() {
        let entry = Passwd {
            uid: 11104,
            gid: 10513,
            texts: b"ann\0*\0Ann\0/home/ann\0/bin/sh\0".to_vec(),
        };
        let mut buffer = [0xaau8; 64];
        let mut result = MaybeUninit::<libc::passwd>::uninit();
        let room = entry.texts.len();
        // SAFETY: the buffer has more than `room - 1` bytes, and `result` is a place for a passwd.
        let small = unsafe { passwd(&entry, result.as_mut_ptr(), buffer.as_mut_ptr().cast(), room - 1) };
        assert_eq!(small, Err(Failure::TooSmall));
        assert_eq!(buffer, [0xaa; 64]);
        // SAFETY: as above, with `room` bytes.
        unsafe { passwd(&entry, result.as_mut_ptr(), buffer.as_mut_ptr().cast(), room) }.unwrap();
        // SAFETY: the call filled it.
        let result = unsafe { result.assume_init() };
        assert_eq!((result.pw_uid, result.pw_gid), (11104, 10513));
        let texts = [
            result.pw_name,
            result.pw_passwd,
            result.pw_gecos,
            result.pw_dir,
            result.pw_shell,
        ];
        assert!(texts.iter().all(|text| within(*text, &buffer[..room])));
        assert_eq!(
            texts.map(|at| text(at)),
            ["ann", "*", "Ann", "/home/ann", "/bin/sh"]
        );
        assert_eq!(buffer[room..], [0xaa; 64][room..]);
    }

    /// getgrnam_r(3): the strings and the array of the members are in the buffer, the array ends in NULL,
    /// and a buffer that is too small is refused. The array is at an address that a pointer may have,
    /// wherever the buffer begins.
    #[test]
    fn a_group_in_its_buffer() {
        let entry = Grp {
            gid: 10513,
            texts: b"staff\0*\0ann\0bo\0".to_vec(),
            members: 2,
        };
        let pointer = size_of::<*mut c_char>();
        let mut store = [0u64; 16];
        for shift in 0..pointer {
            let whole: &mut [u8] = {
                // SAFETY: the bytes are those of `store`, which is as long.
                unsafe { std::slice::from_raw_parts_mut(store.as_mut_ptr().cast(), 128) }
            };
            whole.fill(0xaa);
            let buffer = &mut whole[shift..];
            let behind = shift + entry.texts.len();
            let room = entry.texts.len() + behind.next_multiple_of(pointer) - behind + 3 * pointer;
            let mut result = MaybeUninit::<libc::group>::uninit();
            // SAFETY: the buffer has more than `room - 1` bytes, and `result` is a place for a group.
            let small = unsafe { group(&entry, result.as_mut_ptr(), buffer.as_mut_ptr().cast(), room - 1) };
            assert_eq!(small, Err(Failure::TooSmall), "{shift}");
            assert!(buffer.iter().all(|byte| *byte == 0xaa), "{shift}");
            // SAFETY: as above, with `room` bytes.
            unsafe { group(&entry, result.as_mut_ptr(), buffer.as_mut_ptr().cast(), room) }.unwrap();
            // SAFETY: the call filled it.
            let result = unsafe { result.assume_init() };
            assert_eq!(result.gr_gid, 10513);
            assert_eq!((text(result.gr_name), text(result.gr_passwd)), ("staff", "*"));
            assert!(result.gr_mem.is_aligned(), "{shift}");
            assert!(within(result.gr_mem.cast(), &buffer[..room]), "{shift}");
            // SAFETY: the array holds three pointers, which are within the buffer.
            let members = unsafe { std::slice::from_raw_parts(result.gr_mem, 3) };
            assert!(members[..2].iter().all(|member| within(*member, &buffer[..room])));
            assert_eq!((text(members[0]), text(members[1])), ("ann", "bo"));
            assert!(members[2].is_null());
            assert!(buffer[room..].iter().all(|byte| *byte == 0xaa), "{shift}");
        }
    }

    /// getgrnam_r(3): a group without members has an array that holds NULL alone.
    #[test]
    fn a_group_without_members() {
        let entry = Grp {
            gid: 7,
            texts: b"none\0*\0".to_vec(),
            members: 0,
        };
        let mut store = [0u64; 4];
        let mut result = MaybeUninit::<libc::group>::uninit();
        // SAFETY: the buffer has 32 bytes, and `result` is a place for a group.
        unsafe { group(&entry, result.as_mut_ptr(), store.as_mut_ptr().cast(), 32) }.unwrap();
        // SAFETY: the call filled it.
        let result = unsafe { result.assume_init() };
        assert_eq!((text(result.gr_name), result.gr_gid), ("none", 7));
        // SAFETY: the array holds one pointer.
        assert!(unsafe { result.gr_mem.read() }.is_null());
    }
}
