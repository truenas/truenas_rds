// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A password of the secrets file is zeroed before each copy of it is freed.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use truenas_ds_cache::config::Secrets;
use truenas_ros::secrets::SecretMem;

const MARKED: usize = 4093;

static ZEROED: AtomicUsize = AtomicUsize::new(0);

static HELD: AtomicUsize = AtomicUsize::new(0);

struct Watch;

// SAFETY: each call passes to the system allocator, and `dealloc` reads the block it is handed while the
// block is still allocated with `layout`.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees for `alloc` pass through.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == MARKED {
            // SAFETY: the block is `MARKED` bytes long and stays allocated until it is freed below.
            let copy = unsafe { std::slice::from_raw_parts(ptr, MARKED) };
            let count = if copy.iter().all(|b| *b == 0) {
                &ZEROED
            } else {
                &HELD
            };
            count.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: the caller's guarantees for `dealloc` pass through.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

#[test]
fn passwords_are_burned() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets");
    let password = "p".repeat(MARKED);
    for (text, kept) in [
        (format!("[domain a.example]\nbind_password = {password}\n"), true),
        (
            format!("[domain a.example]\nbind_password = {password}\nbind_dn = cn=x\n"),
            false,
        ),
        (
            format!("[DEFAULT]\nbind_password = {password}\n[domain a.example]\n"),
            false,
        ),
    ] {
        std::fs::write(&path, &text).unwrap();
        ZEROED.store(0, Ordering::SeqCst);
        HELD.store(0, Ordering::SeqCst);
        let read = Secrets::read(&path);
        assert_eq!(read.is_ok(), kept, "{read:?}");
        drop(read);
        assert_eq!(HELD.load(Ordering::SeqCst), 0, "a copy was freed with its bytes");
        assert!(
            ZEROED.load(Ordering::SeqCst) > 0,
            "no copy of the password was freed"
        );
    }
}

#[test]
fn passwords_are_kept_in_secret_memory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets");
    std::fs::write(
        &path,
        "[domain a.example]\nbind_password = first\n[domain b.example]\nbind_password = second\n",
    )
    .unwrap();
    let secrets = Secrets::read(&path).unwrap();
    if !secrets.protected() {
        assert!(
            SecretMem::with_capacity("first".len() + "second".len()).is_err(),
            "the passwords were put on the heap where a region could be had"
        );
    }
    for (domain, password) in [("a.example", "first"), ("b.example", "second")] {
        let kept = secrets.password(domain).unwrap();
        assert_eq!(kept, password);
        if secrets.protected() {
            let at = kept.as_ptr() as usize;
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
            let mapping = maps
                .lines()
                .find(|line| {
                    let range = line.split_whitespace().next().unwrap();
                    let (low, high) = range.split_once('-').unwrap();
                    let low = usize::from_str_radix(low, 16).unwrap();
                    let high = usize::from_str_radix(high, 16).unwrap();
                    (low..high).contains(&at)
                })
                .unwrap();
            assert!(mapping.ends_with("/secretmem (deleted)"), "{mapping}");
        }
    }
}
