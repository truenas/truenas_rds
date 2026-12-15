// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A password that this crate copies for the library is burned before the copy is freed.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicU8, Ordering};

const MARKED: usize = 4093;

static FREED: AtomicU8 = AtomicU8::new(0);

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
            // SAFETY: the copy filled the first `MARKED - 1` bytes, which stay allocated until they are freed
            // below.
            let copy = unsafe { std::slice::from_raw_parts(ptr, MARKED - 1) };
            let zeroed = copy.iter().all(|b| *b == 0);
            FREED.store(if zeroed { 1 } else { 2 }, Ordering::SeqCst);
        }
        // SAFETY: the caller's guarantees for `dealloc` pass through.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

#[test]
fn a_refused_password_is_burned() {
    let mut password = "p".repeat(MARKED - 1);
    password.replace_range(10..11, "\0");
    FREED.store(0, Ordering::SeqCst);
    let err =
        truenas_krb5::kinit_password("user@EXAMPLE.TEST", &password, Some("MEMORY:burned")).unwrap_err();
    assert_eq!(err.code(), libc::EINVAL, "{err}");
    assert_eq!(
        FREED.load(Ordering::SeqCst),
        1,
        "the refused copy was freed with its bytes"
    );
}
