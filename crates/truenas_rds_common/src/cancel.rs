// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The cancellation of a thread by `pthread_cancel`, kept out of the Rust code of a library that C calls.

#![allow(unsafe_code)]

use std::ffi::c_int;

const PTHREAD_CANCEL_DISABLE: c_int = 1;

unsafe extern "C" {
    fn pthread_setcancelstate(state: c_int, oldstate: *mut c_int) -> c_int;
}

struct Before(c_int);

impl Drop for Before {
    fn drop(&mut self) {
        let mut ours = 0;
        // SAFETY: the state is the one that the thread had, and `ours` is a place for the one that it has.
        unsafe { pthread_setcancelstate(self.0, &mut ours) };
    }
}

/// Run `run` with the cancellation of the calling thread off, and give the thread back the state that it had,
/// after a panic too. A `pthread_cancel` that came before or comes meanwhile stays pending and acts at a
/// cancellation point that the thread reaches later.
///
/// A function that C calls must run whatever reaches a cancellation point of libc in this, since a
/// cancellation may not unwind through Rust code.
pub fn uncancelled<T>(run: impl FnOnce() -> T) -> T {
    let mut before = 0;
    // SAFETY: `before` is a place for the state that the thread has.
    unsafe { pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &mut before) };
    let _before = Before(before);
    run()
}

#[cfg(test)]
mod tests {
    use std::panic::catch_unwind;

    use super::*;

    fn state() -> c_int {
        let (mut state, mut ours) = (0, 0);
        // SAFETY: both are places for a state, and the second call gives the thread back the one that it had.
        unsafe {
            assert_eq!(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &mut state), 0);
            assert_eq!(pthread_setcancelstate(state, &mut ours), 0);
        }
        state
    }

    /// pthread_setcancelstate(3): a new thread's state is `PTHREAD_CANCEL_ENABLE`, which is 0, and a thread
    /// whose state is `PTHREAD_CANCEL_DISABLE`, which is 1, is not cancelled.
    #[test]
    fn a_thread_gets_back_the_state_that_it_had() {
        assert_eq!(state(), 0);
        assert_eq!(uncancelled(state), 1);
        assert_eq!(state(), 0);

        let (inside, behind) = uncancelled(|| (uncancelled(state), state()));
        assert_eq!((inside, behind), (1, 1));
        assert_eq!(state(), 0);

        let panicked = catch_unwind(|| uncancelled(|| panic!("a panic of the test")));
        assert!(panicked.is_err());
        assert_eq!(state(), 0);
    }
}
