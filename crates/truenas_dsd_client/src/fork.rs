// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(unsafe_code)]

use std::process;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use rustix::io::Errno;

use crate::error::Result;

static FORKS: AtomicU32 = AtomicU32::new(0);
static WATCHED: AtomicBool = AtomicBool::new(false);

extern "C" fn forked() {
    FORKS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) struct Owner {
    pid: u32,
    forks: u32,
}

impl Owner {
    pub(crate) fn current() -> Result<Owner> {
        if !WATCHED.load(Ordering::Relaxed) {
            // SAFETY: `forked` adds to an atomic number and does nothing else, which a child of a process
            // with other threads may do. libc keeps the handler no longer than the object that holds it is
            // loaded.
            let refused = unsafe { libc::pthread_atfork(None, None, Some(forked)) };
            if refused != 0 {
                return Err(Errno::from_raw_os_error(refused).into());
            }
            WATCHED.store(true, Ordering::Relaxed);
        }
        Ok(Owner {
            pid: process::id(),
            forks: FORKS.load(Ordering::Relaxed),
        })
    }

    pub(crate) fn is_current(&self) -> bool {
        self.pid == process::id() && self.forks == FORKS.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write, pipe};

    use super::*;

    #[test]
    fn a_child_of_fork_is_known_where_it_has_its_parents_pid() {
        let mut owner = Owner::current().unwrap();
        let (mut reader, mut writer) = pipe().unwrap();

        // SAFETY: the child reads its pid and an atomic number, writes one byte and ends by SIGKILL. It
        // takes no lock and allocates nothing.
        let child = unsafe { libc::fork() };
        if child == 0 {
            owner.pid = process::id();
            let _ = writer.write_all(&[u8::from(owner.is_current())]);
            // SAFETY: SIGKILL ends the child at once, without its handlers or destructors, and `_exit` is
            // never reached.
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
                libc::_exit(1);
            }
        }
        assert!(child > 0, "fork failed");
        drop(writer);
        let mut status = 0;
        // SAFETY: `child` is this process's child, and `status` is a valid out-parameter.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        let mut current = [1];
        reader.read_exact(&mut current).unwrap();
        assert_eq!(current, [0], "the child took its parent's connection for its own");
        assert!(owner.is_current());
    }
}
