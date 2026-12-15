// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The secrets file's passwords across `fork()`.

#![allow(unsafe_code)]

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;

use truenas_ds_cache::config::Secrets;

#[test]
fn a_forked_child_reads_no_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets");
    std::fs::write(&path, "[domain a.example]\nbind_password = first\n").unwrap();
    let secrets = Secrets::read(&path).unwrap();
    assert_eq!(secrets.password("a.example"), Some("first"));

    let mut ends = [0; 2];
    // SAFETY: `ends` is a valid out-parameter for the pipe's two descriptors.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the pipe was just made, and each of its descriptors is owned by one file alone.
    let (mut reader, mut writer) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };

    // SAFETY: the child asks for a password, writes one byte and ends by SIGKILL. It takes no lock and
    // allocates nothing.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let none = secrets.password("a.example").is_none();
        let _ = writer.write_all(&[u8::from(none)]);
        // SAFETY: SIGKILL ends the child at once, without its handlers or destructors, and `_exit` is never
        // reached.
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
    let mut answer = Vec::new();
    reader.read_to_end(&mut answer).unwrap();
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "the child did not reach its end: status {status:#x}"
    );
    assert_eq!(answer, [1], "the child read a password");
    assert_eq!(secrets.password("a.example"), Some("first"));
}
