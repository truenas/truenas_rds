// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A client used across `fork()` against a scripted winbindd.

#![allow(unsafe_code)]

mod common;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;

use common::{Answer, winbind};
use truenas_ds_client::{Backend, Client};

#[test]
fn a_child_opens_a_connection_of_its_own() {
    use winbind::{response, text_at, u32_at};
    let fake = winbind::Fake::answering(|request| match request.command() {
        1 => {
            let bytes = text_at(response(2, b""), 8, "DOM\\alice");
            Answer::Bytes(u32_at(u32_at(bytes, 520, 70001), 524, 70513))
        }
        other => panic!("unexpected command {other}"),
    });
    let mut client = Client::connect_as(Backend::Winbind, fake.dir(), fake.uid()).unwrap();
    client.user_by_name("DOM\\alice").unwrap().unwrap();

    let mut ends = [0; 2];
    // SAFETY: `ends` is a valid out-parameter for the pipe's two descriptors.
    assert_eq!(unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    // SAFETY: the pipe was just made, and each of its descriptors is owned by one file alone.
    let (mut reader, mut writer) = unsafe { (File::from_raw_fd(ends[0]), File::from_raw_fd(ends[1])) };

    // SAFETY: the child makes one request through the client, writes one byte and ends by SIGKILL. The
    // allocator's locks, which glibc resets in a child, are the only ones it takes that another thread may
    // hold.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let answered = matches!(client.user_by_name("DOM\\alice"), Ok(Some(_)));
        let _ = writer.write_all(&[u8::from(answered)]);
        // SAFETY: SIGKILL ends the child at once, without its handlers or destructors, and `_exit` is never
        // reached.
        unsafe {
            libc::kill(libc::getpid(), libc::SIGKILL);
            libc::_exit(1);
        }
    }
    assert!(child > 0, "fork failed");
    drop(writer);
    drop(client);
    let mut status = 0;
    // SAFETY: `child` is this process's child, and `status` is a valid out-parameter.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "the child ended otherwise: {status:#x}"
    );
    let mut answered = [0];
    reader.read_exact(&mut answered).unwrap();
    assert_eq!(answered, [1], "the child's lookup failed");
    assert_eq!(fake.connections(), 2);
    let pids: Vec<u32> = fake
        .seen()
        .iter()
        .filter(|request| request.command() == 1)
        .map(|request| request.pid())
        .collect();
    assert_eq!(pids, [std::process::id(), child as u32]);
}
