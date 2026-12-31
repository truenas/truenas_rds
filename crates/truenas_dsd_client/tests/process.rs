// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The client across a `fork`, under signals and in a process without its standard descriptors.

#![allow(unsafe_code)]

use std::io::{Read, Write, pipe};
use std::os::unix::thread::JoinHandleExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use truenas_dsd_client::wire::{Answer, Outcome, Reply, encode, head};
use truenas_dsd_client::{Client, Key};
use truenas_testkit::framed::Server;

const LIMIT: Duration = Duration::from_secs(120);

fn nobody(message: &[u8]) -> Vec<u8> {
    let mut reply = Vec::new();
    let id = head(message).unwrap().id;
    encode(&Reply::to(id, Outcome::Answer(Answer::User(None))), &mut reply).unwrap();
    reply
}

fn in_a_child(run: impl FnOnce() -> bool) -> bool {
    let (mut reader, mut writer) = pipe().unwrap();

    // SAFETY: the child makes one call through a client, writes one byte and ends by SIGKILL. The allocator's
    // locks, which glibc resets in a child, are the only ones that it takes and another thread may hold.
    let child = unsafe { libc::fork() };
    if child == 0 {
        let held = run();
        let _ = writer.write_all(&[u8::from(held)]);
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
    let mut held = [0];
    reader.read_exact(&mut held).unwrap();
    held == [1]
}

#[test]
fn a_child_opens_a_connection_of_its_own() {
    let daemon = Server::new(|message, stream| stream.write_all(&nobody(message)).is_ok());
    let mut client = Client::new(daemon.path(), LIMIT);
    client.user(Key::Id(1)).unwrap();

    let answered = in_a_child(|| matches!(client.user(Key::Id(1)), Ok(None)));
    assert!(answered, "the child's call failed");
    assert_eq!(daemon.connections(), 2);
    client.user(Key::Id(1)).unwrap();
    assert_eq!(daemon.connections(), 2);
}

/// socket(2): a new socket takes the lowest descriptor that is free. The child closes descriptors 0, 1 and 2,
/// and they are still closed while its connection is open.
#[test]
fn a_connection_keeps_off_the_standard_descriptors() {
    let daemon = Server::new(|message, stream| stream.write_all(&nobody(message)).is_ok());
    let mut client = Client::new(daemon.path(), LIMIT);
    let kept_off = in_a_child(|| {
        for descriptor in 0..3 {
            // SAFETY: nothing that the child runs after this uses its standard descriptors.
            unsafe { libc::close(descriptor) };
        }
        let answered = matches!(client.user(Key::Id(1)), Ok(None));
        // SAFETY: `F_GETFD` reads the flags of a descriptor and takes no pointer.
        answered && (0..3).all(|descriptor| unsafe { libc::fcntl(descriptor, libc::F_GETFD) } == -1)
    });
    assert!(kept_off);
    assert_eq!(daemon.connections(), 1);
}

static SIGNALS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn count(_: libc::c_int) {
    SIGNALS.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn a_signal_does_not_end_a_call() {
    // SAFETY: a zeroed `sigaction` is a valid one, with no flags and an empty mask.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = count as extern "C" fn(libc::c_int) as usize;
    // SAFETY: `action` is initialized, and its handler only adds to an atomic number.
    let set = unsafe { libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()) };
    assert_eq!(set, 0);

    let daemon = Server::new(|message, stream| {
        let before = SIGNALS.load(Ordering::SeqCst);
        while SIGNALS.load(Ordering::SeqCst) < before + 3 {
            thread::sleep(Duration::from_millis(1));
        }
        stream.write_all(&nobody(message)).is_ok()
    });
    let path = daemon.path();
    let caller = thread::spawn(move || {
        Client::new(path, LIMIT)
            .user(Key::Id(1))
            .map(|user| user.is_none())
    });
    while !caller.is_finished() {
        // SAFETY: the thread is not joined yet, so its handle is valid.
        unsafe { libc::pthread_kill(caller.as_pthread_t(), libc::SIGUSR1) };
        thread::sleep(Duration::from_millis(5));
    }
    assert!(caller.join().unwrap().unwrap());
}
