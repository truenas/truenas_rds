// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The module through glibc. Each test compiles `nss.c`, which makes the module the one service of the
//! `passwd`, `group` and `initgroups` databases of its process, and runs the case of the test's name against
//! a scripted daemon. The program holds that its case leaves as many sockets open as it found, and each test
//! then holds what the daemon was asked.

use std::path::Path;
use std::sync::LazyLock;

use truenas_dsd_client::Group;
use truenas_testkit::dsd::Daemon;
use truenas_testkit::library::{compiled, installed, succeeds};

static MEMBERS: LazyLock<Vec<String>> =
    LazyLock::new(|| (0..20_000).map(|number| format!("member{number:05}")).collect());

fn big() -> Group<'static> {
    Group {
        domain: "ad.test",
        name: "big",
        gid: 70000,
        sid: None,
        uuid: None,
        members: MEMBERS.iter().map(String::as_str).collect(),
    }
}

fn run(case: &str) -> Vec<String> {
    let installed = installed("libtruenas_dsd_nss.so", &["libnss_truenas_dsd.so.2"]);
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/nss.c");
    let daemon = Daemon::new([big()]);
    let mut program = compiled(&source, &installed, &[]);
    succeeds(program.arg(daemon.path()).arg(case));
    let asked = daemon.asked();
    assert_eq!(daemon.connections(), asked.len());
    asked
}

/// getpwnam(3): a user by name and by uid, and `ERANGE` for a buffer that is one byte too small.
#[test]
fn users() {
    let ann = "the user named AD\\ann";
    assert_eq!(
        run("users"),
        [
            ann,
            "the user of id 4294967294",
            "the user named cy",
            "the user of id 11104",
            "the user named di",
            "the user of id 1",
            ann,
            ann,
        ]
    );
}

/// getgrnam(3): a group by name and by gid. The group that a buffer was too small for is asked for once,
/// unless another group is asked for in between.
#[test]
fn groups() {
    let staff = "the group named AD\\staff";
    let admins = "the group of id 10512";
    assert_eq!(
        run("groups"),
        [
            staff,
            admins,
            "the group of id 3000",
            "the group named AD\\ann",
            "the group of id 1",
            staff,
            staff,
            admins,
            staff,
        ]
    );
}

/// getgrnam(3): the call that brings its own buffer comes back with larger ones until the group fits, and
/// the daemon is asked once.
#[test]
fn a_large_group() {
    assert_eq!(
        run("a_large_group"),
        ["the group named big", "the group of id 70000"]
    );
}

/// getgrouplist(3): the gids of a user's groups stand behind the one that the caller passes. A user of
/// `/etc/passwd` is not asked for.
#[test]
fn gids() {
    let ann = "the gids of the user named AD\\ann";
    assert_eq!(
        run("gids"),
        [
            ann,
            ann,
            "the gids of the user named AD\\bo",
            "the gids of the user named AD\\bo",
            "the gids of the user named cy",
            "the gids of the user named di",
            "the gids of the user named Unasked",
        ]
    );
}

/// getpwent(3) and getgrent(3): a listing asks for each page once, and a call with a buffer that is too
/// small asks for none.
#[test]
fn listings() {
    let users = ["users after \"\"", "users after \"AD\\\\bo\""];
    let groups = ["groups after \"\"", "groups after \"AD\\\\staff\""];
    assert_eq!(
        run("listings"),
        [
            users[0], users[1], users[0], users[0], users[0], groups[0], groups[1], groups[0], groups[0]
        ]
    );
}

/// The table in the crate's doc. A listing goes on once its page can be had.
#[test]
fn failures() {
    let names = [
        "Unavailable",
        "Stopping",
        "Unasked",
        "Ambiguous",
        "Unconfirmed",
        "BadVersion",
        "BadRequest",
        "BadArgument",
        "Failed",
        "TooLarge",
        "closed",
        "garbled",
        "newer",
    ];
    let mut asked: Vec<String> = names
        .iter()
        .flat_map(|name| {
            [
                format!("the user named {name}"),
                format!("the group named {name}"),
            ]
        })
        .collect();
    let ann = "the user of id 11104".to_owned();
    asked.extend([ann.clone(), "users after \"\"".to_owned(), ann]);
    assert_eq!(run("failures"), asked);
}

/// The crate's doc: a call that the daemon does not answer ends as `ETIMEDOUT`, 10 seconds after it began.
#[test]
fn a_silent_daemon() {
    assert_eq!(
        run("a_silent_daemon"),
        ["the user named silent", "the user of id 11104"]
    );
}

/// fork(2): the child goes on with the listing of the thread that forked, and asks over connections of its
/// own.
#[test]
fn a_child() {
    assert_eq!(
        run("a_child"),
        [
            "the user of id 11104",
            "users after \"\"",
            "the group of id 10513"
        ]
    );
}

/// pthread_cancel(3): a cancellation that is pending when a thread calls the module acts once the call has
/// returned with its answer. The program calls the module's own function, so that no code of glibc stands
/// between the cancellation and the call. It loads `libgcc_s.so.1` before it starts the thread, since glibc
/// loads that library for a process's first cancellation and abandons a list of its loader where the process
/// has a second thread by then.
#[test]
fn a_cancelled_thread() {
    assert_eq!(run("a_cancelled_thread"), ["the user of id 11104"]);
}

/// The crate's doc: what a thread keeps is its own. Each of four threads asks twenty times, and a thread asks
/// once for the group that its buffer was too small for first, whatever the others ask meanwhile.
#[test]
fn threads() {
    let mut asked = run("threads");
    asked.sort();
    let counted: Vec<(&str, usize)> = asked
        .chunk_by(|one, other| one == other)
        .map(|same| (same[0].as_str(), same.len()))
        .collect();
    assert_eq!(
        counted,
        [
            ("the gids of the user named AD\\ann", 80),
            ("the group named AD\\staff", 40),
            ("the group of id 10512", 40),
            ("the user named AD\\bo", 40),
            ("the user of id 11104", 40),
        ]
    );
}
