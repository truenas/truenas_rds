// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine passwords that the account's drivers send, against the allocator of the test's own thread.

#![allow(unsafe_code)]

mod peer;

use std::alloc::{GlobalAlloc, Layout, System};
use std::borrow::Cow;
use std::cell::Cell;
use std::net::SocketAddr;
use std::thread::JoinHandle;
use std::time::Duration;

use truenas_ad::client::Directory;
use truenas_ad::computer::{Computer, ComputerAccount};
use truenas_dns::client::Resolver;
use truenas_ldap::ResultCode;
use truenas_ldap::client::{Ldap, Loop, Url};
use truenas_ldap::message::{LdapResult, Message, Op, PartialAttribute, SearchResultEntry};
use truenas_testkit::event_loop::{new_loop, turn_until, wait};

const NAS1: &str = "CN=NAS1,CN=Computers,DC=ad,DC=test";

const LENGTH: usize = 2045;

const RUN: usize = 16;

const NEW: &[u8] = b"Zq7#";

const OLD: &[u8] = b"Wk4%";

const UNITS: [&[u8]; 4] = [NEW, b"Z\x00q\x007\x00#\x00", OLD, b"W\x00k\x004\x00%\x00"];

thread_local! {
    static WATCHING: Cell<bool> = const { Cell::new(false) };
    static HELD: Cell<usize> = const { Cell::new(0) };
    static ZEROED: Cell<usize> = const { Cell::new(0) };
}

fn holds(block: &[u8], unit: &[u8]) -> bool {
    (0..unit.len()).any(|phase| {
        let run: [u8; RUN] = std::array::from_fn(|at| unit[(phase + at) % unit.len()]);
        block.windows(RUN).any(|window| window == run)
    })
}

fn tally(block: &[u8]) {
    let count = if UNITS.iter().any(|unit| holds(block, unit)) {
        &HELD
    } else if block.len() == 2 * (LENGTH + 2) && block.iter().all(|byte| *byte == 0) {
        &ZEROED
    } else {
        return;
    };
    let _ = count.try_with(|count| count.set(count.get() + 1));
}

struct Watch;

// SAFETY: each call passes to the system allocator. `alloc` zeroes every block, so `dealloc` reads only bytes
// that are initialized, of a block that stays allocated with `layout` until it is freed.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantees for `alloc` pass through.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.align() == 1 && WATCHING.try_with(Cell::get).unwrap_or(false) {
            // SAFETY: the block is allocated with `layout` until it is freed below, and `alloc` zeroed it.
            tally(unsafe { std::slice::from_raw_parts(ptr, layout.size()) });
        }
        // SAFETY: the caller's guarantees for `dealloc` pass through.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Watch = Watch;

fn value(name: &'static str, value: &'static [u8]) -> PartialAttribute<'static> {
    PartialAttribute {
        name: Cow::Borrowed(name),
        values: vec![Cow::Borrowed(value)],
    }
}

fn serve() -> (SocketAddr, JoinHandle<()>) {
    peer::serve(|peer| {
        let success = || LdapResult::new(ResultCode::SUCCESS);
        while let Some(bytes) = truenas_testkit::ber_message(&mut peer.0) {
            let message = Message::decode(&bytes).unwrap();
            match message.op {
                Op::AddRequest(_) => peer.send(message.id, Op::AddResponse(success())),
                Op::ModifyRequest(modify)
                    if modify
                        .changes
                        .iter()
                        .any(|change| change.modification.name == "userPrincipalName") =>
                {
                    let refusal = LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
                    peer.send(message.id, Op::ModifyResponse(refusal));
                }
                Op::ModifyRequest(_) => peer.send(message.id, Op::ModifyResponse(success())),
                Op::SearchRequest(_) => {
                    let attributes = vec![
                        value("sAMAccountName", b"NAS1$"),
                        value("userAccountControl", b"4096"),
                        value("msDS-KeyVersionNumber", b"1"),
                    ];
                    let entry = SearchResultEntry {
                        dn: Cow::Borrowed(NAS1),
                        attributes,
                    };
                    peer.send(message.id, Op::SearchResultEntry(entry));
                    peer.send(message.id, Op::SearchResultDone(success()));
                }
                other => panic!("{other:?}"),
            }
        }
    })
}

fn password(unit: &[u8]) -> String {
    (0..LENGTH).map(|at| char::from(unit[at % unit.len()])).collect()
}

fn watched(lp: &mut Loop, what: &str, run: impl FnOnce(&mut Loop)) {
    HELD.set(0);
    ZEROED.set(0);
    WATCHING.set(true);
    run(lp);
    WATCHING.set(false);
    assert_eq!(HELD.get(), 0, "{what} freed a copy of a password with its bytes");
    assert!(
        ZEROED.get() > 0,
        "{what} freed no value of the password's length zeroed"
    );
}

/// [MS-ADTS] 3.1.1.3.1.5.1: the `unicodePwd` value of a password that a join, a rejoin, a reset or a change
/// sends is made at its final length, and every buffer of bytes that held the password is zeroed before it is
/// freed. So is the value of a rejoin whose first modify the DC refuses, which is never sent.
#[test]
fn passwords_are_burned() {
    let Some(mut lp) = new_loop() else { return };
    let (addr, server) = serve();
    let url: Url = format!("ldap://{addr}").parse().unwrap();
    let ldap: truenas_ldap::Result<Ldap> = wait(&mut lp, |lp, done| {
        Ldap::connect(lp, &Resolver::new(Vec::new()), &url, None, done);
    });
    let directory = Directory::new(ldap.unwrap(), "DC=ad,DC=test");
    let computer = Computer::new("nas1", "ad.test", "CN=Computers,DC=ad,DC=test").unwrap();
    let account = ComputerAccount {
        dn: NAS1.into(),
        account: "NAS1$".into(),
        control: 4096,
        dns_host_name: Some("nas1.ad.test".into()),
        spns: Vec::new(),
        additional_dns_host_names: Vec::new(),
        user_principal_name: None,
        enctypes: Some(24),
        kvno: 1,
        os: None,
        os_version: None,
    };
    let (new, old) = (password(NEW), password(OLD));
    watched(&mut lp, "a join", |lp| {
        let joined: truenas_ad::Result<ComputerAccount> =
            wait(lp, |lp, done| directory.join(lp, &computer, &new, done));
        joined.unwrap();
    });
    watched(&mut lp, "a rejoin", |lp| {
        let rejoined: truenas_ad::Result<ComputerAccount> = wait(lp, |lp, done| {
            directory.rejoin(lp, &account, &computer, &new, done)
        });
        rejoined.unwrap();
    });
    let mut named = computer.clone();
    named.upn = true;
    watched(&mut lp, "a refused rejoin", |lp| {
        let rejoined: truenas_ad::Result<ComputerAccount> =
            wait(lp, |lp, done| directory.rejoin(lp, &account, &named, &new, done));
        assert!(rejoined.is_err(), "{rejoined:?}");
    });
    watched(&mut lp, "a reset", |lp| {
        let reset: truenas_ad::Result<()> =
            wait(lp, |lp, done| directory.reset_password(lp, NAS1, &new, done));
        reset.unwrap();
    });
    watched(&mut lp, "a change", |lp| {
        let changed: truenas_ad::Result<()> = wait(lp, |lp, done| {
            directory.change_password(lp, NAS1, &old, &new, done)
        });
        changed.unwrap();
    });
    directory.ldap().close(&mut lp);
    turn_until(&mut lp, Duration::from_secs(10), || server.is_finished());
    server.join().unwrap();
}
