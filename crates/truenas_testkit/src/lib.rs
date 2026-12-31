// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Named checks for the live suites. A live suite runs its steps one after another in a single test, so
//! libtest names only the suite. [`check!`] runs a step and prints its outcome on a line of its own, as
//! libtest prints a test. [`ignored!`] prints a step or a suite that did not run, with the reason, and
//! [`skipped`] prints a test that did not run.
//!
//! The lines go straight to stderr, past libtest's capture, so a log shows them whether or not the test
//! passes. A name is the package, the test target and the step, such as `truenas_testkit::lines::adds`.
//!
//! The crate also holds what the suites share. `event_loop`, under the feature of that name, makes loops for
//! the tests of the clients and turns them until an answer comes. [`xorshift`] makes a corpus from a seed,
//! and [`under_memcheck`] says whether valgrind runs the process. [`hex`] reads bytes written in hexadecimal,
//! and [`dns_name`] writes a name as the labels of a DNS message. [`ber_message`] reads a message of X.690
//! off a stream, and [`tlv`] writes an element of X.690. [`http_request`] reads a request of HTTP/1.1 off a
//! stream, and [`hole`] fills the accept queue of a listener, so that a connect there goes unanswered.
//! [`framed`] serves a Unix socket whose messages come behind their length, and `dsd`, under the feature of
//! that name, is a scripted `truenas_dsd`. [`library`] finds the shared library that a package builds and
//! runs C programs over it. [`kdc`] runs a realm of MIT Kerberos of a test's own, and [`samba`] a Samba AD
//! DC. `live`, under the feature of that name, holds what the live suites share, and `tls`, under its own,
//! makes the keys and certificates of the suites' TLS servers. [`skip!`] skips a suite that cannot run unless
//! its gate is set.
//!
//! ```
//! let sum = truenas_testkit::check!("adds", || 2 + 2);
//! assert_eq!(sum, 4);
//! ```

#![forbid(unsafe_code)]

#[cfg(feature = "dsd")]
pub mod dsd;
#[cfg(feature = "event_loop")]
pub mod event_loop;
pub mod framed;
pub mod kdc;
pub mod library;
#[cfg(feature = "live")]
pub mod live;
pub mod samba;
#[cfg(feature = "tls")]
pub mod tls;

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::time::Duration;

/// The next value of Marsaglia's xorshift generator of 32 bits, with the shifts 13, 17 and 5, for a corpus
/// that a test makes from a seed.
pub fn xorshift(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

/// The gate that says a run is native, so that no test skips there as one does under memcheck.
pub const NATIVE: &str = "TRUENAS_REQUIRE_NATIVE";

/// Whether the process runs under valgrind, whose preloaded library shows in the process's maps. Where
/// [`NATIVE`] is `1`, valgrind is refused with a panic, so a test that skips under memcheck fails in a run
/// that is meant to be native.
pub fn under_memcheck() -> bool {
    let traced = std::fs::read_to_string("/proc/self/maps").is_ok_and(|maps| maps.contains("vgpreload"));
    native_check(traced, std::env::var_os(NATIVE).as_deref());
    traced
}

fn native_check(traced: bool, gate: Option<&std::ffi::OsStr>) {
    assert!(
        !traced || gate.is_none_or(|value| value != "1"),
        "{NATIVE} is set, but valgrind runs the process"
    );
}

/// The bytes that `text` spells in pairs of hexadecimal digits, with any whitespace between the pairs. Text
/// of anything else panics.
pub fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|at| {
            let pair = digits.get(at..at + 2).expect("pairs of hexadecimal digits");
            u8::from_str_radix(pair, 16).expect("pairs of hexadecimal digits")
        })
        .collect()
}

/// `name` as RFC 1035 §3.1 writes a domain name, each label as its length and its bytes, ended by the empty
/// label of the root. A dot at the end of `name` adds nothing, and so does an empty name.
pub fn dns_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

/// One message of X.690 §8.1 read off `stream`, whose identifier is one octet and whose length is definite,
/// in the short or the long form of §8.1.3. `None` stands for a stream that ends or fails before the message
/// does.
pub fn ber_message(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut message = vec![0; 2];
    stream.read_exact(&mut message).ok()?;
    let length = match message[1] {
        short @ 0..0x80 => usize::from(short),
        long => {
            let mut octets = vec![0; usize::from(long & 0x7f)];
            stream.read_exact(&mut octets).ok()?;
            message.extend(&octets);
            octets
                .iter()
                .fold(0, |length, octet| length << 8 | usize::from(*octet))
        }
    };
    let contents = message.len();
    message.resize(contents + length, 0);
    stream.read_exact(&mut message[contents..]).ok()?;
    Some(message)
}

/// The element of X.690 §8.1 whose identifier is the one octet `tag` and whose contents are `contents`. Its
/// length is in the short form of §8.1.3.4 below 128 octets, and in the long form of §8.1.3.5 with one or two
/// octets above that. Contents of 65536 octets or more panic.
pub fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut element = vec![tag];
    match contents.len() {
        length @ 0..0x80 => element.push(length as u8),
        length @ 0x80..0x100 => element.extend([0x81, length as u8]),
        length @ 0x100..0x1_0000 => element.extend([0x82, (length >> 8) as u8, length as u8]),
        length => panic!("a length of {length}"),
    }
    element.extend(contents);
    element
}

/// One HTTP/1.1 request of RFC 9112 §2.1 read off `stream`, as the text of its head with the empty line
/// that ends it, and its body. The body is as long as the Content-Length field gives (§6.2), and empty
/// without one. A field's name matches in any case (RFC 9110 §5.1). `None` stands for a stream that ends or
/// fails before the request does, and for a length that is not a number.
pub fn http_request(stream: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut head = Vec::new();
    let mut octet = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut octet).ok()?;
        head.push(octet[0]);
    }
    let head = String::from_utf8_lossy(&head).into_owned();
    let length = head
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("Content-Length"));
    let length = match length {
        Some((_, value)) => value.trim().parse().ok()?,
        None => 0,
    };
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some((head, body))
}

/// A listener at `address` and `port` whose queue of pending connections is full, with the connections that
/// fill it. While both are held, listen(2) has the listener ignore each further connection request, so a
/// connect there is not answered.
pub fn hole(address: impl Into<IpAddr>, port: u16) -> (TcpListener, Vec<TcpStream>) {
    let listener = TcpListener::bind((address.into(), port)).expect("a listener");
    let at = listener.local_addr().expect("the listener's address");
    let mut queued = Vec::new();
    loop {
        match TcpStream::connect_timeout(&at, Duration::from_millis(200)) {
            Ok(stream) => queued.push(stream),
            Err(err) if err.kind() == ErrorKind::TimedOut => return (listener, queued),
            Err(err) => panic!("filling the accept queue at {at}: {err}"),
        }
        assert!(queued.len() <= 1024, "the accept queue at {at} never filled");
    }
}

/// Print `test <name> ... <outcome>`, as libtest prints a test's outcome.
pub fn line(name: &str, outcome: &str) {
    let _ = writeln!(std::io::stderr().lock(), "test {name} ... {outcome}");
}

/// Print the test that the calling thread runs as ignored, with the reason `why`, as [`ignored!`] prints a
/// step. The name is the package that cargo runs, the test target that the binary was built from and the test
/// that libtest named the thread for.
pub fn skipped(why: &str) {
    let package = std::env::var("CARGO_PKG_NAME").ok();
    let target = std::env::args_os().next().and_then(|binary| {
        let name = Path::new(&binary).file_name()?.to_string_lossy().into_owned();
        Some(match name.rsplit_once('-') {
            Some((target, _)) => target.to_owned(),
            None => name,
        })
    });
    let thread = std::thread::current();
    let parts = [package.as_deref(), target.as_deref(), thread.name()];
    let name: Vec<&str> = parts.into_iter().flatten().collect();
    line(&name.join("::"), &format!("ignored, {why}"));
}

/// Run `body` as the check `name` and give back what it returned, after printing `ok`. A panic in `body` is
/// printed as `FAILED` and then resumed, so the test fails as it would without the check.
pub fn run<T>(name: &str, body: impl FnOnce() -> T) -> T {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(value) => {
            line(name, "ok");
            value
        }
        Err(payload) => {
            line(name, "FAILED");
            panic::resume_unwind(payload)
        }
    }
}

/// Run `$body` as the step `$step` of the calling suite, named for the suite's package and test target.
#[macro_export]
macro_rules! check {
    ($step:expr, $body:expr) => {
        $crate::run(
            &format!(
                "{}::{}::{}",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_CRATE_NAME"),
                $step
            ),
            $body,
        )
    };
}

/// Print the step `$step` of the calling suite as ignored, with `$reason`. Without a step, the whole suite is
/// printed as ignored.
#[macro_export]
macro_rules! ignored {
    ($step:expr, $reason:expr) => {
        $crate::line(
            &format!(
                "{}::{}::{}",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_CRATE_NAME"),
                $step
            ),
            &format!("ignored, {}", $reason),
        )
    };
    ($reason:expr) => {
        $crate::line(
            &format!("{}::{}", env!("CARGO_PKG_NAME"), env!("CARGO_CRATE_NAME")),
            &format!("ignored, {}", $reason),
        )
    };
}

/// Skip the suite with the reason `why`, as [`ignored!`] prints it, unless the environment variable `gate` is
/// `1`, under which the suite fails instead.
#[macro_export]
macro_rules! skip {
    ($gate:expr, $why:expr $(,)?) => {{
        let gate: &str = $gate;
        let why = $why;
        assert!(
            std::env::var_os(gate).is_none_or(|value| value != "1"),
            "{gate} is set and the suite cannot run: {why}"
        );
        $crate::ignored!(why);
    }};
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    /// [`super::under_memcheck`]: a run that the gate calls native refuses valgrind, and any other run takes
    /// it.
    #[test]
    fn a_native_run_refuses_valgrind() {
        let native = Some(OsStr::new("1"));
        super::native_check(false, native);
        super::native_check(true, None);
        super::native_check(true, Some(OsStr::new("0")));
        let refused = std::panic::catch_unwind(|| super::native_check(true, native));
        assert!(refused.is_err());
    }
}
