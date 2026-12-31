// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The scripted server of messages that come behind their length.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use truenas_testkit::framed::{Server, message};

/// The doc of `message`: the length is four bytes in big-endian order and does not count itself.
#[test]
fn where_a_message_ends() {
    let mut bytes = &b"\x00\x00\x00\x02ab\x00\x00\x00\x00\x00\x00\x00\x02c"[..];
    assert_eq!(message(&mut bytes).as_deref(), Some(&b"ab"[..]));
    assert_eq!(message(&mut bytes).as_deref(), Some(&b""[..]));
    assert_eq!(message(&mut bytes), None);
}

/// The doc of `Server`: it counts its connections, and closes one once a message is answered with false.
#[test]
fn connections_are_counted_and_closed() {
    let server = Server::new(|message, stream| {
        stream.write_all(message).unwrap();
        message != b"bye"
    });
    let mut first = UnixStream::connect(server.path()).unwrap();
    first
        .write_all(b"\x00\x00\x00\x02hi\x00\x00\x00\x03bye\x00\x00\x00\x02hi")
        .unwrap();
    let mut answered = Vec::new();
    let _ = first.read_to_end(&mut answered);
    assert_eq!(answered, b"hibye");
    let mut second = UnixStream::connect(server.path()).unwrap();
    second.write_all(b"\x00\x00\x00\x02hi").unwrap();
    second.read_exact(&mut [0; 2]).unwrap();
    assert_eq!(server.connections(), 2);
}
