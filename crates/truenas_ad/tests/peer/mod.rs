// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::JoinHandle;

use truenas_ldap::message::{Message, Op};

pub struct Peer(pub TcpStream);

impl Peer {
    pub fn request(&mut self) -> Vec<u8> {
        truenas_testkit::ber_message(&mut self.0).expect("a request")
    }

    pub fn send(&mut self, id: i32, op: Op<'_>) {
        let message = Message {
            id,
            op,
            controls: Vec::new(),
        };
        self.0.write_all(&message.encode()).unwrap();
    }

    pub fn quiet(&mut self) {
        let mut rest = Vec::new();
        self.0.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty(), "asked for more: {rest:02x?}");
    }
}

pub fn serve(script: impl FnOnce(&mut Peer) + Send + 'static) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        script(&mut Peer(stream));
    });
    (addr, server)
}
