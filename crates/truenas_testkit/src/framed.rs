// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A scripted server on a Unix socket, each of whose messages comes behind its length.

use std::io::Read;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use tempfile::TempDir;

/// The next message of `stream` without its length, which is four bytes in big-endian order and does not
/// count itself. `None` stands for a stream that ends or fails before the message does.
pub fn message(stream: &mut impl Read) -> Option<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).ok()?;
    let mut message = vec![0; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut message).ok()?;
    Some(message)
}

/// A server that listens in a directory of its own for as long as the process runs.
#[derive(Debug)]
pub struct Server {
    dir: TempDir,
    connections: Arc<AtomicUsize>,
}

impl Server {
    /// Start a server that has `answer` answer each message of each connection, on a thread for each
    /// connection. The connection is closed once `answer` gives false.
    pub fn new(answer: impl Fn(&[u8], &mut UnixStream) -> bool + Send + Sync + 'static) -> Server {
        let dir = tempfile::tempdir().expect("a directory for the socket");
        let listener = UnixListener::bind(dir.path().join("socket")).expect("a socket");
        let connections = Arc::new(AtomicUsize::new(0));
        let (answer, accepted) = (Arc::new(answer), Arc::clone(&connections));
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.expect("a connection");
                accepted.fetch_add(1, Ordering::SeqCst);
                let answer = Arc::clone(&answer);
                thread::spawn(move || {
                    while message(&mut stream).is_some_and(|message| answer(&message, &mut stream)) {}
                });
            }
        });
        Server { dir, connections }
    }

    /// The path of the socket.
    pub fn path(&self) -> PathBuf {
        self.dir.path().join("socket")
    }

    /// How many connections the server has taken so far.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}
