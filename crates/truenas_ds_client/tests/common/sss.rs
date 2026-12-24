// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread::JoinHandle;

use truenas_ds_client::sss::{Client, Pam};

pub use super::Answer;
use super::Stand;

const GET_VERSION: u32 = 1;

pub fn pam_once(listener: UnixListener) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        while let Some(request) = read_request(&mut stream) {
            let body = match request.command {
                GET_VERSION => 3u32.to_ne_bytes().to_vec(),
                _ => words(&[0, 0]),
            };
            stream.write_all(&reply(request.command, &body)).unwrap();
            if request.command != GET_VERSION {
                return;
            }
        }
    })
}

#[derive(Clone, Debug)]
pub struct Received {
    pub command: u32,
    pub body: Vec<u8>,
}

impl Received {
    pub fn text(&self) -> String {
        let (last, text) = self.body.split_last().unwrap();
        assert_eq!(*last, 0);
        String::from_utf8(text.to_vec()).unwrap()
    }

    pub fn number(&self) -> u32 {
        u32::from_ne_bytes(self.body[..].try_into().unwrap())
    }
}

pub struct Fake(Stand<Received>);

impl Fake {
    pub fn answering(script: impl FnMut(&Received) -> Answer + Send + 'static) -> Fake {
        Fake::speaking(1, script)
    }

    pub fn speaking(version: u32, script: impl FnMut(&Received) -> Answer + Send + 'static) -> Fake {
        Fake::on("nss", version, script)
    }

    pub fn pam(script: impl FnMut(&Received) -> Answer + Send + 'static) -> Fake {
        Fake::on("private/pam", 3, script)
    }

    pub fn shared_pam(script: impl FnMut(&Received) -> Answer + Send + 'static) -> Fake {
        Fake::on("pam", 3, script)
    }

    fn on(
        socket: &'static str,
        version: u32,
        mut script: impl FnMut(&Received) -> Answer + Send + 'static,
    ) -> Fake {
        Fake(Stand::start(socket, read_request, move |request| {
            if request.command == GET_VERSION {
                Answer::Bytes(reply(GET_VERSION, &version.to_ne_bytes()))
            } else {
                script(request)
            }
        }))
    }

    pub fn dir(&self) -> &Path {
        self.0.dir()
    }

    pub fn uid(&self) -> u32 {
        self.0.uid()
    }

    pub fn connect(&self) -> Client {
        Client::connect_as(self.dir(), self.uid()).unwrap()
    }

    pub fn connect_pam(&self) -> Pam {
        Pam::connect_as(self.dir(), self.uid()).unwrap()
    }

    pub fn seen(&self) -> Vec<Received> {
        self.0.seen()
    }

    pub fn connections(&self) -> usize {
        let seen = self.seen();
        seen.iter().filter(|r| r.command == GET_VERSION).count()
    }

    pub fn commands(&self) -> Vec<u32> {
        self.seen()
            .iter()
            .map(|request| request.command)
            .filter(|command| *command != GET_VERSION)
            .collect()
    }
}

fn read_request(stream: &mut UnixStream) -> Option<Received> {
    let mut header = [0; 16];
    stream.read_exact(&mut header).ok()?;
    let word = |at: usize| u32::from_ne_bytes(header[at..at + 4].try_into().unwrap());
    let mut body = vec![0; word(0) as usize - 16];
    stream.read_exact(&mut body).ok()?;
    Some(Received {
        command: word(4),
        body,
    })
}

pub fn reply(command: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(16 + body.len() as u32).to_ne_bytes());
    bytes.extend_from_slice(&command.to_ne_bytes());
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(body);
    bytes
}

pub fn refusal(command: u32, errno: u32) -> Vec<u8> {
    let mut bytes = reply(command, b"");
    bytes[8..12].copy_from_slice(&errno.to_ne_bytes());
    bytes
}

pub fn results(count: u32, data: &[u8]) -> Vec<u8> {
    let mut body = count.to_ne_bytes().to_vec();
    body.extend_from_slice(&[0; 4]);
    body.extend_from_slice(data);
    body
}

pub fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_ne_bytes()).collect()
}

pub fn passwd_entry(uid: u32, gid: u32, strings: [&str; 5]) -> Vec<u8> {
    let mut entry = words(&[uid, gid]);
    for string in strings {
        entry.extend_from_slice(string.as_bytes());
        entry.push(0);
    }
    entry
}

pub fn group_entry(gid: u32, name: &str, members: &[&str]) -> Vec<u8> {
    let mut entry = words(&[gid, members.len() as u32]);
    for string in [name, "*"].iter().chain(members) {
        entry.extend_from_slice(string.as_bytes());
        entry.push(0);
    }
    entry
}
