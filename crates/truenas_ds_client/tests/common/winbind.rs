// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Read;
use std::os::unix::net::UnixStream;
use std::path::Path;

use truenas_ds_client::winbind::Client;

pub use super::Answer;
use super::Stand;

#[derive(Clone, Debug)]
pub struct Received {
    pub fixed: Vec<u8>,
    pub extra: Vec<u8>,
}

impl Received {
    pub fn command(&self) -> u32 {
        word(&self.fixed, 4)
    }

    pub fn pid(&self) -> u32 {
        word(&self.fixed, 12)
    }

    pub fn domain(&self) -> String {
        string(&self.fixed, 24, 256)
    }

    pub fn client_name(&self) -> String {
        string(&self.fixed, 280, 32)
    }

    pub fn text(&self) -> String {
        string(&self.fixed, 320, 256)
    }

    pub fn number(&self) -> u32 {
        word(&self.fixed, 320)
    }

    pub fn extra_text(&self) -> String {
        let end = self.extra.len().saturating_sub(1);
        String::from_utf8(self.extra[..end].to_vec()).unwrap()
    }
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn string(bytes: &[u8], offset: usize, len: usize) -> String {
    let field = &bytes[offset..offset + len];
    let end = field.iter().position(|b| *b == 0).unwrap();
    String::from_utf8(field[..end].to_vec()).unwrap()
}

pub struct Fake(Stand<Received>);

impl Fake {
    pub fn answering(script: impl FnMut(&Received) -> Answer + Send + 'static) -> Fake {
        Fake::speaking(33, script)
    }

    pub fn speaking(version: u32, mut script: impl FnMut(&Received) -> Answer + Send + 'static) -> Fake {
        Fake(Stand::start("pipe", read_request, move |request| {
            if request.command() == 0 {
                Answer::Bytes(u32_at(response(2, b""), 8, version))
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

    pub fn seen(&self) -> Vec<Received> {
        self.0.seen()
    }

    pub fn connections(&self) -> usize {
        self.seen().iter().filter(|r| r.command() == 0).count()
    }

    pub fn commands(&self) -> Vec<u32> {
        self.seen()
            .iter()
            .map(Received::command)
            .filter(|command| *command != 0)
            .collect()
    }
}

fn read_request(stream: &mut UnixStream) -> Option<Received> {
    let mut fixed = vec![0; 2136];
    stream.read_exact(&mut fixed).ok()?;
    let mut extra = vec![0; word(&fixed, 2128) as usize];
    stream.read_exact(&mut extra).ok()?;
    Some(Received { fixed, extra })
}

pub fn response(result: u32, extra: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 4008];
    let length = 4008 + extra.len() as u32;
    bytes[0..4].copy_from_slice(&length.to_ne_bytes());
    bytes[4..8].copy_from_slice(&result.to_ne_bytes());
    bytes.extend_from_slice(extra);
    bytes
}

pub fn ok(extra: &[u8]) -> Answer {
    Answer::Bytes(response(2, extra))
}

pub fn failed() -> Answer {
    Answer::Bytes(response(0, b""))
}

pub fn text_at(mut bytes: Vec<u8>, offset: usize, text: &str) -> Vec<u8> {
    bytes[offset..offset + text.len()].copy_from_slice(text.as_bytes());
    bytes
}

pub fn u32_at(mut bytes: Vec<u8>, offset: usize, value: u32) -> Vec<u8> {
    bytes[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    bytes
}
