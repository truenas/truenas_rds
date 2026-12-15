// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

pub mod sss;
pub mod winbind;

use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

pub enum Answer {
    Bytes(Vec<u8>),
    Last(Vec<u8>),
    Hang,
}

pub struct Stand<R> {
    dir: tempfile::TempDir,
    socket: &'static str,
    seen: Arc<Mutex<Vec<R>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl<R: Clone + Send + 'static> Stand<R> {
    pub fn start(
        socket: &'static str,
        read: fn(&mut UnixStream) -> Option<R>,
        mut answer: impl FnMut(&R) -> Answer + Send + 'static,
    ) -> Stand<R> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(socket);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let listener = UnixListener::bind(path).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (record, stopping) = (seen.clone(), stop.clone());
        let thread = thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let mut stream = stream.unwrap();
                while let Some(request) = read(&mut stream) {
                    record.lock().unwrap().push(request.clone());
                    match answer(&request) {
                        Answer::Bytes(bytes) => {
                            if stream.write_all(&bytes).is_err() {
                                break;
                            }
                        }
                        Answer::Last(bytes) => {
                            let _ = stream.write_all(&bytes);
                            break;
                        }
                        Answer::Hang => break,
                    }
                }
            }
        });
        Stand {
            dir,
            socket,
            seen,
            stop,
            thread: Some(thread),
        }
    }

    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    pub fn uid(&self) -> u32 {
        std::fs::metadata(self.dir.path()).unwrap().uid()
    }

    pub fn seen(&self) -> Vec<R> {
        self.seen.lock().unwrap().clone()
    }
}

impl<R> Drop for Stand<R> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(self.dir.path().join(self.socket));
        if let Some(thread) = self.thread.take()
            && let Err(panic) = thread.join()
            && !thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}
