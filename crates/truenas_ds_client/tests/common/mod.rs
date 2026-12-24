// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

pub mod sss;
pub mod winbind;

use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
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

pub fn socket_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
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
        let dir = socket_dir();
        let path = dir.path().join(socket);
        let parent = path.parent().unwrap();
        if parent != dir.path() {
            std::fs::create_dir_all(parent).unwrap();
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let listener = UnixListener::bind(&path).unwrap();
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
