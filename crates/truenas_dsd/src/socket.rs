// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt::Display;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const SHARED: u32 = 0o755;
const PRIVATE: u32 = 0o700;
const OTHERS_WRITE: u32 = 0o022;
const OTHERS: u32 = 0o077;
const CLOSED: &str = "private";

#[derive(Debug)]
pub struct Claim {
    request: PathBuf,
    control: PathBuf,
    _lock: File,
}

impl Claim {
    pub fn new(run_dir: &Path) -> Result<Claim, String> {
        let own = own_uid()?;
        directory(run_dir, SHARED, OTHERS_WRITE, own)?;
        let private = run_dir.join(CLOSED);
        directory(&private, PRIVATE, OTHERS, own)?;
        let lock = private.join("lock");
        let held = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock)
            .map_err(|err| at(&lock, err))?;
        held.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => at(&lock, "another daemon holds it"),
            TryLockError::Error(err) => at(&lock, err),
        })?;
        let (request, control) = (request(run_dir), control(run_dir));
        remove_socket(&request)?;
        remove_socket(&control)?;
        Ok(Claim {
            request,
            control,
            _lock: held,
        })
    }

    pub fn request(&self) -> &Path {
        &self.request
    }

    pub fn control(&self) -> &Path {
        &self.control
    }

    pub fn admit(&self) -> Result<(), String> {
        for (path, mode) in [(&self.control, 0o600), (&self.request, 0o666)] {
            fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|err| at(path, err))?;
        }
        Ok(())
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let _ = remove_socket(&self.request);
        let _ = remove_socket(&self.control);
    }
}

fn request(run_dir: &Path) -> PathBuf {
    run_dir.join("request")
}

pub fn control(run_dir: &Path) -> PathBuf {
    run_dir.join(CLOSED).join("control")
}

pub fn own_uid() -> Result<u32, String> {
    let own = Path::new("/proc/self");
    fs::metadata(own).map(|own| own.uid()).map_err(|err| at(own, err))
}

fn directory(path: &Path, mode: u32, refused: u32, own: u32) -> Result<(), String> {
    match DirBuilder::new().mode(mode).create(path) {
        Ok(()) => fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|err| at(path, err))?,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => return Err(at(path, err)),
    }
    let found = fs::symlink_metadata(path).map_err(|err| at(path, err))?;
    if !found.is_dir() {
        return Err(at(path, "it is no directory"));
    }
    if found.uid() != own {
        return Err(at(path, format!("it belongs to uid {}", found.uid())));
    }
    if found.mode() & refused != 0 {
        return Err(at(
            path,
            format!("its mode {:o} lets other users in", found.mode() & 0o7777),
        ));
    }
    Ok(())
}

fn remove_socket(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_socket() => fs::remove_file(path).map_err(|err| at(path, err)),
        Ok(_) => Err(at(path, "it is there and is no socket")),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(at(path, err)),
    }
}

pub fn at(path: &Path, why: impl Display) -> String {
    format!("{}: {why}", path.display())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use truenas_dsd_client::SOCKET;

    use super::*;
    use crate::options::Options;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn a_client_asks_at_the_default_run_dir() {
        assert_eq!(request(&Options::default().run_dir), Path::new(SOCKET));
    }

    #[test]
    fn the_modes_of_what_it_makes() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let claim = Claim::new(&run).unwrap();
        assert_eq!(claim.request(), run.join("request"));
        assert_eq!(claim.control(), run.join("private/control"));
        assert_eq!((mode(&run), mode(&run.join("private"))), (0o755, 0o700));
        let _sockets = [
            UnixListener::bind(claim.request()).unwrap(),
            UnixListener::bind(claim.control()).unwrap(),
        ];
        claim.admit().unwrap();
        assert_eq!((mode(claim.request()), mode(claim.control())), (0o666, 0o600));
        drop(claim);
        assert!(!run.join("request").exists() && !run.join("private/control").exists());
    }

    #[test]
    fn one_daemon_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let first = Claim::new(dir.path()).unwrap();
        let _bound = UnixListener::bind(first.request()).unwrap();
        let refused = Claim::new(dir.path()).unwrap_err();
        assert!(refused.contains("another daemon holds it"), "{refused}");
        assert!(first.request().exists());
        drop(first);
        Claim::new(dir.path()).unwrap();
    }

    #[test]
    fn a_stale_socket_is_replaced_and_any_other_file_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let request = dir.path().join("request");
        drop(UnixListener::bind(&request).unwrap());
        assert!(request.exists());
        drop(Claim::new(dir.path()).unwrap());
        assert!(!request.exists());
        fs::write(&request, b"kept").unwrap();
        assert!(Claim::new(dir.path()).unwrap_err().contains("is no socket"));
        assert_eq!(fs::read(&request).unwrap(), b"kept");
    }

    #[test]
    fn a_directory_that_others_can_change_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for open in [0o775, 0o757, 0o1777] {
            chmod(dir.path(), open);
            assert!(Claim::new(dir.path()).is_err(), "{open:o}");
        }
        chmod(dir.path(), 0o755);
        drop(Claim::new(dir.path()).unwrap());
        chmod(&dir.path().join("private"), 0o750);
        assert!(Claim::new(dir.path()).is_err());
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        assert!(Claim::new(&file).unwrap_err().contains("no directory"));
        assert!(directory(dir.path(), SHARED, OTHERS_WRITE, own_uid().unwrap() + 1).is_err());
    }
}
