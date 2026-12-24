// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::types::{Dc, Domain, DomainInfo, Info, Name, SidType};
use super::wire::{RESPONSE_LEN, Reply, Request, VERSION};
use crate::error::{Error, Result};
use crate::link::Link;
use crate::types::{Group, Passwd, Sid, UnixId};

/// The directory of winbindd's socket in Debian's build of Samba.
pub const DEFAULT_DIR: &str = "/run/samba/winbindd";

const SOCKET_NAME: &str = "pipe";

const MAP_BATCH: usize = 512;

const ENTRY_BATCH: u32 = 500;

/// A connection to winbindd.
///
/// winbindd closes connections that sit idle once it has too many, so a
/// call that finds its connection closed opens another, once, and asks
/// again. A call that fails with [`Error::Io`] leaves none, and the next
/// call opens one.
///
/// A lookup the daemon does not answer is `Ok(None)`. winbindd reports a
/// name it does not know and a domain it could not ask the same way, so
/// `None` is not proof that the name is gone: [`domains`](Self::domains)
/// says whether the domain was reachable.
#[derive(Debug)]
pub struct Client {
    link: Link,
    name: String,
}

impl Client {
    /// Connect to winbindd at [`DEFAULT_DIR`].
    pub fn local() -> Result<Client> {
        Client::connect(DEFAULT_DIR)
    }

    /// Connect to the winbindd whose socket directory is `dir`. The
    /// directory and the socket must belong to root.
    ///
    /// A daemon that is not running fails here with [`Error::Io`]:
    /// `NotFound` for no socket, `ConnectionRefused` for a stale one.
    pub fn connect(dir: impl AsRef<Path>) -> Result<Client> {
        Client::connect_as(dir, 0)
    }

    /// Connect as [`connect`](Self::connect) does, to a daemon running as
    /// the user `uid`.
    pub fn connect_as(dir: impl AsRef<Path>, uid: u32) -> Result<Client> {
        let mut client = Client {
            link: Link::new(dir.as_ref(), SOCKET_NAME, uid),
            name: process_name(),
        };
        let (pid, name) = (std::process::id(), client.name.as_str());
        client
            .link
            .request(true, |stream| greet(stream, pid, name), |_| Ok(()))?;
        Ok(client)
    }

    /// The wait for the daemon to take a request or send a reply, which is
    /// thirty seconds by default. `None` waits without limit. A lookup that has
    /// to reach a domain controller can take that long. A wait of zero is
    /// refused.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.link.set_timeout(timeout)
    }

    /// Whether the daemon answers.
    pub fn ping(&mut self) -> Result<()> {
        self.command(Request::ping(), |_| Ok(()))
    }

    /// The daemon's name separator and version.
    pub fn info(&mut self) -> Result<Info> {
        self.command(Request::info(), |reply| reply.info())
    }

    /// The host's NetBIOS name.
    pub fn netbios_name(&mut self) -> Result<String> {
        self.command(Request::netbios_name(), |reply| reply.name())
    }

    /// The name of the domain the host is a member of.
    pub fn domain_name(&mut self) -> Result<String> {
        self.command(Request::domain_name(), |reply| reply.name())
    }

    /// Every domain the daemon knows, with its trust and whether it is
    /// reachable.
    pub fn domains(&mut self) -> Result<Vec<Domain>> {
        self.command(Request::list_domains(), |reply| reply.domains())
    }

    /// What the daemon knows of the domain `domain`, or `None` for one it
    /// does not know.
    pub fn domain_info(&mut self, domain: &str) -> Result<Option<DomainInfo>> {
        self.lookup(Request::domain_info(domain)?, |reply| reply.domain_info())
    }

    /// Check the secure channel to a domain controller of `domain`, and
    /// name the controller. A failed check is [`Error::Failed`], since
    /// winbindd of interface version 33 does not say why it failed. A
    /// status that a daemon does send is [`Error::Status`].
    pub fn ping_dc(&mut self, domain: &str) -> Result<String> {
        let bytes = self.exchange(Request::ping_dc(domain)?, true)?;
        let reply = Reply::parse(&bytes)?;
        if !reply.is_ok() {
            return Err(reply.status().map_or(Error::Failed, Error::Status));
        }
        reply.text()
    }

    /// The domain controllers the daemon holds for `domain`, or `None`
    /// for a domain it does not know.
    pub fn dcs(&mut self, domain: &str) -> Result<Option<Vec<Dc>>> {
        self.lookup(Request::dc_info(domain)?, |reply| reply.dcs())
    }

    /// The passwd entry of the user `name`.
    pub fn getpwnam(&mut self, name: &str) -> Result<Option<Passwd>> {
        self.lookup(Request::getpwnam(name)?, |reply| reply.passwd())
    }

    /// The passwd entry of the user id `uid`.
    pub fn getpwuid(&mut self, uid: u32) -> Result<Option<Passwd>> {
        self.lookup(Request::getpwuid(uid), |reply| reply.passwd())
    }

    /// The passwd entry of the user `sid`.
    pub fn getpwsid(&mut self, sid: &Sid) -> Result<Option<Passwd>> {
        self.lookup(Request::getpwsid(sid)?, |reply| reply.passwd())
    }

    /// The group entry of the group `name`.
    pub fn getgrnam(&mut self, name: &str) -> Result<Option<Group>> {
        self.lookup(Request::getgrnam(name)?, |reply| reply.group())
    }

    /// The group entry of the group id `gid`.
    pub fn getgrgid(&mut self, gid: u32) -> Result<Option<Group>> {
        self.lookup(Request::getgrgid(gid), |reply| reply.group())
    }

    /// The group ids of the user `name`, its primary group among them.
    pub fn getgrouplist(&mut self, name: &str) -> Result<Option<Vec<u32>>> {
        self.lookup(Request::getgroups(name)?, |reply| reply.gids())
    }

    /// The SIDs of the user `sid`: its own, and those of every group it
    /// is in.
    pub fn user_sids(&mut self, sid: &Sid) -> Result<Option<Vec<Sid>>> {
        self.lookup(Request::user_sids(sid)?, |reply| reply.sids())
    }

    /// The SID of `name` in `domain`, and what kind of thing it names. An
    /// empty domain leaves the daemon to find one.
    pub fn lookup_name(&mut self, domain: &str, name: &str) -> Result<Option<(Sid, SidType)>> {
        let found = self.lookup(Request::lookup_name(domain, name)?, |reply| reply.sid())?;
        Ok(found.flatten())
    }

    /// The domain and name of `sid`.
    pub fn lookup_sid(&mut self, sid: &Sid) -> Result<Option<Name>> {
        self.lookup(Request::lookup_sid(sid)?, |reply| reply.lookup())
    }

    /// The id each of `sids` maps to, in order. A SID with no id is
    /// `None`. The daemon may allocate an id for a SID that had none.
    pub fn sids_to_ids(&mut self, sids: &[Sid]) -> Result<Vec<Option<UnixId>>> {
        let mut ids = Vec::with_capacity(sids.len());
        for batch in sids.chunks(MAP_BATCH) {
            let request = Request::sids_to_ids(batch)?;
            ids.extend(self.command(request, |reply| reply.ids(batch.len()))?);
        }
        Ok(ids)
    }

    /// The SID each of `ids` maps to, in order. An id with no SID is
    /// `None`. Each id is a user id or a group id.
    pub fn ids_to_sids(&mut self, ids: &[UnixId]) -> Result<Vec<Option<Sid>>> {
        let mut sids = Vec::with_capacity(ids.len());
        for batch in ids.chunks(MAP_BATCH) {
            let request = Request::ids_to_sids(batch)?;
            sids.extend(self.command(request, |reply| reply.mapped_sids(batch.len()))?);
        }
        Ok(sids)
    }

    /// The names of the users of `domain`, or of every domain the daemon
    /// lists users for when it is empty.
    pub fn user_names(&mut self, domain: &str) -> Result<Vec<String>> {
        self.command(Request::list_users(domain)?, |reply| reply.names())
    }

    /// The names of the groups of `domain`, or of every domain the daemon
    /// lists groups for when it is empty.
    pub fn group_names(&mut self, domain: &str) -> Result<Vec<String>> {
        self.command(Request::list_groups(domain)?, |reply| reply.names())
    }

    /// Every passwd entry the daemon enumerates. The walk belongs to this
    /// connection, so the client is borrowed until it ends.
    pub fn passwd_entries(&mut self) -> Result<Entries<'_, Passwd>> {
        self.command(Request::setpwent(), |_| Ok(()))?;
        Ok(Entries {
            client: self,
            next: Request::getpwent,
            read: |reply| reply.passwd_batch(),
            end: Request::endpwent,
            batch: Vec::new().into_iter(),
            done: false,
        })
    }

    /// Every group entry the daemon enumerates, as
    /// [`passwd_entries`](Self::passwd_entries).
    pub fn group_entries(&mut self) -> Result<Entries<'_, Group>> {
        self.command(Request::setgrent(), |_| Ok(()))?;
        Ok(Entries {
            client: self,
            next: Request::getgrent,
            read: |reply| reply.group_batch(),
            end: Request::endgrent,
            batch: Vec::new().into_iter(),
            done: false,
        })
    }

    fn command<T>(&mut self, request: Request, read: impl FnOnce(&Reply<'_>) -> Result<T>) -> Result<T> {
        self.lookup(request, read)?.ok_or(Error::Failed)
    }

    fn lookup<T>(
        &mut self,
        request: Request,
        read: impl FnOnce(&Reply<'_>) -> Result<T>,
    ) -> Result<Option<T>> {
        report(&self.exchange(request, true)?, read)
    }

    fn step<T>(&mut self, request: Request, read: impl FnOnce(&Reply<'_>) -> Result<T>) -> Result<Option<T>> {
        report(&self.exchange(request, false)?, read)
    }

    fn exchange(&mut self, mut request: Request, reopen: bool) -> Result<Vec<u8>> {
        let (pid, name) = (std::process::id(), self.name.as_str());
        request.identify(pid, name);
        self.link.request(
            reopen,
            |stream| greet(stream, pid, name),
            |stream| transfer(stream, &request),
        )
    }
}

fn report<T>(bytes: &[u8], read: impl FnOnce(&Reply<'_>) -> Result<T>) -> Result<Option<T>> {
    let reply = Reply::parse(bytes)?;
    if !reply.is_ok() {
        return Ok(None);
    }
    read(&reply).map(Some)
}

fn greet(stream: &mut UnixStream, pid: u32, name: &str) -> Result<()> {
    let mut request = Request::interface_version();
    request.identify(pid, name);
    let bytes = transfer(stream, &request)?;
    let reply = Reply::parse(&bytes)?;
    if !reply.is_ok() {
        return Err(Error::Failed);
    }
    match reply.interface_version() {
        VERSION => Ok(()),
        other => Err(Error::Version(other)),
    }
}

fn transfer(stream: &mut UnixStream, request: &Request) -> Result<Vec<u8>> {
    stream.write_all(request.as_bytes())?;
    let mut bytes = vec![0; RESPONSE_LEN];
    stream.read_exact(&mut bytes)?;
    let extra = Reply::extra_len(&bytes)?;
    bytes.resize(RESPONSE_LEN + extra, 0);
    stream.read_exact(&mut bytes[RESPONSE_LEN..])?;
    Ok(bytes)
}

/// An enumeration under way on a [`Client`]'s connection.
///
/// A failure ends the walk: the item is the error, and nothing follows it.
/// A connection that closes under a walk is such a failure, since the
/// daemon holds the walk's place on it.
///
/// winbindd answers a step that failed as it answers the end of the walk,
/// and drops the entries that step had gathered. A walk that fails part
/// way, as on a domain controller's timeout, therefore ends early and
/// without an error.
pub struct Entries<'c, T> {
    client: &'c mut Client,
    next: fn(u32) -> Request,
    read: fn(&Reply<'_>) -> Result<Vec<T>>,
    end: fn() -> Request,
    batch: std::vec::IntoIter<T>,
    done: bool,
}

impl<T> std::fmt::Debug for Entries<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entries")
            .field("buffered", &self.batch.len())
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<T> Iterator for Entries<'_, T> {
    type Item = Result<T>;

    fn next(&mut self) -> Option<Result<T>> {
        loop {
            if let Some(entry) = self.batch.next() {
                return Some(Ok(entry));
            }
            if self.done {
                return None;
            }
            match self.client.step((self.next)(ENTRY_BATCH), self.read) {
                Ok(Some(batch)) if !batch.is_empty() => {
                    self.batch = batch.into_iter();
                }
                Ok(_) => self.done = true,
                Err(err) => {
                    self.done = true;
                    return Some(Err(err));
                }
            }
        }
    }
}

impl<T> Drop for Entries<'_, T> {
    fn drop(&mut self) {
        let _ = self.client.step((self.end)(), |_| Ok(()));
    }
}

fn process_name() -> String {
    std::env::args_os()
        .next()
        .map(PathBuf::from)
        .and_then(|path| path.file_name().map(|name| name.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "truenas_ds_client".to_owned())
}
