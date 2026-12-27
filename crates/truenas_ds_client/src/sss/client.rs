// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use super::wire::{HEADER_LEN, NSS_VERSION, Reply, Request};
use crate::error::{Error, Result, Status};
use crate::link::Link;
use crate::types::{Group, IdKind, Passwd, Sid, UnixId};

/// The directory of sssd's sockets.
pub const DEFAULT_DIR: &str = "/var/lib/sss/pipes";

const SOCKET_NAME: &str = "nss";

const ENTRY_BATCH: u32 = 256;

/// A connection to sssd's NSS responder.
///
/// The responder closes a connection that sits idle, after a minute unless
/// configured otherwise, so a call that finds its connection closed opens
/// another, once, and asks again. A call that fails with [`Error::Io`]
/// leaves none, and the next call opens one.
///
/// A lookup the responder has no entry for is `Ok(None)`. sssd answers
/// from its cache when it cannot reach its directory, so `None` may be an
/// account it never cached rather than one that does not exist. A request
/// the responder refuses is [`Error::Status`], with its errno.
#[derive(Debug)]
pub struct Client {
    link: Link,
}

impl Client {
    /// Connect to the NSS responder at [`DEFAULT_DIR`].
    pub fn local() -> Result<Client> {
        Client::connect(DEFAULT_DIR)
    }

    /// Connect to the NSS responder whose socket directory is `dir`. The
    /// directory and the socket must belong to root.
    ///
    /// A responder that is not running fails here with [`Error::Io`]:
    /// `NotFound` for no socket, `ConnectionRefused` for a stale one.
    pub fn connect(dir: impl AsRef<Path>) -> Result<Client> {
        Client::connect_as(dir, 0)
    }

    /// Connect as [`connect`](Self::connect) does, to a responder running
    /// as the user `uid`.
    pub fn connect_as(dir: impl AsRef<Path>, uid: u32) -> Result<Client> {
        let mut link = Link::new(dir.as_ref(), SOCKET_NAME, uid);
        link.request(true, greet_nss, |_| Ok(()))?;
        Ok(Client { link })
    }

    /// The wait for the responder to take a request or send a reply, which is
    /// thirty seconds by default. `None` waits without limit. A lookup that has
    /// to reach the directory can take that long. A wait of zero is refused.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.link.set_timeout(timeout)
    }

    /// The passwd entry of the user `name`.
    pub fn getpwnam(&mut self, name: &str) -> Result<Option<Passwd>> {
        self.call(Request::getpwnam(name)?, |reply| reply.passwd())
    }

    /// The passwd entry of the user id `uid`.
    pub fn getpwuid(&mut self, uid: u32) -> Result<Option<Passwd>> {
        self.call(Request::getpwuid(uid), |reply| reply.passwd())
    }

    /// The group entry of the group `name`.
    pub fn getgrnam(&mut self, name: &str) -> Result<Option<Group>> {
        self.call(Request::getgrnam(name)?, |reply| reply.group())
    }

    /// The group entry of the group id `gid`.
    pub fn getgrgid(&mut self, gid: u32) -> Result<Option<Group>> {
        self.call(Request::getgrgid(gid), |reply| reply.group())
    }

    /// The ids of the groups the user `name` is a member of. Its primary
    /// group is among them only where the directory also lists the user
    /// as a member of it.
    ///
    /// Empty for a user in no group, and for a name the responder does
    /// not know: its reply does not tell them apart.
    pub fn initgroups(&mut self, name: &str) -> Result<Vec<u32>> {
        self.call(Request::initgroups(name)?, |reply| reply.gids())
    }

    /// The SID of the user or group `name`, and which it is.
    pub fn sid_by_name(&mut self, name: &str) -> Result<Option<(Sid, IdKind)>> {
        self.call(Request::sid_by_name(name)?, |reply| reply.sid())
    }

    /// The SID of the user `name`.
    pub fn sid_by_user_name(&mut self, name: &str) -> Result<Option<(Sid, IdKind)>> {
        self.call(Request::sid_by_user_name(name)?, |reply| reply.sid())
    }

    /// The SID of the group `name`.
    pub fn sid_by_group_name(&mut self, name: &str) -> Result<Option<(Sid, IdKind)>> {
        self.call(Request::sid_by_group_name(name)?, |reply| reply.sid())
    }

    /// The SID of the user id `uid`.
    pub fn sid_by_uid(&mut self, uid: u32) -> Result<Option<(Sid, IdKind)>> {
        self.call(Request::sid_by_uid(uid), |reply| reply.sid())
    }

    /// The SID of the group id `gid`.
    pub fn sid_by_gid(&mut self, gid: u32) -> Result<Option<(Sid, IdKind)>> {
        self.call(Request::sid_by_gid(gid), |reply| reply.sid())
    }

    /// The name of `sid`, and whether it is a user's, a group's, or both.
    pub fn name_by_sid(&mut self, sid: &Sid) -> Result<Option<(String, IdKind)>> {
        self.call(Request::name_by_sid(sid)?, |reply| reply.name())
    }

    /// The name of the user that the DER certificate `der` maps to, and whether it is a user's, a group's,
    /// or both.
    pub fn name_by_certificate(&mut self, der: &[u8]) -> Result<Option<(String, IdKind)>> {
        self.call(Request::name_by_certificate(der)?, |reply| reply.name())
    }

    /// The names of the users that the DER certificate `der` maps to.
    pub fn names_by_certificate(&mut self, der: &[u8]) -> Result<Vec<(String, IdKind)>> {
        self.call(Request::names_by_certificate(der)?, |reply| reply.names())
    }

    /// The id of `sid`.
    pub fn id_by_sid(&mut self, sid: &Sid) -> Result<Option<UnixId>> {
        self.call(Request::id_by_sid(sid)?, |reply| reply.id())
    }

    /// The attributes of the user `name` that the responder gives out,
    /// as names and values. Which ones is the `user_attributes` option of
    /// its `[nss]` section. A value is decoded lossily.
    pub fn user_attributes(&mut self, name: &str) -> Result<Option<Vec<(String, String)>>> {
        self.call(Request::user_attributes(name)?, |reply| reply.attributes())
    }

    /// The attributes of the group `name`, as
    /// [`user_attributes`](Self::user_attributes).
    pub fn group_attributes(&mut self, name: &str) -> Result<Option<Vec<(String, String)>>> {
        self.call(Request::group_attributes(name)?, |reply| reply.attributes())
    }

    /// Every passwd entry the responder enumerates: those of the domains
    /// configured to enumerate. The walk belongs to this connection, so
    /// the client is borrowed until it ends.
    pub fn passwd_entries(&mut self) -> Result<Entries<'_, Passwd>> {
        self.call(Request::setpwent(), |_| Ok(()))?;
        Ok(Entries {
            client: self,
            next: Request::getpwent,
            read: |reply| reply.passwd_batch(),
            end: Request::endpwent,
            batch: Vec::new().into_iter(),
            done: false,
        })
    }

    /// Every group entry the responder enumerates, as
    /// [`passwd_entries`](Self::passwd_entries).
    pub fn group_entries(&mut self) -> Result<Entries<'_, Group>> {
        self.call(Request::setgrent(), |_| Ok(()))?;
        Ok(Entries {
            client: self,
            next: Request::getgrent,
            read: |reply| reply.group_batch(),
            end: Request::endgrent,
            batch: Vec::new().into_iter(),
            done: false,
        })
    }

    fn call<T>(&mut self, request: Request, read: impl FnOnce(&Reply<'_>) -> Result<T>) -> Result<T> {
        let bytes = self
            .link
            .request(true, greet_nss, |stream| transfer(stream, &request))?;
        report(&bytes, read)
    }

    fn step<T>(&mut self, request: Request, read: impl FnOnce(&Reply<'_>) -> Result<T>) -> Result<T> {
        let bytes = self
            .link
            .request(false, greet_nss, |stream| transfer(stream, &request))?;
        report(&bytes, read)
    }
}

pub(crate) fn report<T>(bytes: &[u8], read: impl FnOnce(&Reply<'_>) -> Result<T>) -> Result<T> {
    let reply = Reply::parse(bytes)?;
    match reply.errno() {
        Some(errno) => Err(Error::Status(Status::Errno(errno))),
        None => read(&reply),
    }
}

fn greet_nss(stream: &mut UnixStream) -> Result<()> {
    greet(stream, NSS_VERSION)
}

pub(crate) fn greet(stream: &mut UnixStream, version: u32) -> Result<()> {
    let bytes = transfer(stream, &Request::version(version))?;
    let taken = report(&bytes, |reply| reply.version())?;
    if taken != version {
        return Err(Error::Version(taken));
    }
    Ok(())
}

pub(crate) fn transfer(stream: &mut UnixStream, request: &Request) -> Result<Vec<u8>> {
    stream.write_all(request.as_bytes())?;
    let mut bytes = vec![0; HEADER_LEN];
    stream.read_exact(&mut bytes)?;
    let body = Reply::body_len(&bytes)?;
    bytes.resize(HEADER_LEN + body, 0);
    stream.read_exact(&mut bytes[HEADER_LEN..])?;
    if Reply::parse(&bytes)?.command() != request.command() {
        return Err(Error::Malformed("reply to another command"));
    }
    Ok(bytes)
}

/// A walk under way on a [`Client`]'s connection.
///
/// A failure ends the walk: the item is the error, and nothing follows it.
/// A connection that closes under a walk is such a failure, since the
/// responder holds the walk's place on it.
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
                Ok(batch) if !batch.is_empty() => {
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
