// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::{Error, Result, Status};
use crate::link::TIMEOUT;
use crate::types::{Group, IdKind, Passwd, Sid, UnixId};
use crate::{sss, winbind};

const EINVAL: u32 = 22;

/// A daemon this crate speaks to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Backend {
    /// winbindd, at [`winbind::DEFAULT_DIR`].
    Winbind,
    /// sssd, at [`sss::DEFAULT_DIR`].
    Sss,
}

/// A connection to one daemon, for the questions both answer.
///
/// Names are the daemon's own, going in and coming out: `DOMAIN\name` for
/// winbindd, `name` or `name@domain` for sssd.
///
/// What one daemon alone answers is `None` from the other, and the rest
/// of each daemon's calls are on the client beneath:
/// [`winbind`](Self::winbind) or [`sss`](Self::sss).
#[derive(Debug)]
pub struct Client {
    source: Source,
}

#[derive(Debug)]
enum Source {
    Winbind(winbind::Client),
    Sss {
        nss: sss::Client,
        pam: Option<sss::Pam>,
        dir: PathBuf,
        uid: u32,
        timeout: Option<Duration>,
    },
}

impl Client {
    /// Connect to `backend`'s daemon at its usual socket directory.
    pub fn connect(backend: Backend) -> Result<Client> {
        let dir = match backend {
            Backend::Winbind => winbind::DEFAULT_DIR,
            Backend::Sss => sss::DEFAULT_DIR,
        };
        Client::connect_at(backend, dir)
    }

    /// Connect to `backend`'s daemon whose socket directory is `dir`. The
    /// directory and the socket must belong to root.
    pub fn connect_at(backend: Backend, dir: impl AsRef<Path>) -> Result<Client> {
        Client::connect_as(backend, dir, 0)
    }

    /// Connect as [`connect_at`](Self::connect_at) does, to a daemon
    /// running as the user `uid`.
    pub fn connect_as(backend: Backend, dir: impl AsRef<Path>, uid: u32) -> Result<Client> {
        let dir = dir.as_ref();
        let source = match backend {
            Backend::Winbind => Source::Winbind(winbind::Client::connect_as(dir, uid)?),
            Backend::Sss => Source::Sss {
                nss: sss::Client::connect_as(dir, uid)?,
                pam: None,
                dir: dir.to_owned(),
                uid,
                timeout: Some(TIMEOUT),
            },
        };
        Ok(Client { source })
    }

    /// Which daemon this is.
    pub fn backend(&self) -> Backend {
        match self.source {
            Source::Winbind(_) => Backend::Winbind,
            Source::Sss { .. } => Backend::Sss,
        }
    }

    /// The winbindd client beneath, or `None` for sssd.
    pub fn winbind(&mut self) -> Option<&mut winbind::Client> {
        match &mut self.source {
            Source::Winbind(client) => Some(client),
            Source::Sss { .. } => None,
        }
    }

    /// The sssd client beneath, or `None` for winbindd.
    pub fn sss(&mut self) -> Option<&mut sss::Client> {
        match &mut self.source {
            Source::Winbind(_) => None,
            Source::Sss { nss, .. } => Some(nss),
        }
    }

    /// The wait for the daemon to take a request or send a reply, which is
    /// thirty seconds by default. `None` waits without limit. A wait of zero is
    /// refused, and the handle keeps the wait that it had. For sssd the wait
    /// also bounds the connection to the PAM responder that the handle opens at
    /// its first account check, from the connect on.
    pub fn set_timeout(&mut self, wait: Option<Duration>) -> Result<()> {
        match &mut self.source {
            Source::Winbind(client) => client.set_timeout(wait),
            Source::Sss {
                nss, pam, timeout, ..
            } => {
                nss.set_timeout(wait)?;
                if let Some(pam) = pam {
                    pam.set_timeout(wait)?;
                }
                *timeout = wait;
                Ok(())
            }
        }
    }

    /// The passwd entry of the user `name`.
    pub fn user_by_name(&mut self, name: &str) -> Result<Option<Passwd>> {
        match &mut self.source {
            Source::Winbind(client) => client.getpwnam(name),
            Source::Sss { nss, .. } => nss.getpwnam(name),
        }
    }

    /// The passwd entry of the user id `uid`.
    pub fn user_by_uid(&mut self, uid: u32) -> Result<Option<Passwd>> {
        match &mut self.source {
            Source::Winbind(client) => client.getpwuid(uid),
            Source::Sss { nss, .. } => nss.getpwuid(uid),
        }
    }

    /// The group entry of the group `name`.
    pub fn group_by_name(&mut self, name: &str) -> Result<Option<Group>> {
        match &mut self.source {
            Source::Winbind(client) => client.getgrnam(name),
            Source::Sss { nss, .. } => nss.getgrnam(name),
        }
    }

    /// The group entry of the group id `gid`.
    pub fn group_by_gid(&mut self, gid: u32) -> Result<Option<Group>> {
        match &mut self.source {
            Source::Winbind(client) => client.getgrgid(gid),
            Source::Sss { nss, .. } => nss.getgrgid(gid),
        }
    }

    /// Every group id of the user `name`, its primary group among them, in no order. `None` for a user the
    /// daemon has no entry for. A failure to list the groups of a user that the daemon has an entry for is an
    /// error, which from winbindd is [`Error::Failed`].
    pub fn groups_of(&mut self, name: &str) -> Result<Option<Vec<u32>>> {
        match &mut self.source {
            Source::Winbind(client) => {
                let Some(user) = client.getpwnam(name)? else {
                    return Ok(None);
                };
                let mut gids = client.getgrouplist(name)?.ok_or(Error::Failed)?;
                if !gids.contains(&user.gid) {
                    gids.push(user.gid);
                }
                Ok(Some(gids))
            }
            Source::Sss { nss, .. } => {
                let Some(user) = nss.getpwnam(name)? else {
                    return Ok(None);
                };
                let mut gids = nss.initgroups(name)?;
                if !gids.contains(&user.gid) {
                    gids.push(user.gid);
                }
                Ok(Some(gids))
            }
        }
    }

    /// The id each of `sids` maps to, in order. A SID with no id is
    /// `None`. winbindd may allocate an id for a SID that had none.
    pub fn sids_to_ids(&mut self, sids: &[Sid]) -> Result<Vec<Option<UnixId>>> {
        match &mut self.source {
            Source::Winbind(client) => client.sids_to_ids(sids),
            Source::Sss { nss, .. } => sids.iter().map(|sid| without_sid(nss.id_by_sid(sid))).collect(),
        }
    }

    /// The SID each of `ids` maps to, in order. An id with no SID is
    /// `None`: one the daemon has no entry for, or whose entry has no
    /// SID.
    pub fn ids_to_sids(&mut self, ids: &[UnixId]) -> Result<Vec<Option<Sid>>> {
        match &mut self.source {
            Source::Winbind(client) => {
                let asked: Vec<UnixId> = ids
                    .iter()
                    .map(|id| match id.kind {
                        IdKind::Both => UnixId::uid(id.id),
                        _ => *id,
                    })
                    .collect();
                let mut sids = client.ids_to_sids(&asked)?;
                let again: Vec<usize> = (0..ids.len())
                    .filter(|at| ids[*at].kind == IdKind::Both && sids[*at].is_none())
                    .collect();
                if !again.is_empty() {
                    let gids: Vec<UnixId> = again.iter().map(|at| UnixId::gid(ids[*at].id)).collect();
                    for (at, sid) in again.into_iter().zip(client.ids_to_sids(&gids)?) {
                        sids[at] = sid;
                    }
                }
                Ok(sids)
            }
            Source::Sss { nss, .. } => ids.iter().map(|id| sid_of(nss, *id)).collect(),
        }
    }

    /// Every passwd entry the daemon enumerates. The walk belongs to this
    /// connection, so the client is borrowed until it ends.
    pub fn users(&mut self) -> Result<Entries<'_, Passwd>> {
        Ok(Entries(match &mut self.source {
            Source::Winbind(client) => Walk::Winbind(client.passwd_entries()?),
            Source::Sss { nss, .. } => Walk::Sss(nss.passwd_entries()?),
        }))
    }

    /// Every group entry the daemon enumerates, as [`users`](Self::users).
    pub fn groups(&mut self) -> Result<Entries<'_, Group>> {
        Ok(Entries(match &mut self.source {
            Source::Winbind(client) => Walk::Winbind(client.group_entries()?),
            Source::Sss { nss, .. } => Walk::Sss(nss.group_entries()?),
        }))
    }

    /// The domains the daemon knows, and whether each is reachable.
    /// `None` from sssd, which lists its domains on neither socket this
    /// crate speaks to.
    pub fn domains(&mut self) -> Result<Option<Vec<winbind::Domain>>> {
        match &mut self.source {
            Source::Winbind(client) => client.domains().map(Some),
            Source::Sss { .. } => Ok(None),
        }
    }

    /// Whether the account `user` may use the PAM service `service` now,
    /// as [`sss::Pam::account`] asks it. `None` from winbindd, which has
    /// no such answer to give.
    pub fn account(&mut self, user: &str, service: &str) -> Result<Option<sss::Account>> {
        match &mut self.source {
            Source::Winbind(_) => Ok(None),
            Source::Sss {
                pam,
                dir,
                uid,
                timeout,
                ..
            } => {
                let pam = match pam {
                    Some(pam) => pam,
                    None => pam.insert(sss::Pam::open(&*dir, *uid, *timeout)?),
                };
                pam.account(user, service).map(Some)
            }
        }
    }
}

fn sid_of(nss: &mut sss::Client, id: UnixId) -> Result<Option<Sid>> {
    let found = match id.kind {
        IdKind::Uid => nss.sid_by_uid(id.id),
        IdKind::Gid => nss.sid_by_gid(id.id),
        IdKind::Both => match without_sid(nss.sid_by_uid(id.id))? {
            Some(found) => Ok(Some(found)),
            None => nss.sid_by_gid(id.id),
        },
    };
    Ok(without_sid(found)?.map(|(sid, _)| sid))
}

fn without_sid<T>(found: Result<Option<T>>) -> Result<Option<T>> {
    match found {
        Err(Error::Status(Status::Errno(EINVAL))) => Ok(None),
        other => other,
    }
}

/// A walk of every entry a daemon enumerates.
///
/// A failure ends the walk: the item is the error, and nothing follows it.
#[derive(Debug)]
pub struct Entries<'c, T>(Walk<'c, T>);

#[derive(Debug)]
enum Walk<'c, T> {
    Winbind(winbind::Entries<'c, T>),
    Sss(sss::Entries<'c, T>),
}

impl<T> Iterator for Entries<'_, T> {
    type Item = Result<T>;

    fn next(&mut self) -> Option<Result<T>> {
        match &mut self.0 {
            Walk::Winbind(walk) => walk.next(),
            Walk::Sss(walk) => walk.next(),
        }
    }
}
