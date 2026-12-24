// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::Path;
use std::time::Duration;

use super::client::{greet, report, transfer};
use super::types::Account;
use super::wire::{PAM_VERSION, Request};
use crate::error::Result;
use crate::link::{Link, TIMEOUT};

const PRIVATE_DIR: &str = "private";

const SOCKET_NAME: &str = "pam";

/// A connection to sssd's PAM responder.
///
/// It asks one thing: whether an account may be used now. sssd decides
/// that as the account phase of a login would, by the access provider of
/// the user's domain, and asks the directory to do it. No password is
/// sent and no session is opened.
///
/// sssd 2.9.9 keeps a socket for root alone, in the `private` directory
/// under its socket directory, and that one is used where it is there to
/// reach. sssd 2.10.1 has one socket for every caller. A private socket
/// that refuses the connection, as one that an earlier sssd left behind
/// does, gives way to that one at each connect.
///
/// Any caller may ask. Where `pam_trusted_users` is set, sssd answers a
/// caller it leaves out only for the domains that `pam_public_domains`
/// names, and denies the account in any other.
///
/// The connection is kept and replaced as [`Client`](super::Client)'s
/// is.
#[derive(Debug)]
pub struct Pam {
    link: Link,
}

impl Pam {
    /// Connect to the PAM responder at [`DEFAULT_DIR`](super::DEFAULT_DIR).
    pub fn local() -> Result<Pam> {
        Pam::connect(super::DEFAULT_DIR)
    }

    /// Connect to the PAM responder whose socket directory is `dir`. The
    /// socket and the directory holding it must belong to root.
    pub fn connect(dir: impl AsRef<Path>) -> Result<Pam> {
        Pam::connect_as(dir, 0)
    }

    /// Connect as [`connect`](Self::connect) does, to a responder running
    /// as the user `uid`.
    pub fn connect_as(dir: impl AsRef<Path>, uid: u32) -> Result<Pam> {
        Pam::open(dir.as_ref(), uid, Some(TIMEOUT))
    }

    pub(crate) fn open(dir: &Path, uid: u32, timeout: Option<Duration>) -> Result<Pam> {
        let mut link = Link::new(dir, SOCKET_NAME, uid).preferring(&dir.join(PRIVATE_DIR));
        link.set_timeout(timeout)?;
        link.request(true, |stream| greet(stream, PAM_VERSION), |_| Ok(()))?;
        Ok(Pam { link })
    }

    /// The wait for the responder to take a request or send a reply, which is
    /// thirty seconds by default. `None` waits without limit. A wait of zero
    /// is refused.
    pub fn set_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        self.link.set_timeout(timeout)
    }

    /// Whether the account `user` may use `service` now. The service is the PAM
    /// service name that the access rules are written for, and an empty one
    /// names none.
    ///
    /// What the answer rests on is the domain's access provider. One
    /// that permits everyone answers [`Success`](super::PamStatus::Success)
    /// for any account it can find.
    pub fn account(&mut self, user: &str, service: &str) -> Result<Account> {
        let request = Request::account(user, service, std::process::id())?;
        let bytes = self.link.request(
            true,
            |stream| greet(stream, PAM_VERSION),
            |stream| transfer(stream, &request),
        )?;
        report(&bytes, |reply| reply.account())
    }
}
