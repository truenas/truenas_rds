// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::link::Link;
use crate::wire::{
    self, Answer, Call, Domain, Group, Head, Key, LENGTH, Outcome, Page, REQUEST_MAX, Range, Reply, Request,
    User, VERSION,
};

/// Where the daemon takes requests, unless it is started with another directory for its sockets.
pub const SOCKET: &str = "/run/truenas_dsd/request";

/// How long a call of the default client may take.
pub const TIMEOUT: Duration = Duration::from_secs(30);

const LONGEST: Duration = Duration::from_secs(u32::MAX as u64);

/// A client of the daemon. It connects at its first call and keeps the connection for the next ones. It
/// connects again where the daemon has closed the connection in the meantime, and so does a child after a
/// `fork`, which leaves the connection to its parent. The connection takes no descriptor below 3, even in a
/// program that has closed its standard input, output or error.
///
/// The client knows a child of libc's `fork` by a handler of `pthread_atfork`, which it registers before it
/// first connects, and any other child by its pid. A child that no such `fork` made and that has its
/// parent's pid must make a client of its own. A `clone` into a new PID namespace makes one where its parent
/// is pid 1 of its own.
pub struct Client {
    path: PathBuf,
    timeout: Duration,
    link: Option<Link>,
    id: u32,
    request: Vec<u8>,
    reply: Vec<u8>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("path", &self.path)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Client {
        Client::new(SOCKET, TIMEOUT)
    }
}

impl Client {
    /// A client of the daemon that listens at `path`. A call that has no answer within `timeout` fails, and
    /// every call of a client whose `path` is empty fails as
    /// [`InvalidInput`](std::io::ErrorKind::InvalidInput).
    ///
    /// The client believes whoever listens there, so `path` must be one where no user but the daemon's own
    /// and root can put a socket.
    pub fn new(path: impl Into<PathBuf>, timeout: Duration) -> Client {
        Client {
            path: path.into(),
            timeout: timeout.min(LONGEST),
            link: None,
            id: 0,
            request: Vec::new(),
            reply: Vec::new(),
        }
    }

    /// The domains whose users and groups the daemon answers for.
    pub fn domains(&mut self) -> Result<Vec<Domain<'_>>> {
        match self.ask(Call::Domains)? {
            Answer::Domains(domains) => Ok(domains),
            _ => Err(another()),
        }
    }

    /// The user that `key` finds, or `None` where no domain has it. The daemon may hold a lookup that finds
    /// nothing while a run of its own asks the directory, for 5 seconds at most unless it is set otherwise.
    pub fn user(&mut self, key: Key<'_>) -> Result<Option<User<'_>>> {
        match self.ask(Call::User(key))? {
            Answer::User(user) => Ok(user),
            _ => Err(another()),
        }
    }

    /// The group that `key` finds, or `None` where no domain has it. The daemon may hold it as it may hold
    /// [`user`](Client::user).
    pub fn group(&mut self, key: Key<'_>) -> Result<Option<Group<'_>>> {
        match self.ask(Call::Group(key))? {
            Answer::Group(group) => Ok(group),
            _ => Err(another()),
        }
    }

    /// The gids of the groups of the user that `key` finds, or `None` where no domain has the user. The first
    /// is the gid of the user's primary group, and the gids of the other groups that list the user among
    /// their members follow it in rising order. The daemon may hold it as it may hold
    /// [`user`](Client::user).
    pub fn user_gids(&mut self, key: Key<'_>) -> Result<Option<Vec<u32>>> {
        match self.ask(Call::UserGids(key))? {
            Answer::UserGids(gids) => Ok(gids),
            _ => Err(another()),
        }
    }

    /// A page of the users, in the order of their names.
    pub fn users(&mut self, range: Range<'_>) -> Result<Page<'_, User<'_>>> {
        match self.ask(Call::Users(range))? {
            Answer::Users(page) => Ok(page),
            _ => Err(another()),
        }
    }

    /// A page of the groups, in the order of their names.
    pub fn groups(&mut self, range: Range<'_>) -> Result<Page<'_, Group<'_>>> {
        match self.ask(Call::Groups(range))? {
            Answer::Groups(page) => Ok(page),
            _ => Err(another()),
        }
    }

    fn ask(&mut self, call: Call<'_>) -> Result<Answer<'_>> {
        self.id = self.id.wrapping_add(1);
        let head = Head {
            version: VERSION,
            id: self.id,
        };
        wire::encode(&Request { head, call }, &mut self.request).map_err(|_| Error::TooLong)?;
        if self.request.len() > LENGTH + REQUEST_MAX {
            return Err(Error::TooLong);
        }
        let deadline = Instant::now() + self.timeout;
        let (link, end) = self.exchange(deadline)?;
        let message = &self.reply[LENGTH..end];
        match wire::head(message) {
            Some(answered) if answered == head => {}
            Some(Head { version, .. }) if version != VERSION => return Err(Error::Version(version)),
            Some(_) => return Err(Error::Malformed("it answers another request".to_owned())),
            None => return Err(Error::Malformed("it is too short".to_owned())),
        }
        let reply: Reply<'_> = wire::decode(message).map_err(|err| Error::Malformed(err.to_string()))?;
        self.link = Some(link);
        match reply.outcome {
            Outcome::Answer(answer) => Ok(answer),
            Outcome::Refused(refusal, reason) => Err(Error::Refused {
                refusal,
                reason: reason.to_owned(),
            }),
        }
    }

    fn exchange(&mut self, deadline: Instant) -> Result<(Link, usize)> {
        if let Some(mut link) = self.link.take().filter(Link::is_own)
            && let Some(end) = link.exchange(&self.request, &mut self.reply, deadline)?
        {
            return Ok((link, end));
        }
        let mut link = Link::open(&self.path, deadline)?;
        match link.exchange(&self.request, &mut self.reply, deadline)? {
            Some(end) => Ok((link, end)),
            None => Err(Errno::CONNRESET.into()),
        }
    }
}

fn another() -> Error {
    Error::Malformed("it is of another kind than the request".to_owned())
}
