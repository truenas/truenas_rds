// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The messages of the daemon's request socket, for both of its ends.
//!
//! ```text
#![doc = include_str!("../truenas_dsd.x")]
//! ```

use std::fmt;
use std::marker::PhantomData;

use serde::{Deserialize, Serialize};
use truenas_xdr::{BYTES_PER_XDR_UNIT, Strictness, XdrEnum, XdrUnion};

/// `DSD_VERSION`, the version of the protocol that this crate speaks.
pub const VERSION: u32 = 1;

/// `DSD_REQUEST_MAX`, the bytes that a request may take without its length.
pub const REQUEST_MAX: usize = 64 << 10;

/// `DSD_REPLY_MAX`, the bytes that a reply may take without its length.
pub const REPLY_MAX: usize = 64 << 20;

/// The bytes that the length before a message takes.
pub const LENGTH: usize = BYTES_PER_XDR_UNIT;

/// What begins every message in every version of the protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    /// The version of the protocol that the message is of.
    pub version: u32,
    /// The number that a client gives its request, and the reply to it repeats.
    pub id: u32,
}

/// `dsd_request`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request<'a> {
    /// The version and the id.
    pub head: Head,
    /// What is asked for.
    #[serde(borrow)]
    pub call: Call<'a>,
}

/// `dsd_call`, what a request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, XdrUnion)]
#[repr(i32)]
pub enum Call<'a> {
    /// The domains of the cache.
    Domains = 1,
    /// The user that a key finds.
    User(Key<'a>) = 2,
    /// The group that a key finds, with its members.
    Group(Key<'a>) = 3,
    /// A page of the users.
    Users(Range<'a>) = 4,
    /// A page of the groups.
    Groups(Range<'a>) = 5,
    /// The gids of the groups of the user that a key finds.
    UserGids(Key<'a>) = 6,
}

/// `dsd_key`, by which a user or a group is found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, XdrUnion)]
#[repr(i32)]
pub enum Key<'a> {
    /// The name, in each form that the daemon of the entry's domain takes.
    Name(&'a str) = 1,
    /// The uid of a user or the gid of a group.
    Id(u32) = 2,
    /// The text of the SID, [MS-DTYP] 2.4.2.1.
    Sid(&'a str) = 3,
    /// The text of the UUID, RFC 4122 §3.
    Uuid(&'a str) = 4,
}

/// `dsd_range`, which page of a listing to give.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range<'a> {
    /// The name after which the page starts, which is the last page's [`next`](Page::next). It is empty for
    /// the first page.
    pub after: &'a str,
    /// The start that every name of the page has.
    pub prefix: &'a str,
    /// How many entries the page holds at most, where 0 stands for as many as the daemon gives.
    pub limit: u32,
}

/// `dsd_reply`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply<'a> {
    /// The version that the daemon speaks and the id of the request.
    pub head: Head,
    /// The answer, or why there is none.
    #[serde(borrow)]
    pub outcome: Outcome<'a>,
}

/// `dsd_outcome`, an answer or a refusal.
#[derive(Clone, Debug, PartialEq, Eq, XdrUnion)]
#[repr(i32)]
pub enum Outcome<'a> {
    /// `DSD_OK`.
    Answer(Answer<'a>) = 0,
    /// Every other status, with a line for a person to read.
    #[xdr(default)]
    Refused(Refusal, &'a str),
}

/// `dsd_status` without `DSD_OK`, why the daemon refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, XdrEnum)]
#[repr(i32)]
pub enum Refusal {
    /// The daemon does not speak the version of the request.
    BadVersion = 1,
    /// The request does not decode.
    BadRequest = 2,
    /// The text of a SID or a UUID is none.
    BadArgument = 3,
    /// No build of the cache has been kept yet.
    Unavailable = 4,
    /// Several names differ from the one asked for in case alone.
    Ambiguous = 5,
    /// The name matches an Active Directory entry beyond ASCII case, which no DC has confirmed.
    Unconfirmed = 6,
    /// The daemon is stopping.
    Stopping = 7,
    /// The daemon could not read the cache, and its log gives the reason.
    Failed = 8,
    /// The answer takes more than [`REPLY_MAX`] bytes.
    TooLarge = 9,
    /// The cache lacks the entry, and no run of the daemon has asked the directory in time.
    Unasked = 10,
}

/// `dsd_answer`, which is of the kind of its [`Call`].
#[derive(Clone, Debug, PartialEq, Eq, XdrUnion)]
#[repr(i32)]
pub enum Answer<'a> {
    /// The domains of the cache.
    Domains(Vec<Domain<'a>>) = 1,
    /// The user, or `None` where no domain has it.
    User(Option<User<'a>>) = 2,
    /// The group, or `None` where no domain has it.
    Group(Option<Group<'a>>) = 3,
    /// A page of the users.
    Users(Page<'a, User<'a>>) = 4,
    /// A page of the groups.
    Groups(Page<'a, Group<'a>>) = 5,
    /// `dsd_gids`, or `None` where no domain has the user. The first is the gid of the user's primary group.
    /// The gids of the other groups that list the user among their members follow it in rising order.
    UserGids(Option<Vec<u32>>) = 6,
}

/// `dsd_domain`, a domain whose users and groups the cache holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Domain<'a> {
    /// The DNS name.
    pub name: &'a str,
}

/// `dsd_user`. A member that the directory does not give is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User<'a> {
    /// The DNS name of the user's domain.
    pub domain: &'a str,
    /// The name, as the domain's daemon writes it.
    pub name: &'a str,
    /// The uid.
    pub uid: u32,
    /// The gid of the primary group.
    pub gid: u32,
    /// The GECOS field.
    pub gecos: &'a str,
    /// The home directory.
    pub home: &'a str,
    /// The login shell.
    pub shell: &'a str,
    /// The name for display.
    #[serde(borrow)]
    pub display_name: Option<&'a str>,
    /// The principal in which the KDC issues the user's tickets.
    #[serde(borrow)]
    pub principal: Option<&'a str>,
    /// The text of the SID, [MS-DTYP] 2.4.2.1.
    #[serde(borrow)]
    pub sid: Option<&'a str>,
    /// The text of the `objectGUID`, `ipaUniqueID` or `entryUUID`, RFC 4122 §3.
    #[serde(borrow)]
    pub uuid: Option<&'a str>,
}

/// `dsd_group`. A member that the directory does not give is `None`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group<'a> {
    /// The DNS name of the group's domain.
    pub domain: &'a str,
    /// The name, as the domain's daemon writes it.
    pub name: &'a str,
    /// The gid.
    pub gid: u32,
    /// The text of the SID, [MS-DTYP] 2.4.2.1.
    #[serde(borrow)]
    pub sid: Option<&'a str>,
    /// The text of the `objectGUID`, `ipaUniqueID` or `entryUUID`, RFC 4122 §3.
    #[serde(borrow)]
    pub uuid: Option<&'a str>,
    /// The names of the users that are members, sorted.
    #[serde(borrow)]
    pub members: Vec<&'a str>,
}

/// `dsd_users_page` or `dsd_groups_page`, a page of a listing in the order of the names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<'a, T> {
    /// The users or the groups.
    pub entries: Vec<T>,
    /// The [`after`](Range::after) of the next page, or `None` where no entry follows.
    #[serde(borrow)]
    pub next: Option<&'a str>,
}

impl<T> Default for Page<'_, T> {
    fn default() -> Self {
        Page {
            entries: Vec::new(),
            next: None,
        }
    }
}

/// Put `message` behind its length into `buffer`, in place of what the buffer holds.
pub fn encode(message: &impl Serialize, buffer: &mut Vec<u8>) -> truenas_xdr::Result<()> {
    buffer.clear();
    buffer.extend([0; LENGTH]);
    truenas_xdr::to_writer(&mut *buffer, message)?;
    seal(buffer)
}

fn seal(message: &mut [u8]) -> truenas_xdr::Result<()> {
    let length = count(message.len() - LENGTH)?;
    message[..LENGTH].copy_from_slice(&length.to_be_bytes());
    Ok(())
}

fn count(count: usize) -> truenas_xdr::Result<u32> {
    u32::try_from(count).map_err(|_| truenas_xdr::Error::Unsupported("a length beyond u32::MAX"))
}

/// How many bytes `message` takes without its length.
pub fn size(message: &impl Serialize) -> truenas_xdr::Result<usize> {
    truenas_xdr::serialized_size(message)
}

/// Read `message`, which is without its length, as a whole [`Request`] or [`Reply`]. Padding that is not
/// zero, a NUL in a text and bytes behind the message are refused.
pub fn decode<'a, T: Deserialize<'a>>(message: &'a [u8]) -> truenas_xdr::Result<T> {
    truenas_xdr::from_bytes_with(message, Strictness::Strict)
}

/// The version and the id of `message`, which is without its length, or `None` where it is too short to hold
/// them.
pub fn head(message: &[u8]) -> Option<Head> {
    let (head, _) = truenas_xdr::from_prefix(message).ok()?;
    Some(head)
}

/// How long the message is whose length begins `bytes`, or `None` where they do not hold a length yet.
pub fn length(bytes: &[u8]) -> Option<usize> {
    let length = bytes.first_chunk()?;
    Some(u32::from_be_bytes(*length) as usize)
}

/// A reply that gives a page, encoded an entry at a time.
pub struct PageWriter<T> {
    reply: Vec<u8>,
    count_at: usize,
    entries: usize,
    of: PhantomData<T>,
}

impl<T> fmt::Debug for PageWriter<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageWriter")
            .field("entries", &self.entries)
            .field("size", &self.size())
            .finish()
    }
}

impl PageWriter<User<'static>> {
    /// Begin the reply to the request `id` for a page of users.
    pub fn users(id: u32) -> Self {
        PageWriter::begin(id, Answer::Users(Page::default()))
    }

    /// Add `user` at the end of the page and give `true`. Where the reply would then take more than
    /// [`REPLY_MAX`] bytes with the user's name as its `next`, the page stays as it is and `false` is given.
    pub fn push(&mut self, user: &User<'_>) -> truenas_xdr::Result<bool> {
        self.add(user, user.name)
    }
}

impl PageWriter<Group<'static>> {
    /// Begin the reply to the request `id` for a page of groups.
    pub fn groups(id: u32) -> Self {
        PageWriter::begin(id, Answer::Groups(Page::default()))
    }

    /// Add `group` at the end of the page and give `true`. Where the reply would then take more than
    /// [`REPLY_MAX`] bytes with the group's name as its `next`, the page stays as it is and `false` is given.
    pub fn push(&mut self, group: &Group<'_>) -> truenas_xdr::Result<bool> {
        self.add(group, group.name)
    }
}

impl<T> PageWriter<T> {
    fn begin(id: u32, empty: Answer<'_>) -> Self {
        let mut reply = Vec::new();
        encode(&Reply::to(id, Outcome::Answer(empty)), &mut reply).expect("an empty page is encoded");
        let count_at = reply.len() - 2 * BYTES_PER_XDR_UNIT;
        reply.truncate(count_at + BYTES_PER_XDR_UNIT);
        PageWriter {
            reply,
            count_at,
            entries: 0,
            of: PhantomData,
        }
    }

    fn add(&mut self, entry: &impl Serialize, name: &str) -> truenas_xdr::Result<bool> {
        if self.reply.len() - LENGTH + size(entry)? + size(&Some(name))? > REPLY_MAX {
            return Ok(false);
        }
        self.entries += 1;
        truenas_xdr::to_writer(&mut self.reply, entry)?;
        Ok(true)
    }

    /// How many entries the page holds.
    pub fn entries(&self) -> usize {
        self.entries
    }

    /// How many bytes the entries take.
    pub fn size(&self) -> usize {
        self.reply.len() - self.count_at - BYTES_PER_XDR_UNIT
    }

    /// End the page, which `next` follows, and give the reply behind its length.
    pub fn finish(mut self, next: Option<&str>) -> truenas_xdr::Result<Vec<u8>> {
        let entries = count(self.entries)?;
        self.reply[self.count_at..][..BYTES_PER_XDR_UNIT].copy_from_slice(&entries.to_be_bytes());
        truenas_xdr::to_writer(&mut self.reply, &next)?;
        seal(&mut self.reply)?;
        Ok(self.reply)
    }
}

impl<'a> Reply<'a> {
    /// The reply to the request `id`, in the version that this crate speaks.
    pub fn to(id: u32, outcome: Outcome<'a>) -> Reply<'a> {
        Reply {
            head: Head { version: VERSION, id },
            outcome,
        }
    }
}
