// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::str::FromStr;

use super::types::{Account, PamStatus};
use crate::error::{Error, Result};
use crate::types::{Group, IdKind, Passwd, Sid, UnixId, descriptive, identity};

/// Length of the header before a body.
pub const HEADER_LEN: usize = 16;

/// The longest request a responder reads, its header included.
pub const MAX_REQUEST: usize = 1024;

/// The longest request for the users of a certificate that the responder takes, its header included.
pub const MAX_CERTIFICATE_REQUEST: usize = 10 * MAX_REQUEST;

pub(crate) const MAX_REPLY_BODY: usize = 256 * 1024 * 1024;

pub(crate) const NSS_VERSION: u32 = 1;
pub(crate) const PAM_VERSION: u32 = 3;

const PAM_START: u32 = 0x4d41_5049;
const PAM_END: u32 = 0x4950_414d;

const ITEM_USER: u32 = 1;
const ITEM_SERVICE: u32 = 2;
const ITEM_CLIENT_PID: u32 = 9;

const REPLY_DOMAIN_NAME: u32 = 2;

const HDR_LENGTH: usize = 0;
const HDR_COMMAND: usize = 4;
const HDR_ERRNO: usize = 8;

const COUNTS: usize = 8;

const MIN_PASSWD: usize = 13;
const MIN_GROUP: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Command {
    GetVersion = 0x0001,
    Getpwnam = 0x0011,
    Getpwuid = 0x0012,
    Setpwent = 0x0013,
    Getpwent = 0x0014,
    Endpwent = 0x0015,
    Getgrnam = 0x0021,
    Getgrgid = 0x0022,
    Setgrent = 0x0023,
    Getgrent = 0x0024,
    Endgrent = 0x0025,
    Initgroups = 0x0026,
    Account = 0x00f3,
    SidByName = 0x0111,
    NameBySid = 0x0113,
    IdBySid = 0x0114,
    NameByCertificate = 0x0116,
    NamesByCertificate = 0x0117,
    SidByUid = 0x0118,
    SidByGid = 0x0119,
    UserAttributes = 0x011A,
    GroupAttributes = 0x011B,
    SidByUserName = 0x011C,
    SidByGroupName = 0x011D,
}

/// A request: the header, then the body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    bytes: Vec<u8>,
}

impl Request {
    fn new(command: Command, body: &[u8]) -> Request {
        let length = HEADER_LEN + body.len();
        let mut bytes = Vec::with_capacity(length);
        bytes.extend_from_slice(&(length as u32).to_ne_bytes());
        bytes.extend_from_slice(&(command as u32).to_ne_bytes());
        bytes.extend_from_slice(&[0; 8]);
        bytes.extend_from_slice(body);
        Request { bytes }
    }

    fn with_text(command: Command, text: &str) -> Result<Request> {
        Request::with_text_within(command, text, MAX_REQUEST, "longer than 1007 bytes")
    }

    fn with_text_within(command: Command, text: &str, most: usize, longer: &'static str) -> Result<Request> {
        let text = text.as_bytes();
        if HEADER_LEN + text.len() + 1 > most {
            return Err(Error::Argument(longer));
        }
        if text.contains(&0) {
            return Err(Error::Argument("holds a NUL"));
        }
        let mut body = Vec::with_capacity(text.len() + 1);
        body.extend_from_slice(text);
        body.push(0);
        Ok(Request::new(command, &body))
    }

    fn with_number(command: Command, number: u32) -> Request {
        Request::new(command, &number.to_ne_bytes())
    }

    /// The bytes to send: the header, then the body.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The command, which the reply's header repeats.
    pub fn command(&self) -> u32 {
        get_u32(&self.bytes, HDR_COMMAND)
    }

    /// Offer the protocol `version`. The responder answers with the one it
    /// will speak, and it must be asked before anything else.
    pub fn version(version: u32) -> Request {
        Request::with_number(Command::GetVersion, version)
    }

    /// The passwd entry of the user `name`.
    pub fn getpwnam(name: &str) -> Result<Request> {
        Request::with_text(Command::Getpwnam, name)
    }

    /// The passwd entry of the user id `uid`.
    pub fn getpwuid(uid: u32) -> Request {
        Request::with_number(Command::Getpwuid, uid)
    }

    /// The group entry of the group `name`.
    pub fn getgrnam(name: &str) -> Result<Request> {
        Request::with_text(Command::Getgrnam, name)
    }

    /// The group entry of the group id `gid`.
    pub fn getgrgid(gid: u32) -> Request {
        Request::with_number(Command::Getgrgid, gid)
    }

    /// The ids of the groups the user `name` is a member of.
    pub fn initgroups(name: &str) -> Result<Request> {
        Request::with_text(Command::Initgroups, name)
    }

    /// The SID of the user or group `name`.
    pub fn sid_by_name(name: &str) -> Result<Request> {
        Request::with_text(Command::SidByName, name)
    }

    /// The SID of the user `name`.
    pub fn sid_by_user_name(name: &str) -> Result<Request> {
        Request::with_text(Command::SidByUserName, name)
    }

    /// The SID of the group `name`.
    pub fn sid_by_group_name(name: &str) -> Result<Request> {
        Request::with_text(Command::SidByGroupName, name)
    }

    /// The SID of the user id `uid`.
    pub fn sid_by_uid(uid: u32) -> Request {
        Request::with_number(Command::SidByUid, uid)
    }

    /// The SID of the group id `gid`.
    pub fn sid_by_gid(gid: u32) -> Request {
        Request::with_number(Command::SidByGid, gid)
    }

    /// The name of `sid`.
    pub fn name_by_sid(sid: &Sid) -> Result<Request> {
        Request::with_text(Command::NameBySid, &sid.to_string())
    }

    /// The name of the user that the DER certificate `der` maps to.
    pub fn name_by_certificate(der: &[u8]) -> Result<Request> {
        Request::with_text_within(
            Command::NameByCertificate,
            &truenas_rds_common::base64::encode(der),
            MAX_CERTIFICATE_REQUEST,
            "longer than 10223 bytes in base64",
        )
    }

    /// The names of the users that the DER certificate `der` maps to.
    pub fn names_by_certificate(der: &[u8]) -> Result<Request> {
        Request::with_text_within(
            Command::NamesByCertificate,
            &truenas_rds_common::base64::encode(der),
            MAX_CERTIFICATE_REQUEST,
            "longer than 10223 bytes in base64",
        )
    }

    /// The id of `sid`.
    pub fn id_by_sid(sid: &Sid) -> Result<Request> {
        Request::with_text(Command::IdBySid, &sid.to_string())
    }

    /// The attributes the responder gives out of the user `name`.
    pub fn user_attributes(name: &str) -> Result<Request> {
        Request::with_text(Command::UserAttributes, name)
    }

    /// The attributes the responder gives out of the group `name`.
    pub fn group_attributes(name: &str) -> Result<Request> {
        Request::with_text(Command::GroupAttributes, name)
    }

    /// Whether the account `user` may use the PAM service `service`,
    /// asked by the process `pid`. An empty service names none.
    pub fn account(user: &str, service: &str, pid: u32) -> Result<Request> {
        if user.is_empty() {
            return Err(Error::Argument("no user"));
        }
        if pid == 0 {
            return Err(Error::Argument("no process id"));
        }
        let mut body = PAM_START.to_ne_bytes().to_vec();
        put_text_item(&mut body, ITEM_USER, user)?;
        if !service.is_empty() {
            put_text_item(&mut body, ITEM_SERVICE, service)?;
        }
        for word in [ITEM_CLIENT_PID, 4, pid, PAM_END] {
            body.extend_from_slice(&word.to_ne_bytes());
        }
        if HEADER_LEN + body.len() > MAX_REQUEST {
            return Err(Error::Argument("longer than a request holds"));
        }
        Ok(Request::new(Command::Account, &body))
    }

    /// Begin a walk of the passwd entries.
    pub fn setpwent() -> Request {
        Request::new(Command::Setpwent, &[])
    }

    /// Up to `count` more entries of the walk.
    pub fn getpwent(count: u32) -> Request {
        Request::with_number(Command::Getpwent, count)
    }

    /// End the walk.
    pub fn endpwent() -> Request {
        Request::new(Command::Endpwent, &[])
    }

    /// Begin a walk of the group entries.
    pub fn setgrent() -> Request {
        Request::new(Command::Setgrent, &[])
    }

    /// Up to `count` more entries of the walk.
    pub fn getgrent(count: u32) -> Request {
        Request::with_number(Command::Getgrent, count)
    }

    /// End the walk.
    pub fn endgrent() -> Request {
        Request::new(Command::Endgrent, &[])
    }
}

/// A reply: what its header says, and its body.
#[derive(Clone, Copy, Debug)]
pub struct Reply<'a> {
    command: u32,
    errno: u32,
    body: &'a [u8],
}

impl<'a> Reply<'a> {
    /// The length of the body behind a header, from its length field.
    pub fn body_len(header: &[u8]) -> Result<usize> {
        if header.len() < HEADER_LEN {
            return Err(Error::Malformed("short reply"));
        }
        let length = get_u32(header, HDR_LENGTH) as usize;
        let body = length
            .checked_sub(HEADER_LEN)
            .ok_or(Error::Malformed("reply length below its header"))?;
        if body > MAX_REPLY_BODY {
            return Err(Error::Malformed("reply too long"));
        }
        Ok(body)
    }

    /// Read a whole reply: the header and exactly the body its length
    /// field counts.
    pub fn parse(bytes: &'a [u8]) -> Result<Reply<'a>> {
        let body = Reply::body_len(bytes)?;
        if bytes.len() != HEADER_LEN + body {
            return Err(Error::Malformed("reply length differs"));
        }
        Ok(Reply {
            command: get_u32(bytes, HDR_COMMAND),
            errno: get_u32(bytes, HDR_ERRNO),
            body: &bytes[HEADER_LEN..],
        })
    }

    /// The command the reply answers.
    pub fn command(&self) -> u32 {
        self.command
    }

    /// The errno the responder refused the request with, or `None` where
    /// it did not refuse it. A refusal has no body to read.
    pub fn errno(&self) -> Option<u32> {
        (self.errno != 0).then_some(self.errno)
    }

    fn results(&self) -> Result<(usize, &'a [u8])> {
        if self.body.len() < COUNTS {
            return Err(Error::Malformed("short reply"));
        }
        Ok((get_u32(self.body, 0) as usize, &self.body[COUNTS..]))
    }

    /// The protocol version the responder will speak.
    pub fn version(&self) -> Result<u32> {
        let mut body = self.body;
        take_u32(&mut body, "version")
    }

    /// A passwd entry, or `None` where the responder has none.
    pub fn passwd(&self) -> Result<Option<Passwd>> {
        let (count, mut rest) = self.results()?;
        match count {
            0 => Ok(None),
            1 => passwd(&mut rest).map(Some),
            _ => Err(Error::Malformed("more than one entry")),
        }
    }

    /// A group entry, or `None` where the responder has none.
    pub fn group(&self) -> Result<Option<Group>> {
        let (count, mut rest) = self.results()?;
        match count {
            0 => Ok(None),
            1 => group(&mut rest).map(Some),
            _ => Err(Error::Malformed("more than one entry")),
        }
    }

    /// The passwd entries of one step of a walk. None ends the walk.
    pub fn passwd_batch(&self) -> Result<Vec<Passwd>> {
        let (count, mut rest) = self.results()?;
        if count > rest.len() / MIN_PASSWD {
            return Err(Error::Malformed("entry count"));
        }
        (0..count).map(|_| passwd(&mut rest)).collect()
    }

    /// The group entries of one step of a walk. None ends the walk.
    pub fn group_batch(&self) -> Result<Vec<Group>> {
        let (count, mut rest) = self.results()?;
        if count > rest.len() / MIN_GROUP {
            return Err(Error::Malformed("entry count"));
        }
        (0..count).map(|_| group(&mut rest)).collect()
    }

    /// The group ids of a user. The responder counts none both for a user
    /// in no group and for a name it does not know.
    pub fn gids(&self) -> Result<Vec<u32>> {
        let (count, rest) = self.results()?;
        let (words, _) = rest.as_chunks::<4>();
        let gids = words.get(..count).ok_or(Error::Malformed("group id count"))?;
        Ok(gids.iter().map(|word| u32::from_ne_bytes(*word)).collect())
    }

    fn object(&self) -> Result<Option<(IdKind, &'a [u8])>> {
        let (count, mut rest) = self.results()?;
        match count {
            0 => return Ok(None),
            1 => {}
            _ => return Err(Error::Malformed("more than one object")),
        }
        let kind = id_kind(take_u32(&mut rest, "id type")?)?;
        Ok(Some((kind, rest)))
    }

    /// The names of a list, each with whether it is a user's, a group's, or both.
    pub fn names(&self) -> Result<Vec<(String, IdKind)>> {
        let (count, mut rest) = self.results()?;
        if count > rest.len() / 5 {
            return Err(Error::Malformed("name count"));
        }
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = id_kind(take_u32(&mut rest, "id type")?)?;
            let end = rest
                .iter()
                .position(|&byte| byte == 0)
                .ok_or(Error::Malformed("name"))?;
            names.push((identity(&rest[..end], "name")?, kind));
            rest = &rest[end + 1..];
        }
        Ok(names)
    }

    /// A SID, and whether it is a user's, a group's, or both.
    pub fn sid(&self) -> Result<Option<(Sid, IdKind)>> {
        let Some((kind, data)) = self.object()? else {
            return Ok(None);
        };
        let sid = std::str::from_utf8(sole_string(data, "SID")?)
            .ok()
            .and_then(|text| Sid::from_str(text).ok())
            .ok_or(Error::Malformed("SID"))?;
        Ok(Some((sid, kind)))
    }

    /// A name, and whether it is a user's, a group's, or both.
    pub fn name(&self) -> Result<Option<(String, IdKind)>> {
        let Some((kind, data)) = self.object()? else {
            return Ok(None);
        };
        let name = identity(sole_string(data, "name")?, "name")?;
        Ok(Some((name, kind)))
    }

    /// An id, and whether it is a user id, a group id, or both.
    pub fn id(&self) -> Result<Option<UnixId>> {
        let Some((kind, data)) = self.object()? else {
            return Ok(None);
        };
        let id: [u8; 4] = data.try_into().map_err(|_| Error::Malformed("id"))?;
        Ok(Some(UnixId {
            kind,
            id: u32::from_ne_bytes(id),
        }))
    }

    /// The answer to an account check: a PAM result, an item count, then
    /// that many items, each a type, a length and that many bytes.
    pub fn account(&self) -> Result<Account> {
        const WHAT: &str = "PAM reply";
        let mut data = self.body;
        let status = take_u32(&mut data, WHAT)? as i32;
        let count = take_u32(&mut data, WHAT)? as usize;
        if count > data.len() / 8 {
            return Err(Error::Malformed("PAM item count"));
        }
        let mut domain = None;
        for _ in 0..count {
            let kind = take_u32(&mut data, WHAT)?;
            let len = take_u32(&mut data, WHAT)? as usize;
            let (item, rest) = data.split_at_checked(len).ok_or(Error::Malformed(WHAT))?;
            data = rest;
            if kind == REPLY_DOMAIN_NAME {
                let name = sole_string(item, "domain name")?;
                domain = Some(identity(name, "domain name")?);
            }
        }
        Ok(Account {
            status: PamStatus::from_code(status),
            domain,
        })
    }

    /// An object's attributes: names and values in pairs.
    pub fn attributes(&self) -> Result<Option<Vec<(String, String)>>> {
        let Some((_, mut data)) = self.object()? else {
            return Ok(None);
        };
        let mut pairs = Vec::new();
        while !data.is_empty() {
            let name = take_string(&mut data, "attribute list")?;
            let value = take_string(&mut data, "attribute list")?;
            pairs.push((identity(name, "attribute name")?, descriptive(value)));
        }
        Ok(Some(pairs))
    }
}

fn passwd(data: &mut &[u8]) -> Result<Passwd> {
    const WHAT: &str = "passwd entry";
    let uid = take_u32(data, WHAT)?;
    let gid = take_u32(data, WHAT)?;
    let name = identity(take_string(data, WHAT)?, "user name")?;
    take_string(data, WHAT)?;
    Ok(Passwd {
        name,
        uid,
        gid,
        gecos: descriptive(take_string(data, WHAT)?),
        dir: descriptive(take_string(data, WHAT)?),
        shell: descriptive(take_string(data, WHAT)?),
    })
}

fn group(data: &mut &[u8]) -> Result<Group> {
    const WHAT: &str = "group entry";
    let gid = take_u32(data, WHAT)?;
    let count = take_u32(data, WHAT)? as usize;
    let name = identity(take_string(data, WHAT)?, "group name")?;
    take_string(data, WHAT)?;
    if count > data.len() {
        return Err(Error::Malformed("member count"));
    }
    let members = (0..count)
        .map(|_| identity(take_string(data, WHAT)?, "member name"))
        .collect::<Result<_>>()?;
    Ok(Group { name, gid, members })
}

fn put_text_item(body: &mut Vec<u8>, kind: u32, text: &str) -> Result<()> {
    if text.as_bytes().contains(&0) {
        return Err(Error::Argument("holds a NUL"));
    }
    let len = u32::try_from(text.len() + 1).map_err(|_| Error::Argument("longer than a request holds"))?;
    body.extend_from_slice(&kind.to_ne_bytes());
    body.extend_from_slice(&len.to_ne_bytes());
    body.extend_from_slice(text.as_bytes());
    body.push(0);
    Ok(())
}

fn take_u32(data: &mut &[u8], what: &'static str) -> Result<u32> {
    let (word, rest) = data.split_first_chunk::<4>().ok_or(Error::Malformed(what))?;
    *data = rest;
    Ok(u32::from_ne_bytes(*word))
}

fn take_string<'a>(data: &mut &'a [u8], what: &'static str) -> Result<&'a [u8]> {
    let end = data
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::Malformed(what))?;
    let text = &data[..end];
    *data = &data[end + 1..];
    Ok(text)
}

fn id_kind(word: u32) -> Result<IdKind> {
    match word {
        1 => Ok(IdKind::Uid),
        2 => Ok(IdKind::Gid),
        3 => Ok(IdKind::Both),
        _ => Err(Error::Malformed("id type")),
    }
}

fn sole_string<'a>(data: &'a [u8], what: &'static str) -> Result<&'a [u8]> {
    match data.split_last() {
        Some((0, text)) if !text.contains(&0) => Ok(text),
        _ => Err(Error::Malformed(what)),
    }
}

fn get_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]])
}
