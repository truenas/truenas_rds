// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::str::FromStr;

use super::types::{Dc, Domain, DomainInfo, Info, Name, SidType, TrustKind};
use crate::error::{Error, Result, Status};
use crate::types::{Group, IdKind, Passwd, Sid, UnixId, descriptive, identity};

pub(crate) const VERSION: u32 = 33;

/// Length of the fixed part of a request.
pub const REQUEST_LEN: usize = 2136;
/// Length of the fixed part of a response.
pub const RESPONSE_LEN: usize = 4008;

pub(crate) const MAX_REQUEST_EXTRA: usize = 128 * 1024;
pub(crate) const MAX_RESPONSE_EXTRA: usize = 256 * 1024 * 1024;

const FSTRING: usize = 256;

const REQ_LENGTH: usize = 0;
const REQ_CMD: usize = 4;
const REQ_PID: usize = 12;
const REQ_DOMAIN_NAME: usize = 24;
const REQ_CLIENT_NAME: usize = 280;
const REQ_CLIENT_NAME_LEN: usize = 32;
const REQ_DATA: usize = 320;
const REQ_DATA_NAME: usize = REQ_DATA + FSTRING;
const REQ_EXTRA_LEN: usize = 2128;

const RSP_LENGTH: usize = 0;
const RSP_RESULT: usize = 4;
const RSP_DATA: usize = 8;

const RESULT_OK: u32 = 2;

const NULL_SID: &str = "S-0-0";

const PW_NAME: usize = 0;
const PW_UID: usize = 512;
const PW_GID: usize = 516;
const PW_GECOS: usize = 520;
const PW_DIR: usize = 776;
const PW_SHELL: usize = 1032;
const PW_LEN: usize = 1288;

const GR_NAME: usize = 0;
const GR_GID: usize = 512;
const GR_NUM_MEM: usize = 516;
const GR_MEM_OFS: usize = 520;
const GR_LEN: usize = 524;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Command {
    InterfaceVersion = 0,
    Getpwnam = 1,
    Getpwuid = 2,
    Getpwsid = 3,
    Getgrnam = 4,
    Getgrgid = 5,
    Getgroups = 6,
    Setpwent = 7,
    Endpwent = 8,
    Getpwent = 9,
    Setgrent = 10,
    Endgrent = 11,
    Getgrent = 12,
    ListUsers = 18,
    ListGroups = 19,
    ListTrustdom = 20,
    Lookupsid = 21,
    Lookupname = 22,
    SidsToXids = 25,
    XidsToSids = 26,
    PingDc = 31,
    Ping = 32,
    Info = 33,
    DomainName = 34,
    DomainInfo = 35,
    DcInfo = 38,
    NetbiosName = 42,
    Getusersids = 44,
}

/// A request: the fixed structure, then any variable data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    bytes: Vec<u8>,
}

impl Request {
    fn new(command: Command) -> Request {
        let mut bytes = vec![0; REQUEST_LEN];
        put_u32(&mut bytes, REQ_LENGTH, REQUEST_LEN as u32);
        put_u32(&mut bytes, REQ_CMD, command as u32);
        Request { bytes }
    }

    fn with_text(command: Command, offset: usize, text: &str) -> Result<Request> {
        let mut request = Request::new(command);
        put_fstring(&mut request.bytes, offset, text)?;
        Ok(request)
    }

    fn with_number(command: Command, number: u32) -> Request {
        let mut request = Request::new(command);
        put_u32(&mut request.bytes, REQ_DATA, number);
        request
    }

    fn with_extra(command: Command, extra: Vec<u8>) -> Result<Request> {
        if extra.len() > MAX_REQUEST_EXTRA {
            return Err(Error::Argument("too many entries for one request"));
        }
        let mut request = Request::new(command);
        put_u32(&mut request.bytes, REQ_EXTRA_LEN, extra.len() as u32);
        request.bytes.extend_from_slice(&extra);
        Ok(request)
    }

    /// The bytes to send: the fixed structure, then any variable data.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Name the caller: its process id, and a name of at most 31 bytes for
    /// the daemon's log. A longer name is cut at a character boundary.
    pub fn identify(&mut self, pid: u32, name: &str) {
        put_u32(&mut self.bytes, REQ_PID, pid);
        let mut end = name.len().min(REQ_CLIENT_NAME_LEN - 1);
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        let field = &mut self.bytes[REQ_CLIENT_NAME..REQ_CLIENT_NAME + REQ_CLIENT_NAME_LEN];
        field.fill(0);
        field[..end].copy_from_slice(&name.as_bytes()[..end]);
    }

    /// The daemon's interface version.
    pub fn interface_version() -> Request {
        Request::new(Command::InterfaceVersion)
    }

    /// Whether the daemon answers at all.
    pub fn ping() -> Request {
        Request::new(Command::Ping)
    }

    /// The daemon's name separator and version.
    pub fn info() -> Request {
        Request::new(Command::Info)
    }

    /// The host's NetBIOS name.
    pub fn netbios_name() -> Request {
        Request::new(Command::NetbiosName)
    }

    /// The name of the domain the host is a member of.
    pub fn domain_name() -> Request {
        Request::new(Command::DomainName)
    }

    /// What the daemon knows of the domain `domain`.
    pub fn domain_info(domain: &str) -> Result<Request> {
        Request::with_text(Command::DomainInfo, REQ_DOMAIN_NAME, domain)
    }

    /// Every domain the daemon knows, with its trust and whether it is
    /// reachable.
    pub fn list_domains() -> Request {
        Request::new(Command::ListTrustdom)
    }

    /// Check the secure channel to a domain controller of `domain`.
    pub fn ping_dc(domain: &str) -> Result<Request> {
        Request::with_text(Command::PingDc, REQ_DOMAIN_NAME, domain)
    }

    /// The domain controllers the daemon holds for `domain`.
    pub fn dc_info(domain: &str) -> Result<Request> {
        Request::with_text(Command::DcInfo, REQ_DOMAIN_NAME, domain)
    }

    /// The passwd entry of the user `name`.
    pub fn getpwnam(name: &str) -> Result<Request> {
        Request::with_text(Command::Getpwnam, REQ_DATA, name)
    }

    /// The passwd entry of the user id `uid`.
    pub fn getpwuid(uid: u32) -> Request {
        Request::with_number(Command::Getpwuid, uid)
    }

    /// The passwd entry of the user `sid`.
    pub fn getpwsid(sid: &Sid) -> Result<Request> {
        Request::with_text(Command::Getpwsid, REQ_DATA, &sid.to_string())
    }

    /// The group entry of the group `name`.
    pub fn getgrnam(name: &str) -> Result<Request> {
        Request::with_text(Command::Getgrnam, REQ_DATA, name)
    }

    /// The group entry of the group id `gid`.
    pub fn getgrgid(gid: u32) -> Request {
        Request::with_number(Command::Getgrgid, gid)
    }

    /// The group ids of the user `name`.
    pub fn getgroups(name: &str) -> Result<Request> {
        Request::with_text(Command::Getgroups, REQ_DATA, name)
    }

    /// The SIDs of the user `sid` and of every group it is in.
    pub fn user_sids(sid: &Sid) -> Result<Request> {
        Request::with_text(Command::Getusersids, REQ_DATA, &sid.to_string())
    }

    /// The SID of `name` in `domain`. An empty domain leaves the daemon to
    /// find one.
    pub fn lookup_name(domain: &str, name: &str) -> Result<Request> {
        let mut request = Request::with_text(Command::Lookupname, REQ_DATA, domain)?;
        put_fstring(&mut request.bytes, REQ_DATA_NAME, name)?;
        Ok(request)
    }

    /// The domain and name of `sid`.
    pub fn lookup_sid(sid: &Sid) -> Result<Request> {
        Request::with_text(Command::Lookupsid, REQ_DATA, &sid.to_string())
    }

    /// The id each of `sids` maps to. The daemon reads at most 128 KiB of
    /// SIDs in one request.
    pub fn sids_to_ids(sids: &[Sid]) -> Result<Request> {
        let mut extra = Vec::new();
        for sid in sids {
            extra.extend_from_slice(sid.to_string().as_bytes());
            extra.push(b'\n');
        }
        extra.push(0);
        Request::with_extra(Command::SidsToXids, extra)
    }

    /// The SID each of `ids` maps to. Each id is a user id or a group id.
    pub fn ids_to_sids(ids: &[UnixId]) -> Result<Request> {
        let mut extra = Vec::new();
        for id in ids {
            let kind = match id.kind {
                IdKind::Uid => 'U',
                IdKind::Gid => 'G',
                IdKind::Both => {
                    return Err(Error::Argument("an id to map is a uid or a gid"));
                }
            };
            extra.extend_from_slice(format!("{kind}{}\n", id.id).as_bytes());
        }
        extra.push(0);
        Request::with_extra(Command::XidsToSids, extra)
    }

    /// The names of the users of `domain`, or of every domain when it is
    /// empty.
    pub fn list_users(domain: &str) -> Result<Request> {
        Request::with_text(Command::ListUsers, REQ_DOMAIN_NAME, domain)
    }

    /// The names of the groups of `domain`, or of every domain when it is
    /// empty.
    pub fn list_groups(domain: &str) -> Result<Request> {
        Request::with_text(Command::ListGroups, REQ_DOMAIN_NAME, domain)
    }

    /// Start an enumeration of passwd entries on this connection.
    pub fn setpwent() -> Request {
        Request::new(Command::Setpwent)
    }

    /// The next passwd entries of the enumeration, `count` at most.
    pub fn getpwent(count: u32) -> Request {
        Request::with_number(Command::Getpwent, count)
    }

    /// End the enumeration of passwd entries.
    pub fn endpwent() -> Request {
        Request::new(Command::Endpwent)
    }

    /// Start an enumeration of group entries on this connection.
    pub fn setgrent() -> Request {
        Request::new(Command::Setgrent)
    }

    /// The next group entries of the enumeration, `count` at most.
    pub fn getgrent(count: u32) -> Request {
        Request::with_number(Command::Getgrent, count)
    }

    /// End the enumeration of group entries.
    pub fn endgrent() -> Request {
        Request::new(Command::Endgrent)
    }
}

/// A response: its result, its fixed data, and its variable data.
#[derive(Clone, Copy, Debug)]
pub struct Reply<'a> {
    result: u32,
    fixed: &'a [u8],
    extra: &'a [u8],
}

impl<'a> Reply<'a> {
    /// The length of the variable data behind a fixed structure, from its
    /// length field.
    pub fn extra_len(fixed: &[u8]) -> Result<usize> {
        if fixed.len() < RESPONSE_LEN {
            return Err(Error::Malformed("short response"));
        }
        let length = get_u32(fixed, RSP_LENGTH) as usize;
        let extra = length
            .checked_sub(RESPONSE_LEN)
            .ok_or(Error::Malformed("response length below its structure"))?;
        if extra > MAX_RESPONSE_EXTRA {
            return Err(Error::Malformed("response data too long"));
        }
        Ok(extra)
    }

    /// Read a whole response: the fixed structure and exactly the variable
    /// data its length field counts.
    pub fn parse(bytes: &'a [u8]) -> Result<Reply<'a>> {
        let extra = Reply::extra_len(bytes)?;
        if bytes.len() != RESPONSE_LEN + extra {
            return Err(Error::Malformed("response length differs"));
        }
        let (fixed, extra) = bytes.split_at(RESPONSE_LEN);
        Ok(Reply {
            result: get_u32(fixed, RSP_RESULT),
            fixed,
            extra,
        })
    }

    /// Whether the request succeeded. The data of one that did not is not
    /// its report.
    pub fn is_ok(&self) -> bool {
        self.result == RESULT_OK
    }

    /// The status a failed request carries, or `None` where its code is
    /// zero. winbindd of interface version 33 sends none with the failure
    /// of any request this crate makes.
    pub fn status(&self) -> Option<Status> {
        let code = get_u32(self.fixed, RSP_DATA);
        (code != 0).then(|| Status::Nt {
            code,
            name: descriptive(fstring(self.fixed, RSP_DATA + 4)),
            message: descriptive(fstring(self.fixed, RSP_DATA + 260)),
        })
    }

    /// The daemon's interface version.
    pub fn interface_version(&self) -> u32 {
        get_u32(self.fixed, RSP_DATA)
    }

    fn num_entries(&self) -> usize {
        get_u32(self.fixed, RSP_DATA) as usize
    }

    fn extra_text(&self) -> Result<&'a str> {
        let end = self
            .extra
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.extra.len());
        std::str::from_utf8(&self.extra[..end]).map_err(|_| Error::Malformed("text is not UTF-8"))
    }

    /// The string at the start of the fixed data: a domain or host name.
    pub fn name(&self) -> Result<String> {
        identity(fstring(self.fixed, RSP_DATA), "name")
    }

    /// The variable data as one string: a directory, or a domain
    /// controller's name.
    pub fn text(&self) -> Result<String> {
        Ok(self.extra_text()?.to_owned())
    }

    /// The daemon's name separator and version.
    pub fn info(&self) -> Result<Info> {
        let separator = self.fixed[RSP_DATA];
        if !separator.is_ascii() || separator == 0 {
            return Err(Error::Malformed("separator"));
        }
        Ok(Info {
            separator: separator as char,
            version: descriptive(fstring(self.fixed, RSP_DATA + 1)),
        })
    }

    /// A passwd entry.
    pub fn passwd(&self) -> Result<Passwd> {
        passwd(&self.fixed[RSP_DATA..RSP_DATA + PW_LEN])
    }

    /// A group entry, with its members from the variable data.
    pub fn group(&self) -> Result<Group> {
        let entry = &self.fixed[RSP_DATA..RSP_DATA + GR_LEN];
        let count = get_u32(entry, GR_NUM_MEM) as usize;
        group(entry, members(self.extra, count)?)
    }

    /// Group ids.
    pub fn gids(&self) -> Result<Vec<u32>> {
        let count = self.num_entries();
        let bytes = count
            .checked_mul(4)
            .and_then(|len| self.extra.get(..len))
            .ok_or(Error::Malformed("group ids"))?;
        let (ids, _) = bytes.as_chunks::<4>();
        Ok(ids.iter().map(|id| u32::from_ne_bytes(*id)).collect())
    }

    /// SIDs, one to a line.
    pub fn sids(&self) -> Result<Vec<Sid>> {
        let count = self.num_entries();
        let mut lines = self.extra_text()?.split('\n');
        let mut sids = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let line = lines.next().ok_or(Error::Malformed("SID list"))?;
            sids.push(wire_sid(line)?);
        }
        Ok(sids)
    }

    /// The SID of a name, and what kind of thing it names, or `None` for a
    /// name the daemon does not know: it answers that with the null SID.
    pub fn sid(&self) -> Result<Option<(Sid, SidType)>> {
        let sid = std::str::from_utf8(fstring(self.fixed, RSP_DATA)).map_err(|_| Error::Malformed("SID"))?;
        if sid == NULL_SID {
            return Ok(None);
        }
        let kind = get_u32(self.fixed, RSP_DATA + FSTRING);
        Ok(Some((wire_sid(sid)?, SidType::from_code(kind))))
    }

    /// The domain and name of a SID, and what kind of thing it names. The name must be present, except that
    /// of a domain's own SID, which winbindd gives as empty.
    pub fn lookup(&self) -> Result<Name> {
        let kind = SidType::from_code(get_u32(self.fixed, RSP_DATA + 2 * FSTRING));
        let name = fstring(self.fixed, RSP_DATA + FSTRING);
        let name = match kind {
            SidType::Domain => std::str::from_utf8(name)
                .map_err(|_| Error::Malformed("name"))?
                .to_owned(),
            _ => identity(name, "name")?,
        };
        Ok(Name {
            domain: descriptive(fstring(self.fixed, RSP_DATA)),
            name,
            kind,
        })
    }

    /// The ids of `count` SIDs, in the order asked. A SID with no id is
    /// `None`.
    pub fn ids(&self, count: usize) -> Result<Vec<Option<UnixId>>> {
        let mut lines = self.extra_text()?.split('\n');
        let mut ids = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let line = lines.next().ok_or(Error::Malformed("id list"))?;
            let kind = match line.as_bytes().first() {
                Some(b'U') => IdKind::Uid,
                Some(b'G') => IdKind::Gid,
                Some(b'B') => IdKind::Both,
                _ => {
                    ids.push(None);
                    continue;
                }
            };
            let id = line[1..].parse().map_err(|_| Error::Malformed("id"))?;
            ids.push(Some(UnixId { kind, id }));
        }
        if lines.next() != Some("") {
            return Err(Error::Malformed("id list"));
        }
        Ok(ids)
    }

    /// The SIDs of `count` ids, in the order asked. An id with no SID is
    /// `None`.
    pub fn mapped_sids(&self, count: usize) -> Result<Vec<Option<Sid>>> {
        let mut lines = self.extra_text()?.split('\n');
        let mut sids = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let line = lines.next().ok_or(Error::Malformed("SID list"))?;
            sids.push(Sid::from_str(line).ok());
        }
        Ok(sids)
    }

    /// Names, separated by commas.
    pub fn names(&self) -> Result<Vec<String>> {
        let count = self.num_entries();
        if count == 0 {
            return Ok(Vec::new());
        }
        let names: Vec<String> = self
            .extra_text()?
            .split(',')
            .map(|name| identity(name.as_bytes(), "name"))
            .collect::<Result<_>>()?;
        if names.len() != count {
            return Err(Error::Malformed("name list"));
        }
        Ok(names)
    }

    /// The daemon's domains, one to a line. The count is of the daemon's
    /// cache of trusted domains, and a domain whose trust it cannot name
    /// is left out of the lines. So the lines may be fewer than the count
    /// but never more.
    pub fn domains(&self) -> Result<Vec<Domain>> {
        let text = self.extra_text()?;
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let domains: Vec<Domain> = text.split('\n').map(domain).collect::<Result<_>>()?;
        if domains.len() > self.num_entries() {
            return Err(Error::Malformed("domain list"));
        }
        Ok(domains)
    }

    /// What the daemon knows of one domain.
    pub fn domain_info(&self) -> Result<DomainInfo> {
        let base = RSP_DATA;
        let sid = std::str::from_utf8(fstring(self.fixed, base + 2 * FSTRING))
            .ok()
            .and_then(|sid| Sid::from_str(sid).ok());
        let flags = base + 3 * FSTRING;
        Ok(DomainInfo {
            name: identity(fstring(self.fixed, base), "domain name")?,
            dns_name: descriptive(fstring(self.fixed, base + FSTRING)),
            sid,
            native_mode: self.fixed[flags] != 0,
            active_directory: self.fixed[flags + 1] != 0,
            primary: self.fixed[flags + 2] != 0,
        })
    }

    /// Domain controllers: a name line, then an address line, for each.
    pub fn dcs(&self) -> Result<Vec<Dc>> {
        let count = self.num_entries();
        let mut lines = self.extra_text()?.split('\n');
        let mut dcs = Vec::with_capacity(count.min(1024));
        for _ in 0..count {
            let name = lines.next().ok_or(Error::Malformed("DC list"))?;
            let address = lines.next().ok_or(Error::Malformed("DC list"))?;
            dcs.push(Dc {
                name: name.to_owned(),
                address: address.to_owned(),
            });
        }
        Ok(dcs)
    }

    /// A batch of passwd entries.
    pub fn passwd_batch(&self) -> Result<Vec<Passwd>> {
        let count = self.num_entries();
        let entries = count
            .checked_mul(PW_LEN)
            .and_then(|len| self.extra.get(..len))
            .ok_or(Error::Malformed("passwd batch"))?;
        let (entries, _) = entries.as_chunks::<PW_LEN>();
        entries.iter().map(|entry| passwd(entry)).collect()
    }

    /// A batch of group entries. Each entry's members follow the entries,
    /// at the offset the entry names.
    pub fn group_batch(&self) -> Result<Vec<Group>> {
        const BAD: Error = Error::Malformed("group batch");
        let count = self.num_entries();
        let entries_len = count.checked_mul(GR_LEN).ok_or(BAD)?;
        let entries = self.extra.get(..entries_len).ok_or(BAD)?;
        let lists = &self.extra[entries_len..];
        let (entries, _) = entries.as_chunks::<GR_LEN>();
        entries
            .iter()
            .map(|entry| {
                let count = get_u32(entry, GR_NUM_MEM) as usize;
                let offset = get_u32(entry, GR_MEM_OFS) as usize;
                let list = if count == 0 {
                    &[][..]
                } else {
                    lists.get(offset..).ok_or(BAD)?
                };
                group(entry, members(list, count)?)
            })
            .collect()
    }
}

fn passwd(entry: &[u8]) -> Result<Passwd> {
    Ok(Passwd {
        name: identity(fstring(entry, PW_NAME), "user name")?,
        uid: get_u32(entry, PW_UID),
        gid: get_u32(entry, PW_GID),
        gecos: descriptive(fstring(entry, PW_GECOS)),
        dir: descriptive(fstring(entry, PW_DIR)),
        shell: descriptive(fstring(entry, PW_SHELL)),
    })
}

fn group(entry: &[u8], members: Vec<String>) -> Result<Group> {
    Ok(Group {
        name: identity(fstring(entry, GR_NAME), "group name")?,
        gid: get_u32(entry, GR_GID),
        members,
    })
}

fn members(list: &[u8], count: usize) -> Result<Vec<String>> {
    if count == 0 {
        return Ok(Vec::new());
    }
    let end = list.iter().position(|b| *b == 0).unwrap_or(list.len());
    let members: Vec<String> = list[..end]
        .split(|b| *b == b',')
        .map(|name| identity(name, "member name"))
        .collect::<Result<_>>()?;
    if members.len() != count {
        return Err(Error::Malformed("member list"));
    }
    Ok(members)
}

fn domain(line: &str) -> Result<Domain> {
    let fields: Vec<&str> = line.split('\\').collect();
    let [name, dns_name, sid, kind, transitive, incoming, outgoing, online] = fields[..] else {
        return Err(Error::Malformed("domain line"));
    };
    Ok(Domain {
        name: identity(name.as_bytes(), "domain name")?,
        dns_name: dns_name.to_owned(),
        sid: Sid::from_str(sid).ok(),
        kind: TrustKind::from_text(kind),
        transitive: transitive == "Yes",
        incoming: incoming == "Yes",
        outgoing: outgoing == "Yes",
        online: online == "Online",
    })
}

fn wire_sid(text: &str) -> Result<Sid> {
    Sid::from_str(text).map_err(|_| Error::Malformed("SID"))
}

fn fstring(buf: &[u8], offset: usize) -> &[u8] {
    let field = &buf[offset..offset + FSTRING];
    let end = field.iter().position(|b| *b == 0).unwrap_or(FSTRING);
    &field[..end]
}

fn put_fstring(buf: &mut [u8], offset: usize, text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    if bytes.len() >= FSTRING {
        return Err(Error::Argument("longer than 255 bytes"));
    }
    if bytes.contains(&0) {
        return Err(Error::Argument("holds a NUL"));
    }
    buf[offset..offset + bytes.len()].copy_from_slice(bytes);
    Ok(())
}

fn get_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]])
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}
