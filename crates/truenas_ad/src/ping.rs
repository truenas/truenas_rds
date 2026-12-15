// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The LDAP ping of [MS-ADTS] 6.3.3, encoded and decoded without I/O.
//!
//! The request is an LDAP search of the rootDSE for the `netlogon`
//! attribute, whose filter carries what the client tells the DC. The reply
//! is that attribute, a `NETLOGON_SAM_LOGON_RESPONSE_EX` of [MS-ADTS]
//! 6.3.1.9. Both travel over UDP as messages of `truenas_ldap`'s codec.

use std::net::Ipv4Addr;
use std::ops::BitOr;

use truenas_ldap::ber::{self, Lengths, Reader, tag};
use truenas_ldap::{DerefAliases, Filter, Message, Op, ResultCode, Scope, SearchRequest};

use crate::error::{Error, Result, codec};
use crate::sid::Sid;

/// NETLOGON_NT_VERSION_5EX of [MS-ADTS] 6.3.1.1, which asks for the reply
/// of 6.3.1.9.
pub const NT_VERSION_5EX: u32 = 0x0000_0004;
/// NETLOGON_NT_VERSION_5EX_WITH_IP, which also asks for the DC's IPv4
/// address.
pub const NT_VERSION_5EX_WITH_IP: u32 = 0x0000_0008;
/// NETLOGON_NT_VERSION_WITH_CLOSEST_SITE, which also asks for the site
/// closest to the client's.
pub const NT_VERSION_WITH_CLOSEST_SITE: u32 = 0x0000_0010;

/// The reply's operation codes of [MS-ADTS] 6.3.1.3.
pub const LOGON_SAM_LOGON_RESPONSE_EX: u16 = 23;
/// The DC is paused, or not yet in step with its domain.
pub const LOGON_SAM_PAUSE_RESPONSE_EX: u16 = 24;
/// The ping named a user the DC does not know.
pub const LOGON_SAM_USER_UNKNOWN_EX: u16 = 25;

/// The largest message id, RFC 4511 §4.1.1's `maxInt`. Zero is not one a
/// request may take, so a ping's id is from 1 to this.
pub const MAX_MESSAGE_ID: u32 = i32::MAX as u32;

const NETLOGON: &str = "netlogon";

const NO_LIMIT: i32 = 0;

const GUID_LEN: usize = 16;

const NAMES: usize = 8;

const TRAILER_LEN: usize = 8;

const AF_INET: u16 = 2;

const SOCKADDR_IN_LEN: u8 = 16;

const MAX_LABEL: usize = 63;

const MAX_NAME: usize = 255;

const KIND: u8 = 0xc0;
const LABEL: u8 = 0x00;
const POINTER: u8 = 0xc0;
const POINTER_LEN: usize = 2;

/// The DS_FLAG bits of [MS-ADTS] 6.3.1.2, which say what a DC is and
/// offers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DcFlags(pub u32);

impl DcFlags {
    /// The DC holds the PDC role.
    pub const PDC: DcFlags = DcFlags(0x0000_0001);
    /// The DC is a global catalog.
    pub const GC: DcFlags = DcFlags(0x0000_0004);
    /// The DC is an LDAP server.
    pub const LDAP: DcFlags = DcFlags(0x0000_0008);
    /// The server is a DC.
    pub const DS: DcFlags = DcFlags(0x0000_0010);
    /// The DC runs a KDC.
    pub const KDC: DcFlags = DcFlags(0x0000_0020);
    /// The DC runs the time service.
    pub const TIMESERV: DcFlags = DcFlags(0x0000_0040);
    /// The DC is in the client's site.
    pub const CLOSEST: DcFlags = DcFlags(0x0000_0080);
    /// The DC is not read-only.
    pub const WRITABLE: DcFlags = DcFlags(0x0000_0100);
    /// The DC is a reliable time source.
    pub const GOOD_TIMESERV: DcFlags = DcFlags(0x0000_0200);
    /// The naming context is an application one.
    pub const NDNC: DcFlags = DcFlags(0x0000_0400);
    /// The DC is read-only.
    pub const RODC: DcFlags = DcFlags(0x0000_0800);
    /// The DC is writable and newer than Windows Server 2003 R2.
    pub const FULL_SECRET_DOMAIN_6: DcFlags = DcFlags(0x0000_1000);
    /// The DC runs Active Directory Web Services.
    pub const WS: DcFlags = DcFlags(0x0000_2000);
    /// The DC is newer than Windows Server 2008 R2.
    pub const DS_8: DcFlags = DcFlags(0x0000_4000);
    /// The DC is newer than Windows Server 2012.
    pub const DS_9: DcFlags = DcFlags(0x0000_8000);
    /// The DC is newer than Windows Server 2012 R2.
    pub const DS_10: DcFlags = DcFlags(0x0001_0000);
    /// The DC is newer than Windows Server 2022.
    pub const DS_13: DcFlags = DcFlags(0x0004_0000);
    /// The DC has a DNS name.
    pub const DNS_CONTROLLER: DcFlags = DcFlags(0x2000_0000);
    /// The naming context is a domain's.
    pub const DNS_DOMAIN: DcFlags = DcFlags(0x4000_0000);
    /// The naming context is the forest's root.
    pub const DNS_FOREST: DcFlags = DcFlags(0x8000_0000);

    /// Whether every flag of `other` is set.
    pub fn contains(self, other: DcFlags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for DcFlags {
    type Output = DcFlags;

    fn bitor(self, other: DcFlags) -> DcFlags {
        DcFlags(self.0 | other.0)
    }
}

/// What a client tells a DC in an LDAP ping, [MS-ADTS] 6.3.3. Each element
/// that is set becomes one equality match of the filter.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ping {
    /// `DnsDomain`, the DNS name of the domain asked about.
    pub domain: Option<String>,
    /// `DnsHostName`, the client's own DNS name.
    pub dns_host: Option<String>,
    /// `Host`, the client's NetBIOS name.
    pub host: Option<String>,
    /// `User`, an account whose presence the DC is to confirm.
    pub user: Option<String>,
    /// `AAC`, the `userAccountControl` bits that the account must have one
    /// of.
    pub account_control: Option<u32>,
    /// `DomainSid`, the domain's SID.
    pub domain_sid: Option<Sid>,
    /// `DomainGuid`, the domain's GUID as the 16 bytes of [MS-DTYP] 2.3.4.
    pub domain_guid: Option<[u8; GUID_LEN]>,
    /// `NtVer`, the NETLOGON_NT_VERSION options of [MS-ADTS] 6.3.1.1.
    pub nt_version: u32,
}

impl Ping {
    /// A ping for the domain `domain` that asks for the reply of [MS-ADTS]
    /// 6.3.1.9.
    pub fn for_domain(domain: &str) -> Ping {
        Ping {
            domain: Some(domain.to_owned()),
            nt_version: NT_VERSION_5EX,
            ..Ping::default()
        }
    }

    /// The request: the LDAP message `message_id` of RFC 4511 §4.5.1, a
    /// search of the rootDSE at base scope for `netlogon`. Its filter is an
    /// `and` of an equality match for each element that is set, in the order
    /// of [MS-ADTS] 6.3.3's example. Each constructed element's length is
    /// four bytes long, as Windows writes it, and each primitive's is as
    /// short as it can be.
    pub fn encode(&self, message_id: u32) -> Result<Vec<u8>> {
        let id = i32::try_from(message_id)
            .ok()
            .filter(|id| *id != 0)
            .ok_or(Error::Invalid("a message id outside 1 to 2^31 - 1"))?;
        let account_control = self.account_control.map(u32::to_le_bytes);
        let domain_sid = self.domain_sid.as_ref().map(Sid::to_bytes);
        let nt_version = self.nt_version.to_le_bytes();
        let elements: [(&str, Option<&[u8]>); 8] = [
            ("DnsDomain", self.domain.as_deref().map(str::as_bytes)),
            ("DnsHostName", self.dns_host.as_deref().map(str::as_bytes)),
            ("Host", self.host.as_deref().map(str::as_bytes)),
            ("User", self.user.as_deref().map(str::as_bytes)),
            ("AAC", account_control.as_ref().map(<[u8; 4]>::as_slice)),
            ("DomainSid", domain_sid.as_deref()),
            (
                "DomainGuid",
                self.domain_guid.as_ref().map(<[u8; GUID_LEN]>::as_slice),
            ),
            ("NtVer", Some(&nt_version)),
        ];
        let matches = elements
            .into_iter()
            .filter_map(|(name, value)| Some(Filter::equality(name, value?)))
            .collect();
        let message = Message {
            id,
            op: Op::SearchRequest(SearchRequest {
                base: "".into(),
                scope: Scope::Base,
                deref: DerefAliases::Never,
                size_limit: NO_LIMIT,
                time_limit: NO_LIMIT,
                types_only: false,
                filter: Filter::And(matches),
                attributes: vec![NETLOGON.into()],
            }),
            controls: Vec::new(),
        };
        Ok(message.node().encode_with(Lengths::Four))
    }
}

/// The `netlogon` value of the reply to the ping `message_id`, from a
/// datagram of LDAP messages. Messages of other ids are passed over. A DC
/// that finds the filter invalid answers with an entry of no attributes,
/// [MS-ADTS] 6.3.3.3, which is `Ok(None)`.
pub fn netlogon(datagram: &[u8], message_id: u32) -> Result<Option<Vec<u8>>> {
    let mut rest = datagram;
    let mut seen = false;
    while !rest.is_empty() {
        let (_, header, size) = ber::peek_header(rest)
            .map_err(codec)?
            .ok_or(Error::Malformed("an LDAP message cut short"))?;
        let end = header
            .checked_add(size)
            .filter(|end| *end <= rest.len())
            .ok_or(Error::Malformed("an LDAP message cut short"))?;
        let (bytes, after) = rest.split_at(end);
        rest = after;
        let mut message = Reader::new(bytes);
        let mut fields = message
            .constructed(tag::SEQUENCE, "an LDAP message")
            .map_err(codec)?;
        if fields.integer(tag::INTEGER, "a message id").map_err(codec)? != i64::from(message_id) {
            continue;
        }
        seen = true;
        match Message::decode(bytes).map_err(codec)?.op {
            Op::SearchResultEntry(entry) => {
                if let Some(value) = entry.values(NETLOGON).first() {
                    return Ok(Some(value.to_vec()));
                }
            }
            Op::SearchResultDone(result) => {
                if result.code != ResultCode::SUCCESS {
                    return Err(Error::Malformed("a ping answered with a failure"));
                }
            }
            _ => return Err(Error::Malformed("an answer that is not a search's")),
        }
    }
    if !seen {
        return Err(Error::Malformed("no answer to the ping"));
    }
    Ok(None)
}

/// A DC's reply to a ping, the NETLOGON_SAM_LOGON_RESPONSE_EX of [MS-ADTS]
/// 6.3.1.9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Netlogon {
    /// The operation code of [MS-ADTS] 6.3.1.3.
    pub opcode: u16,
    /// What the DC is and offers.
    pub flags: DcFlags,
    /// The GUID of the domain, as the 16 bytes of [MS-DTYP] 2.3.4.
    pub domain_guid: [u8; GUID_LEN],
    /// The forest's DNS name.
    pub forest: String,
    /// The domain's DNS name.
    pub domain: String,
    /// The DC's DNS name.
    pub host: String,
    /// The domain's NetBIOS name.
    pub netbios_domain: String,
    /// The DC's NetBIOS name.
    pub netbios_host: String,
    /// The user the ping named, if it named one.
    pub user: String,
    /// The DC's site. Empty where the reply gives none that is one DNS
    /// label.
    pub dc_site: String,
    /// The client's site, as the DC sees it. Empty where the DC could not
    /// place the client, or gives a site that is not one DNS label.
    pub client_site: String,
    /// The DC's IPv4 address, where the ping asked for it.
    pub address: Option<Ipv4Addr>,
    /// The site closest to the client's, where the ping asked and the DC
    /// knows one that is one DNS label.
    pub next_closest_site: Option<String>,
    /// The NETLOGON_NT_VERSION options of the reply.
    pub nt_version: u32,
}

impl Netlogon {
    /// Read the reply to a ping that asked with the NETLOGON_NT_VERSION
    /// options `asked`, which say what follows the names. All numbers are
    /// little-endian. Each name is UTF-8, compressed as RFC 1035 §4.1.4 has
    /// it with each pointer counted from the start of `bytes`, as [MS-ADTS]
    /// 6.3.7 says.
    pub fn decode(bytes: &[u8], asked: u32) -> Result<Netlogon> {
        let mut at = 0;
        let mut take = |count: usize| -> Result<&[u8]> {
            let taken = bytes
                .get(at..at + count)
                .ok_or(Error::Malformed("a ping's reply cut short"))?;
            at += count;
            Ok(taken)
        };
        let opcode = u16::from_le_bytes(take(size_of::<u16>())?.try_into().unwrap());
        let ex = [
            LOGON_SAM_LOGON_RESPONSE_EX,
            LOGON_SAM_PAUSE_RESPONSE_EX,
            LOGON_SAM_USER_UNKNOWN_EX,
        ];
        if !ex.contains(&opcode) {
            return Err(Error::Malformed("a ping's reply of another form"));
        }
        take(size_of::<u16>())?;
        let flags = DcFlags(u32::from_le_bytes(take(size_of::<u32>())?.try_into().unwrap()));
        let domain_guid: [u8; GUID_LEN] = take(GUID_LEN)?.try_into().unwrap();
        let mut names = Vec::with_capacity(NAMES);
        for _ in 0..NAMES {
            let (name, next) = read_name(bytes, at)?;
            names.push(name);
            at = next;
        }
        let mut take = |count: usize| -> Result<&[u8]> {
            let taken = bytes
                .get(at..at + count)
                .ok_or(Error::Malformed("a ping's reply cut short"))?;
            at += count;
            Ok(taken)
        };
        let mut address = None;
        if asked & NT_VERSION_5EX_WITH_IP != 0 {
            let size = usize::from(take(1)?[0]);
            if let [low, high, _, _, a, b, c, d, ..] = *take(size)?
                && u16::from_le_bytes([low, high]) == AF_INET
            {
                address = Some(Ipv4Addr::new(a, b, c, d));
            }
        }
        let mut next_closest_site = None;
        if asked & NT_VERSION_WITH_CLOSEST_SITE != 0 && bytes.len() > at + TRAILER_LEN {
            let (name, next) = read_name(bytes, at)?;
            next_closest_site = Some(name);
            at = next;
        }
        if bytes.len() != at + TRAILER_LEN {
            return Err(Error::Malformed("a ping's reply of the wrong length"));
        }
        let nt_version = u32::from_le_bytes(bytes[at..at + size_of::<u32>()].try_into().unwrap());
        let [
            forest,
            domain,
            host,
            netbios_domain,
            netbios_host,
            user,
            dc_site,
            client_site,
        ] = <[String; NAMES]>::try_from(names).unwrap();
        if ![&forest, &domain, &host].iter().all(|name| dns_name(name)) {
            return Err(Error::Malformed(
                "a name in a ping's reply that is not a DNS name",
            ));
        }
        let site = |name: String| if dns_label(&name) { name } else { String::new() };
        Ok(Netlogon {
            opcode,
            flags,
            domain_guid,
            forest,
            domain,
            host,
            netbios_domain,
            netbios_host,
            user,
            dc_site: site(dc_site),
            client_site: site(client_site),
            address,
            next_closest_site: next_closest_site.filter(|name| dns_label(name)),
            nt_version,
        })
    }
}

impl Netlogon {
    /// The NETLOGON_SAM_LOGON_RESPONSE_EX of [MS-ADTS] 6.3.1.9 that holds this reply, and the
    /// NETLOGON_NT_VERSION options under which [`Netlogon::decode`] reads it back. Each name is written
    /// whole, without compression. The DC's address and the closest site are written where the reply has
    /// them, and the options ask for each that is. A name that is not labels of 1 to 63 bytes joined by dots,
    /// of 255 bytes at most, is [`Error::Invalid`], since it could not be read back as itself.
    pub fn encode(&self) -> Result<(Vec<u8>, u32)> {
        let mut asked = NT_VERSION_5EX;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&self.opcode.to_le_bytes());
        bytes.extend_from_slice(&[0; size_of::<u16>()]);
        bytes.extend_from_slice(&self.flags.0.to_le_bytes());
        bytes.extend_from_slice(&self.domain_guid);
        let names = [
            &self.forest,
            &self.domain,
            &self.host,
            &self.netbios_domain,
            &self.netbios_host,
            &self.user,
            &self.dc_site,
            &self.client_site,
        ];
        for name in names {
            write_name(&mut bytes, name)?;
        }
        if let Some(address) = self.address {
            asked |= NT_VERSION_5EX_WITH_IP;
            bytes.push(SOCKADDR_IN_LEN);
            bytes.extend_from_slice(&AF_INET.to_le_bytes());
            bytes.extend_from_slice(&[0; size_of::<u16>()]);
            bytes.extend_from_slice(&address.octets());
            bytes.extend_from_slice(&[0; 8]);
        }
        if let Some(site) = &self.next_closest_site {
            asked |= NT_VERSION_WITH_CLOSEST_SITE;
            write_name(&mut bytes, site)?;
        }
        bytes.extend_from_slice(&self.nt_version.to_le_bytes());
        bytes.extend_from_slice(&[0xff; 2 * size_of::<u16>()]);
        Ok((bytes, asked))
    }
}

fn write_name(bytes: &mut Vec<u8>, name: &str) -> Result<()> {
    let mut length = 0;
    if !name.is_empty() {
        for label in name.split('.') {
            if !(1..=MAX_LABEL).contains(&label.len()) {
                return Err(Error::Invalid("a name with a label that is empty or too long"));
            }
            length += 1 + label.len();
            if length > MAX_NAME {
                return Err(Error::Invalid("a name of more than 255 bytes"));
            }
            bytes.push(label.len() as u8);
            bytes.extend_from_slice(label.as_bytes());
        }
    }
    bytes.push(0);
    Ok(())
}

fn dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty() && name.len() <= 253 && name.split('.').all(dns_label)
}

fn dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn read_name(bytes: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut length = 0;
    let mut at = start;
    let mut end = None;
    loop {
        let size = *bytes.get(at).ok_or(Error::Malformed("a name cut short"))?;
        match size & KIND {
            LABEL if size == 0 => break,
            LABEL => {
                let size = usize::from(size);
                let label = bytes
                    .get(at + 1..at + 1 + size)
                    .ok_or(Error::Malformed("a label cut short"))?;
                length += 1 + size;
                if length > MAX_NAME {
                    return Err(Error::Malformed("a name of more than 255 bytes"));
                }
                let label =
                    std::str::from_utf8(label).map_err(|_| Error::Malformed("a label that is not UTF-8"))?;
                labels.push(label.to_owned());
                at += 1 + size;
            }
            POINTER => {
                let low = *bytes.get(at + 1).ok_or(Error::Malformed("a pointer cut short"))?;
                let target = usize::from(u16::from_be_bytes([size & !KIND, low]));
                if target >= at {
                    return Err(Error::Malformed("a pointer that does not point back"));
                }
                end.get_or_insert(at + POINTER_LEN);
                at = target;
            }
            _ => return Err(Error::Malformed("a label of an unknown type")),
        }
    }
    Ok((labels.join("."), end.unwrap_or(at + 1)))
}
