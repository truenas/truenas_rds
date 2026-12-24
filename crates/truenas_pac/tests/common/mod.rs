// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

#![allow(dead_code)]

/// [MS-PAC] 2.3 and 2.4.
pub fn pac(buffers: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut offsets = Vec::with_capacity(buffers.len());
    let mut at = 8 + 16 * buffers.len();
    for (_, bytes) in buffers {
        at = at.next_multiple_of(8);
        offsets.push(at);
        at += bytes.len();
    }
    let mut out = Vec::with_capacity(at);
    out.extend((buffers.len() as u32).to_le_bytes());
    out.extend(0_u32.to_le_bytes());
    for ((kind, bytes), offset) in buffers.iter().zip(&offsets) {
        out.extend(kind.to_le_bytes());
        out.extend((bytes.len() as u32).to_le_bytes());
        out.extend((*offset as u64).to_le_bytes());
    }
    for ((_, bytes), offset) in buffers.iter().zip(&offsets) {
        out.resize(*offset, 0);
        out.extend(bytes);
    }
    out
}

/// [MS-DTYP] 2.4.2.2.
pub fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
    let mut out = vec![1, subs.len() as u8, 0, 0, 0, 0, 0, authority];
    for sub in subs {
        out.extend(sub.to_le_bytes());
    }
    out
}

/// [MS-PAC] 2.7.
pub fn client_info(auth_time: u64, name: &str) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = auth_time.to_le_bytes().to_vec();
    out.extend((name.len() as u16).to_le_bytes());
    out.extend(name);
    out
}

/// [MS-PAC] 2.10.
pub fn upn_dns(upn: &str, dns: &str, flags: u32, extended: Option<(&str, Vec<u8>)>) -> Vec<u8> {
    let text = |value: &str| -> Vec<u8> { value.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let mut parts = vec![text(upn), text(dns)];
    if let Some((sam, sid)) = &extended {
        parts.push(text(sam));
        parts.push(sid.clone());
    }
    let fixed: usize = if extended.is_some() { 20 } else { 12 };
    let mut at = fixed;
    let mut places = Vec::new();
    for part in &parts {
        at = at.next_multiple_of(8);
        places.push(at);
        at += part.len();
    }
    let mut out = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        if index == 2 {
            out.extend(flags.to_le_bytes());
        }
        out.extend((part.len() as u16).to_le_bytes());
        out.extend((places[index] as u16).to_le_bytes());
    }
    if extended.is_none() {
        out.extend(flags.to_le_bytes());
    }
    for (part, place) in parts.iter().zip(&places) {
        out.resize(*place, 0);
        out.extend(part);
    }
    out
}

/// [MS-RPCE] 2.2.6.
pub struct Ndr {
    body: Vec<u8>,
    referent: u32,
}

impl Default for Ndr {
    fn default() -> Ndr {
        Ndr {
            body: Vec::new(),
            referent: 0x0002_0000,
        }
    }
}

impl Ndr {
    pub fn align(&mut self, to: usize) {
        while !self.body.len().is_multiple_of(to) {
            self.body.push(0);
        }
    }

    pub fn u8(&mut self, value: u8) {
        self.body.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.align(2);
        self.body.extend(value.to_le_bytes());
    }

    pub fn u32(&mut self, value: u32) {
        self.align(4);
        self.body.extend(value.to_le_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.align(8);
        self.body.extend(value.to_le_bytes());
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.body.extend(bytes);
    }

    pub fn pointer(&mut self, set: bool) {
        let id = if set {
            self.referent += 4;
            self.referent
        } else {
            0
        };
        self.u32(id);
    }

    /// [MS-DTYP] 2.4.2.3.
    pub fn rpc_sid(&mut self, packet: &[u8]) {
        self.u32(u32::from(packet[1]));
        self.bytes(packet);
    }

    pub fn text(&mut self, value: &str) {
        let units: Vec<u16> = value.encode_utf16().collect();
        self.u32(units.len() as u32);
        self.u32(0);
        self.u32(units.len() as u32);
        for unit in units {
            self.u16(unit);
        }
    }

    /// [MS-DTYP] 2.3.10.
    pub fn string_header(&mut self, value: Option<&str>) {
        let length = value.map_or(0, |value| 2 * value.encode_utf16().count()) as u16;
        self.u16(length);
        self.u16(length);
        self.pointer(value.is_some());
    }

    /// [MS-ADTS] 2.2.18.1.
    pub fn terminated(&mut self, value: &str) {
        let units: Vec<u16> = value.encode_utf16().chain([0]).collect();
        self.u32(units.len() as u32);
        self.u32(0);
        self.u32(units.len() as u32);
        for unit in units {
            self.u16(unit);
        }
    }

    /// [MS-PAC] 2.2.2.
    pub fn memberships(&mut self, groups: &[(u32, u32)]) {
        self.u32(groups.len() as u32);
        for (rid, attributes) in groups {
            self.u32(*rid);
            self.u32(*attributes);
        }
    }

    /// [MS-PAC] 2.2.1.
    pub fn extra_sids(&mut self, extra: &[(Option<Vec<u8>>, u32)]) {
        self.u32(extra.len() as u32);
        for (sid, attributes) in extra {
            self.pointer(sid.is_some());
            self.u32(*attributes);
        }
        for sid in extra.iter().filter_map(|(sid, _)| sid.as_ref()) {
            self.rpc_sid(sid);
        }
    }

    /// [MS-RPCE] 2.2.6.1 and 2.2.6.2.
    pub fn serialized(mut self) -> Vec<u8> {
        self.align(8);
        let mut out = vec![0x01, 0x10, 0x08, 0x00, 0xcc, 0xcc, 0xcc, 0xcc];
        out.extend((self.body.len() as u32).to_le_bytes());
        out.extend(0_u32.to_le_bytes());
        out.extend(self.body);
        out
    }
}

#[derive(Clone, Default)]
pub struct Logon {
    pub logoff: u64,
    pub kick_off: u64,
    pub effective_name: Option<String>,
    pub user_id: u32,
    pub primary_group_id: u32,
    pub groups: Option<Vec<(u32, u32)>>,
    pub group_count: Option<u32>,
    pub user_flags: u32,
    pub logon_domain_name: Option<String>,
    pub domain: Option<Vec<u8>>,
    pub extra: Option<Vec<(Option<Vec<u8>>, u32)>>,
    pub resource_domain: Option<Vec<u8>>,
    pub resources: Option<Vec<(u32, u32)>>,
}

/// [MS-PAC] 2.5.
pub fn logon(logon: &Logon) -> Vec<u8> {
    let mut n = Ndr::default();
    n.pointer(true);
    // LogonTime, LogoffTime and KickOffTime, then PasswordLastSet, PasswordCanChange and PasswordMustChange.
    n.u32(0);
    n.u32(0);
    for time in [logon.logoff, logon.kick_off] {
        n.u32(time as u32);
        n.u32((time >> 32) as u32);
    }
    for _ in 0..6 {
        n.u32(0);
    }
    n.string_header(logon.effective_name.as_deref());
    for _ in 0..5 {
        n.string_header(None);
    }
    n.u16(0);
    n.u16(0);
    n.u32(logon.user_id);
    n.u32(logon.primary_group_id);
    let groups = logon.groups.as_deref().unwrap_or_default();
    n.u32(logon.group_count.unwrap_or(groups.len() as u32));
    n.pointer(logon.groups.is_some());
    n.u32(logon.user_flags);
    n.bytes(&[0; 16]);
    n.string_header(None);
    n.string_header(logon.logon_domain_name.as_deref());
    n.pointer(logon.domain.is_some());
    // Reserved1, UserAccountControl, SubAuthStatus, LastSuccessfulILogon, LastFailedILogon,
    // FailedILogonCount and Reserved3.
    for _ in 0..10 {
        n.u32(0);
    }
    let extra = logon.extra.as_deref().unwrap_or_default();
    n.u32(extra.len() as u32);
    n.pointer(logon.extra.is_some());
    n.pointer(logon.resource_domain.is_some());
    let resources = logon.resources.as_deref().unwrap_or_default();
    n.u32(resources.len() as u32);
    n.pointer(logon.resources.is_some());

    if let Some(name) = &logon.effective_name {
        n.text(name);
    }
    if logon.groups.is_some() {
        n.memberships(groups);
    }
    if let Some(name) = &logon.logon_domain_name {
        n.text(name);
    }
    if let Some(domain) = &logon.domain {
        n.rpc_sid(domain);
    }
    if logon.extra.is_some() {
        n.extra_sids(extra);
    }
    if let Some(domain) = &logon.resource_domain {
        n.rpc_sid(domain);
    }
    if logon.resources.is_some() {
        n.memberships(resources);
    }
    n.serialized()
}

/// [MS-PAC] 2.9.
pub fn delegation(target: Option<&str>, count: u32, transited: Option<&[&str]>) -> Vec<u8> {
    let mut n = Ndr::default();
    n.pointer(true);
    n.string_header(target);
    n.u32(count);
    n.pointer(transited.is_some());
    if let Some(target) = target {
        n.text(target);
    }
    if let Some(transited) = transited {
        n.u32(transited.len() as u32);
        for service in transited {
            n.string_header(Some(service));
        }
        for service in transited {
            n.text(service);
        }
    }
    n.serialized()
}

pub type DomainGroups = Vec<(Option<Vec<u8>>, Vec<(u32, u32)>)>;

#[derive(Clone, Default)]
pub struct Device {
    pub user_id: u32,
    pub primary_group_id: u32,
    pub domain: Option<Vec<u8>>,
    pub groups: Option<Vec<(u32, u32)>>,
    pub extra: Option<Vec<(Option<Vec<u8>>, u32)>>,
    pub domain_groups: Option<DomainGroups>,
}

/// [MS-PAC] 2.12.
pub fn device(device: &Device) -> Vec<u8> {
    let mut n = Ndr::default();
    n.pointer(true);
    n.u32(device.user_id);
    n.u32(device.primary_group_id);
    n.pointer(device.domain.is_some());
    let groups = device.groups.as_deref().unwrap_or_default();
    n.u32(groups.len() as u32);
    n.pointer(device.groups.is_some());
    let extra = device.extra.as_deref().unwrap_or_default();
    n.u32(extra.len() as u32);
    n.pointer(device.extra.is_some());
    let domain_groups = device.domain_groups.as_deref().unwrap_or_default();
    n.u32(domain_groups.len() as u32);
    n.pointer(device.domain_groups.is_some());
    if let Some(domain) = &device.domain {
        n.rpc_sid(domain);
    }
    if device.groups.is_some() {
        n.memberships(groups);
    }
    if device.extra.is_some() {
        n.extra_sids(extra);
    }
    if device.domain_groups.is_some() {
        n.u32(domain_groups.len() as u32);
        for (domain, groups) in domain_groups {
            n.pointer(domain.is_some());
            n.u32(groups.len() as u32);
            n.pointer(true);
        }
        for (domain, groups) in domain_groups {
            if let Some(domain) = domain {
                n.rpc_sid(domain);
            }
            n.memberships(groups);
        }
    }
    n.serialized()
}

/// [MS-ADTS] 2.2.18.2 and 2.2.18.5.
pub enum Values<'a> {
    Int64(Vec<i64>),
    Uint64(Vec<u64>),
    String(Vec<&'a str>),
    Boolean(Vec<u64>),
    Other(u16),
}

impl Values<'_> {
    fn kind(&self) -> u16 {
        match self {
            Values::Int64(_) => 1,
            Values::Uint64(_) => 2,
            Values::String(_) => 3,
            Values::Boolean(_) => 6,
            Values::Other(kind) => *kind,
        }
    }

    fn count(&self) -> Option<u32> {
        match self {
            Values::Int64(values) => Some(values.len() as u32),
            Values::Uint64(values) | Values::Boolean(values) => Some(values.len() as u32),
            Values::String(values) => Some(values.len() as u32),
            Values::Other(_) => None,
        }
    }
}

/// [MS-ADTS] 2.2.18.7 and [MS-RPCE] 2.2.6.
pub fn claims_set(arrays: &[(u16, Vec<(&str, Values)>)]) -> Vec<u8> {
    let mut n = Ndr::default();
    n.pointer(true);
    n.u32(arrays.len() as u32);
    n.pointer(!arrays.is_empty());
    // usReservedType, ulReservedFieldSize and ReservedField.
    n.u16(0);
    n.u32(0);
    n.pointer(false);
    if !arrays.is_empty() {
        n.u32(arrays.len() as u32);
        for (source, claims) in arrays {
            n.u16(*source);
            n.u32(claims.len() as u32);
            n.pointer(!claims.is_empty());
        }
    }
    for (_, claims) in arrays.iter().filter(|(_, claims)| !claims.is_empty()) {
        n.u32(claims.len() as u32);
        for (_, values) in claims {
            n.pointer(true);
            n.u16(values.kind());
            n.u16(values.kind());
            if let Some(count) = values.count() {
                n.u32(count);
                n.pointer(true);
            }
        }
        for (id, values) in claims {
            n.terminated(id);
            if let Some(count) = values.count() {
                n.u32(count);
            }
            match values {
                Values::Int64(values) => values.iter().for_each(|value| n.u64(*value as u64)),
                Values::Uint64(values) | Values::Boolean(values) => {
                    values.iter().for_each(|value| n.u64(*value))
                }
                Values::String(values) => {
                    values.iter().for_each(|_| n.pointer(true));
                    values.iter().for_each(|value| n.terminated(value));
                }
                Values::Other(_) => {}
            }
        }
    }
    n.serialized()
}

/// [MS-PAC] 2.11 and 2.13, [MS-ADTS] 2.2.18.8 and [MS-RPCE] 2.2.6.
pub fn claims_info(format: u16, set: Option<&[u8]>, uncompressed: u32) -> Vec<u8> {
    let mut n = Ndr::default();
    n.pointer(true);
    n.u32(set.map_or(0, |set| set.len() as u32));
    n.pointer(set.is_some());
    n.u16(format);
    n.u32(uncompressed);
    // usReservedType, ulReservedFieldSize and ReservedField.
    n.u16(0);
    n.u32(0);
    n.pointer(false);
    if let Some(set) = set {
        n.u32(set.len() as u32);
        n.bytes(set);
    }
    n.serialized()
}

/// [MS-XCA] 2.1 and 2.1.4.3.
pub fn huffman_literals(data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 65_536);
    let mut writer = BitWriter {
        out: vec![0x99; 256],
        free: 16,
        next: 0,
        first: 256,
        second: 258,
    };
    writer.out.resize(260, 0);
    for byte in data {
        writer.bits(9, u32::from(*byte));
    }
    writer.bits(9, 256);
    writer.flush()
}

struct BitWriter {
    out: Vec<u8>,
    free: u32,
    next: u32,
    first: usize,
    second: usize,
}

impl BitWriter {
    fn bits(&mut self, count: u32, value: u32) {
        if self.free >= count {
            self.free -= count;
            self.next = (self.next << count) | value;
            return;
        }
        self.next = (self.next << self.free) | (value >> (count - self.free));
        let word = (self.next as u16).to_le_bytes();
        self.out[self.first..self.first + 2].copy_from_slice(&word);
        self.first = self.second;
        self.second = self.out.len();
        self.out.extend([0, 0]);
        self.free = self.free + 16 - count;
        self.next = value;
    }

    fn flush(mut self) -> Vec<u8> {
        self.next <<= self.free;
        let word = (self.next as u16).to_le_bytes();
        self.out[self.first..self.first + 2].copy_from_slice(&word);
        self.out[self.second..self.second + 2].copy_from_slice(&[0, 0]);
        self.out
    }
}

/// [MS-XCA] 2.3 and 3.1.
pub fn lz77_literals(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(32) {
        let flags = if chunk.len() == 32 {
            0
        } else {
            u32::MAX >> chunk.len()
        };
        out.extend(flags.to_le_bytes());
        out.extend(chunk);
    }
    if data.len().is_multiple_of(32) {
        out.extend(u32::MAX.to_le_bytes());
    }
    out
}

/// [MS-XCA] 2.5.1.2 and 2.5.3.
pub fn lznt1_uncompressed(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(4096) {
        out.extend((0x3000 | (chunk.len() as u16 - 1)).to_le_bytes());
        out.extend(chunk);
    }
    out
}
