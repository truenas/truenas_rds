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
    let string = |n: &mut Ndr, value: &Option<String>| {
        let length = value.as_ref().map_or(0, |value| 2 * value.encode_utf16().count()) as u16;
        n.u16(length);
        n.u16(length);
        n.pointer(value.is_some());
    };
    n.pointer(true);
    // LogonTime to PasswordMustChange, six FILETIMEs.
    for _ in 0..12 {
        n.u32(0);
    }
    string(&mut n, &logon.effective_name);
    for _ in 0..5 {
        string(&mut n, &None);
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
    string(&mut n, &None);
    string(&mut n, &logon.logon_domain_name);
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
        n.u32(groups.len() as u32);
        for (rid, attributes) in groups {
            n.u32(*rid);
            n.u32(*attributes);
        }
    }
    if let Some(name) = &logon.logon_domain_name {
        n.text(name);
    }
    if let Some(domain) = &logon.domain {
        n.rpc_sid(domain);
    }
    if logon.extra.is_some() {
        n.u32(extra.len() as u32);
        for (sid, attributes) in extra {
            n.pointer(sid.is_some());
            n.u32(*attributes);
        }
        for sid in extra.iter().filter_map(|(sid, _)| sid.as_ref()) {
            n.rpc_sid(sid);
        }
    }
    if let Some(domain) = &logon.resource_domain {
        n.rpc_sid(domain);
    }
    if logon.resources.is_some() {
        n.u32(resources.len() as u32);
        for (rid, attributes) in resources {
            n.u32(*rid);
            n.u32(*attributes);
        }
    }
    n.serialized()
}
