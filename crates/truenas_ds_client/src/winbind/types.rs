// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::types::Sid;

/// The daemon's name separator and version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    /// The character between a domain and a name, as in `DOMAIN\user`.
    pub separator: char,
    /// The daemon's version, as it states it.
    pub version: String,
}

/// What kind of thing a SID names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SidType {
    /// 0: no type.
    None,
    /// 1: a user.
    User,
    /// 2: a domain group.
    DomainGroup,
    /// 3: a domain.
    Domain,
    /// 4: a local group.
    Alias,
    /// 5: a well-known group.
    WellKnownGroup,
    /// 6: a deleted account.
    Deleted,
    /// 7: an invalid account.
    Invalid,
    /// 8: an unknown type.
    Unknown,
    /// 9: a computer.
    Computer,
    /// 10: an integrity label.
    Label,
    /// Any other code.
    Other(u32),
}

impl SidType {
    pub(crate) fn from_code(code: u32) -> SidType {
        match code {
            0 => SidType::None,
            1 => SidType::User,
            2 => SidType::DomainGroup,
            3 => SidType::Domain,
            4 => SidType::Alias,
            5 => SidType::WellKnownGroup,
            6 => SidType::Deleted,
            7 => SidType::Invalid,
            8 => SidType::Unknown,
            9 => SidType::Computer,
            10 => SidType::Label,
            other => SidType::Other(other),
        }
    }
}

/// The domain and name of a SID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    /// The domain, which may be empty.
    pub domain: String,
    /// The name within it, which is empty for a domain's own SID.
    pub name: String,
    /// What kind of thing it is.
    pub kind: SidType,
}

/// How a domain in the daemon's list relates to this host.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustKind {
    /// The host's own accounts, and the built-in domain.
    Local,
    /// The domain the host is a member of.
    Workstation,
    /// A domain this host is the primary controller of.
    Pdc,
    /// A domain this host is a writable controller of.
    Rwdc,
    /// A domain this host is a read-only controller of.
    Rodc,
    /// A domain trusted from outside the forest.
    External,
    /// Another domain of the same forest.
    InForest,
    /// The root of a trusted forest.
    Forest,
    /// Anything else, as the daemon wrote it.
    Other(String),
}

impl TrustKind {
    pub(crate) fn from_text(text: &str) -> TrustKind {
        match text {
            "Local" => TrustKind::Local,
            "Workstation" => TrustKind::Workstation,
            "PDC" => TrustKind::Pdc,
            "RWDC" => TrustKind::Rwdc,
            "RODC" => TrustKind::Rodc,
            "External" => TrustKind::External,
            "In Forest" => TrustKind::InForest,
            "Forest" => TrustKind::Forest,
            other => TrustKind::Other(other.to_owned()),
        }
    }
}

/// One domain of the daemon's list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    /// The short name.
    pub name: String,
    /// The DNS name, which may be empty.
    pub dns_name: String,
    /// The domain's SID, where the daemon holds one.
    pub sid: Option<Sid>,
    /// How it relates to this host.
    pub kind: TrustKind,
    /// Whether the trust is transitive.
    pub transitive: bool,
    /// Whether the domain trusts this one.
    pub incoming: bool,
    /// Whether this domain trusts it.
    pub outgoing: bool,
    /// Whether the daemon holds it reachable.
    pub online: bool,
}

/// What the daemon knows of one domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainInfo {
    /// The short name.
    pub name: String,
    /// The DNS name, which may be empty.
    pub dns_name: String,
    /// The domain's SID, where the daemon holds one.
    pub sid: Option<Sid>,
    /// Whether the domain is in native mode.
    pub native_mode: bool,
    /// Whether the domain is Active Directory.
    pub active_directory: bool,
    /// Whether it is the domain the host is a member of.
    pub primary: bool,
}

/// A domain controller the daemon holds for a domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dc {
    /// Its name.
    pub name: String,
    /// Its address, as text.
    pub address: String,
}
