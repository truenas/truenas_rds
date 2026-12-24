// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::Sid;
use crate::error::Result;
use crate::ndr::Reader;
use crate::{GroupAttributes, LogonTimes, Origin, TokenSid};

const EXTRA_SIDS: u32 = 0x20;
const RESOURCE_GROUPS: u32 = 0x200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Logon {
    pub(crate) sids: Vec<TokenSid>,
    pub(crate) times: LogonTimes,
}

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<Logon> {
    let mut r = Reader::serialized(bytes, base)?;
    if !r.pointer()? {
        return Err(r.error("a logon information whose pointer is null"));
    }
    r.skip(8)?;
    let times = LogonTimes {
        logoff: r.filetime()?,
        kick_off: r.filetime()?,
    };
    for _ in 0..6 {
        r.u32()?;
    }
    let mut names = Vec::with_capacity(8);
    for _ in 0..6 {
        names.push(r.string_header()?);
    }
    r.u16()?;
    r.u16()?;
    let user_id = r.u32()?;
    let primary_group_id = r.u32()?;
    let group_count = r.u32()? as usize;
    let groups_set = r.pointer()?;
    let user_flags = r.u32()?;
    r.skip(16)?;
    let late_names = [r.string_header()?, r.string_header()?];
    let domain_set = r.pointer()?;
    for _ in 0..10 {
        r.u32()?;
    }
    let sid_count = r.u32()? as usize;
    let extra_set = r.pointer()?;
    let resource_domain_set = r.pointer()?;
    let resource_count = r.u32()? as usize;
    let resources_set = r.pointer()?;
    if (sid_count != 0 || extra_set) && user_flags & EXTRA_SIDS == 0 {
        return Err(r.error("extra SIDs without the D bit of UserFlags"));
    }
    if (resource_count != 0 || resources_set || resource_domain_set) && user_flags & RESOURCE_GROUPS == 0 {
        return Err(r.error("resource groups without the H bit of UserFlags"));
    }

    for name in &names {
        r.skip_string(name)?;
    }
    let groups = memberships(&mut r, groups_set, group_count)?;
    for name in &late_names {
        r.skip_string(name)?;
    }
    let domain = if domain_set { Some(rpc_sid(&mut r)?) } else { None };
    let extras = extra_sids(&mut r, extra_set, sid_count)?;
    let resource_domain = if resource_domain_set {
        Some(rpc_sid(&mut r)?)
    } else {
        None
    };
    let resources = memberships(&mut r, resources_set, resource_count)?;
    r.finish()?;

    let mut sids = token(&r, domain.as_ref(), user_id, primary_group_id, groups, extras)?;
    for (rid, attributes) in resources {
        sids.push(TokenSid {
            sid: in_domain(&r, resource_domain.as_ref(), rid)?,
            attributes,
            origin: Origin::ResourceGroup,
        });
    }
    Ok(Logon { sids, times })
}

pub(crate) fn token(
    r: &Reader<'_>,
    domain: Option<&Sid>,
    user_id: u32,
    primary_group_id: u32,
    groups: Vec<(u32, GroupAttributes)>,
    extras: Vec<(Sid, GroupAttributes)>,
) -> Result<Vec<TokenSid>> {
    let mut extras = extras.into_iter();
    let user = if user_id == 0 {
        extras
            .next()
            .ok_or_else(|| r.error("a UserId of 0 without extra SIDs"))?
            .0
    } else {
        in_domain(r, domain, user_id)?
    };
    let mut sids = vec![
        TokenSid {
            sid: user,
            attributes: GroupAttributes::empty(),
            origin: Origin::User,
        },
        TokenSid {
            sid: in_domain(r, domain, primary_group_id)?,
            attributes: GroupAttributes::empty(),
            origin: Origin::PrimaryGroup,
        },
    ];
    for (rid, attributes) in groups {
        sids.push(TokenSid {
            sid: in_domain(r, domain, rid)?,
            attributes,
            origin: Origin::Group,
        });
    }
    for (sid, attributes) in extras {
        sids.push(TokenSid {
            sid,
            attributes,
            origin: Origin::ExtraSid,
        });
    }
    Ok(sids)
}

pub(crate) fn in_domain(r: &Reader<'_>, domain: Option<&Sid>, rid: u32) -> Result<Sid> {
    domain
        .ok_or_else(|| r.error("a relative identifier without the SID of its domain"))?
        .with_rid(rid)
        .ok_or_else(|| r.error("a SID of more than 15 sub-authorities"))
}

pub(crate) fn memberships(
    r: &mut Reader<'_>,
    set: bool,
    count: usize,
) -> Result<Vec<(u32, GroupAttributes)>> {
    if !set {
        if count != 0 {
            return Err(r.error("a count of groups whose pointer is null"));
        }
        return Ok(Vec::new());
    }
    r.conformance(count)?;
    let mut groups = Vec::new();
    for _ in 0..count {
        let rid = r.u32()?;
        groups.push((rid, GroupAttributes::from_bits_truncate(r.u32()?)));
    }
    Ok(groups)
}

pub(crate) fn extra_sids(r: &mut Reader<'_>, set: bool, count: usize) -> Result<Vec<(Sid, GroupAttributes)>> {
    if !set {
        if count != 0 {
            return Err(r.error("a count of extra SIDs whose pointer is null"));
        }
        return Ok(Vec::new());
    }
    r.conformance(count)?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let present = r.pointer()?;
        entries.push((present, GroupAttributes::from_bits_truncate(r.u32()?)));
    }
    let mut sids = Vec::new();
    for (present, attributes) in entries {
        if !present {
            return Err(r.error("an extra SID whose pointer is null"));
        }
        sids.push((rpc_sid(r)?, attributes));
    }
    Ok(sids)
}

pub(crate) fn rpc_sid(r: &mut Reader<'_>) -> Result<Sid> {
    let conformance = r.u32()?;
    let revision = r.u8()?;
    let count = r.u8()?;
    let authority: [u8; 6] = r.take(6)?.try_into().expect("six bytes");
    if revision != 1 {
        return Err(r.error("a SID whose revision is not 1"));
    }
    if usize::from(count) > Sid::MAX_SUB_AUTHORITIES || conformance != u32::from(count) {
        return Err(r.error("a SID whose count of sub-authorities does not hold"));
    }
    let mut subs = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        subs.push(r.u32()?);
    }
    let mut wide = [0; 8];
    wide[2..].copy_from_slice(&authority);
    Ok(Sid::new(u64::from_be_bytes(wide), &subs)
        .expect("an authority of six bytes and at most 15 sub-authorities"))
}
