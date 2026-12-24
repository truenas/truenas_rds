// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::error::Result;
use crate::logon::{extra_sids, in_domain, memberships, rpc_sid, token};
use crate::ndr::Reader;
use crate::{GroupAttributes, Origin, Sid, TokenSid};

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<Vec<TokenSid>> {
    let mut r = Reader::serialized(bytes, base)?;
    if !r.pointer()? {
        return Err(r.error("a device information whose pointer is null"));
    }
    let user_id = r.u32()?;
    let primary_group_id = r.u32()?;
    let domain_set = r.pointer()?;
    let group_count = r.u32()? as usize;
    let groups_set = r.pointer()?;
    let sid_count = r.u32()? as usize;
    let extra_set = r.pointer()?;
    let domain_group_count = r.u32()? as usize;
    let domain_groups_set = r.pointer()?;

    let domain = if domain_set { Some(rpc_sid(&mut r)?) } else { None };
    let groups = memberships(&mut r, groups_set, group_count)?;
    let extras = extra_sids(&mut r, extra_set, sid_count)?;
    let others = domain_groups(&mut r, domain_groups_set, domain_group_count)?;
    r.finish()?;

    let mut sids = token(&r, domain.as_ref(), user_id, primary_group_id, groups, extras)?;
    for (domain, groups) in others {
        for (rid, attributes) in groups {
            sids.push(TokenSid {
                sid: in_domain(&r, Some(&domain), rid)?,
                attributes,
                origin: Origin::DomainGroup,
            });
        }
    }
    Ok(sids)
}

type DomainGroups = Vec<(Sid, Vec<(u32, GroupAttributes)>)>;

fn domain_groups(r: &mut Reader<'_>, set: bool, count: usize) -> Result<DomainGroups> {
    if !set {
        if count != 0 {
            return Err(r.error("a count of domain groups whose pointer is null"));
        }
        return Ok(Vec::new());
    }
    r.conformance(count)?;
    let mut heads = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let domain_set = r.pointer()?;
        let group_count = r.u32()? as usize;
        let groups_set = r.pointer()?;
        heads.push((domain_set, group_count, groups_set));
    }
    let mut sets = Vec::with_capacity(heads.len());
    for (domain_set, group_count, groups_set) in heads {
        if !domain_set {
            return Err(r.error("a domain group membership whose domain is null"));
        }
        let domain = rpc_sid(r)?;
        sets.push((domain, memberships(r, groups_set, group_count)?));
    }
    Ok(sets)
}
