// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::Sid;
use crate::error::Result;
use crate::ndr::Reader;
use crate::{GroupAttributes, Origin, TokenSid};

const EXTRA_SIDS: u32 = 0x20;
const RESOURCE_GROUPS: u32 = 0x200;

struct StringHeader {
    length: u16,
    maximum: u16,
    present: bool,
}

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<Vec<TokenSid>> {
    let mut r = Reader::serialized(bytes, base)?;
    if !r.pointer()? {
        return Err(r.error("a logon information whose pointer is null"));
    }
    for _ in 0..12 {
        r.u32()?;
    }
    let mut names = Vec::with_capacity(8);
    for _ in 0..6 {
        names.push(string_header(&mut r)?);
    }
    r.u16()?;
    r.u16()?;
    let user_id = r.u32()?;
    let primary_group_id = r.u32()?;
    let group_count = r.u32()? as usize;
    let groups_set = r.pointer()?;
    let user_flags = r.u32()?;
    r.skip(16)?;
    let late_names = [string_header(&mut r)?, string_header(&mut r)?];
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
        string(&mut r, name)?;
    }
    let groups = memberships(&mut r, groups_set, group_count)?;
    for name in &late_names {
        string(&mut r, name)?;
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

    let in_domain = |domain: &Option<Sid>, rid: u32| -> Result<Sid> {
        domain
            .as_ref()
            .ok_or_else(|| r.error("a relative identifier without the SID of its domain"))?
            .with_rid(rid)
            .ok_or_else(|| r.error("a SID of more than 15 sub-authorities"))
    };
    let mut extras = extras.into_iter();
    let user = if user_id == 0 {
        extras
            .next()
            .ok_or_else(|| r.error("a UserId of 0 without extra SIDs"))?
            .0
    } else {
        in_domain(&domain, user_id)?
    };
    let mut sids = vec![
        TokenSid {
            sid: user,
            attributes: GroupAttributes::empty(),
            origin: Origin::User,
        },
        TokenSid {
            sid: in_domain(&domain, primary_group_id)?,
            attributes: GroupAttributes::empty(),
            origin: Origin::PrimaryGroup,
        },
    ];
    for (rid, attributes) in groups {
        sids.push(TokenSid {
            sid: in_domain(&domain, rid)?,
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
    for (rid, attributes) in resources {
        sids.push(TokenSid {
            sid: in_domain(&resource_domain, rid)?,
            attributes,
            origin: Origin::ResourceGroup,
        });
    }
    Ok(sids)
}

fn string_header(r: &mut Reader<'_>) -> Result<StringHeader> {
    Ok(StringHeader {
        length: r.u16()?,
        maximum: r.u16()?,
        present: r.pointer()?,
    })
}

fn string(r: &mut Reader<'_>, header: &StringHeader) -> Result<()> {
    if !header.present {
        if header.length != 0 {
            return Err(r.error("a string whose buffer is null and whose length is not 0"));
        }
        return Ok(());
    }
    let maximum = r.u32()?;
    let offset = r.u32()?;
    let actual = r.u32()?;
    if offset != 0 || actual > maximum {
        return Err(r.error("a varying array whose offset or count does not hold"));
    }
    if u64::from(header.length) != u64::from(actual) * 2
        || u64::from(header.maximum) != u64::from(maximum) * 2
    {
        return Err(r.error("a string whose lengths are not those of its buffer"));
    }
    r.skip(actual as usize * 2)
}

fn memberships(r: &mut Reader<'_>, set: bool, count: usize) -> Result<Vec<(u32, GroupAttributes)>> {
    if !set {
        if count != 0 {
            return Err(r.error("a count of groups whose pointer is null"));
        }
        return Ok(Vec::new());
    }
    if r.u32()? as usize != count {
        return Err(r.error("an array whose count is not the structure's"));
    }
    let mut groups = Vec::new();
    for _ in 0..count {
        let rid = r.u32()?;
        groups.push((rid, GroupAttributes::from_bits_truncate(r.u32()?)));
    }
    Ok(groups)
}

fn extra_sids(r: &mut Reader<'_>, set: bool, count: usize) -> Result<Vec<(Sid, GroupAttributes)>> {
    if !set {
        if count != 0 {
            return Err(r.error("a count of extra SIDs whose pointer is null"));
        }
        return Ok(Vec::new());
    }
    if r.u32()? as usize != count {
        return Err(r.error("an array whose count is not the structure's"));
    }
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

fn rpc_sid(r: &mut Reader<'_>) -> Result<Sid> {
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
