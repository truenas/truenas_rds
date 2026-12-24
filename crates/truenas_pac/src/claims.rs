// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::error::{Error, Result};
use crate::ndr::Reader;
use crate::xca;
use crate::{Claim, ClaimValues, ClaimsArray, ClaimsSource};

const NONE: u16 = 0;
const LZNT1: u16 = 2;
const XPRESS: u16 = 3;
const XPRESS_HUFF: u16 = 4;

const INT64: u16 = 1;
const UINT64: u16 = 2;
const STRING: u16 = 3;
const BOOLEAN: u16 = 6;

const SOURCE_AD: u16 = 1;
const SOURCE_CERTIFICATE: u16 = 2;

const MAX_VALUES: usize = 10 * 1024 * 1024;
const MAX_UNCOMPRESSED: usize = 16 * 1024 * 1024;

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<Option<Vec<ClaimsArray>>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut r = Reader::serialized(bytes, base)?;
    if !r.pointer()? {
        r.finish()?;
        return Ok(None);
    }
    let set_size = r.u32()? as usize;
    let set_present = r.pointer()?;
    let format = r.u16()?;
    let uncompressed = r.u32()? as usize;
    r.u16()?;
    let reserved_size = r.u32()? as usize;
    let reserved_present = r.pointer()?;
    let set = if set_present {
        r.conformance(set_size)?;
        let at = r.position();
        Some((r.take(set_size)?, at))
    } else if set_size != 0 {
        return Err(r.error("a claims set whose pointer is null and whose size is not 0"));
    } else {
        None
    };
    reserved(&mut r, reserved_present, reserved_size)?;
    r.finish()?;
    let Some((set, at)) = set else {
        return Ok(None);
    };
    let decompressed = match format {
        NONE if uncompressed == set.len() => return claims_set(set, at).map(Some),
        NONE => {
            return Err(Error::new(
                "an uncompressed claims set whose two sizes differ",
                at,
            ));
        }
        LZNT1 | XPRESS | XPRESS_HUFF if uncompressed > MAX_UNCOMPRESSED => {
            return Err(Error::new(
                "a compressed claims set that declares more than 16 MiB",
                at,
            ));
        }
        LZNT1 => xca::lznt1(set, uncompressed, at)?,
        XPRESS => xca::lz77(set, uncompressed, at)?,
        XPRESS_HUFF => xca::huffman(set, uncompressed, at)?,
        _ => {
            return Err(Error::new(
                "a claims set compressed in a format that is not defined",
                at,
            ));
        }
    };
    claims_set(&decompressed, 0)
        .map(Some)
        .map_err(|error| Error::new(error.what(), at))
}

fn claims_set(bytes: &[u8], base: usize) -> Result<Vec<ClaimsArray>> {
    let mut r = Reader::serialized(bytes, base)?;
    if !r.pointer()? {
        return Err(r.error("a claims set whose pointer is null"));
    }
    let count = r.u32()? as usize;
    let arrays_present = r.pointer()?;
    r.u16()?;
    let reserved_size = r.u32()? as usize;
    let reserved_present = r.pointer()?;
    if count == 0 || !arrays_present {
        return Err(r.error("a claims set without a claims array"));
    }
    r.conformance(count)?;
    let mut heads = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let source = r.u16()?;
        let claims = r.u32()? as usize;
        let present = r.pointer()?;
        heads.push((source, claims, present));
    }
    let mut arrays = Vec::with_capacity(heads.len());
    for (source, count, present) in heads {
        let source = match source {
            SOURCE_AD => ClaimsSource::Ad,
            SOURCE_CERTIFICATE => ClaimsSource::Certificate,
            other => ClaimsSource::Other(other),
        };
        arrays.push(ClaimsArray {
            source,
            claims: entries(&mut r, present, count)?,
        });
    }
    reserved(&mut r, reserved_present, reserved_size)?;
    r.finish()?;
    Ok(arrays)
}

fn entries(r: &mut Reader<'_>, present: bool, count: usize) -> Result<Vec<Claim>> {
    if !present {
        if count != 0 {
            return Err(r.error("a count of claims whose pointer is null"));
        }
        return Ok(Vec::new());
    }
    r.conformance(count)?;
    let mut heads = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let id = r.pointer()?;
        let kind = r.u16()?;
        if r.u16()? != kind {
            return Err(r.error("a claim whose union discriminant is not its type"));
        }
        let arm = match kind {
            INT64 | UINT64 | STRING | BOOLEAN => Some((r.u32()? as usize, r.pointer()?)),
            _ => None,
        };
        heads.push((id, kind, arm));
    }
    let mut claims = Vec::with_capacity(heads.len());
    for (id, kind, arm) in heads {
        if !id {
            return Err(r.error("a claim whose identifier is null"));
        }
        let id = r.terminated()?;
        let values = match arm {
            None => ClaimValues::Other(kind),
            Some((count, present)) => values(r, kind, count, present)?,
        };
        claims.push(Claim { id, values });
    }
    Ok(claims)
}

fn values(r: &mut Reader<'_>, kind: u16, count: usize, present: bool) -> Result<ClaimValues> {
    if !(1..=MAX_VALUES).contains(&count) {
        return Err(r.error("a claim whose count of values is out of its range"));
    }
    if !present {
        return Err(r.error("a claim whose values are null"));
    }
    r.conformance(count)?;
    if kind == STRING {
        let mut set = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            set.push(r.pointer()?);
        }
        let mut strings = Vec::with_capacity(set.len());
        for present in set {
            if !present {
                return Err(r.error("a claim value whose string is null"));
            }
            strings.push(r.terminated()?);
        }
        return Ok(ClaimValues::String(strings));
    }
    let words = r.u64s(count)?;
    match kind {
        INT64 => Ok(ClaimValues::Int64(
            words.into_iter().map(u64::cast_signed).collect(),
        )),
        UINT64 => Ok(ClaimValues::Uint64(words)),
        _ => words
            .into_iter()
            .map(|word| match word {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(r.error("a boolean claim value that is neither 0 nor 1")),
            })
            .collect::<Result<Vec<bool>>>()
            .map(ClaimValues::Boolean),
    }
}

fn reserved(r: &mut Reader<'_>, present: bool, size: usize) -> Result<()> {
    if !present {
        if size != 0 {
            return Err(r.error("a reserved field whose pointer is null and whose size is not 0"));
        }
        return Ok(());
    }
    r.conformance(size)?;
    r.skip(size)
}
