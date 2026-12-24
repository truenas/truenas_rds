// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::Delegation;
use crate::error::Result;
use crate::ndr::Reader;

pub(crate) fn decode(bytes: &[u8], base: usize) -> Result<Delegation> {
    let mut r = Reader::serialized(bytes, base)?;
    if !r.pointer()? {
        return Err(r.error("a delegation information whose pointer is null"));
    }
    let target = r.string_header()?;
    let count = r.u32()? as usize;
    let listed = r.pointer()?;
    let proxy_target = r
        .string(&target)?
        .ok_or_else(|| r.error("a delegation information without its target"))?;
    let mut transited = Vec::new();
    if listed {
        r.conformance(count)?;
        let mut headers = Vec::with_capacity(count.min(64));
        for _ in 0..count {
            headers.push(r.string_header()?);
        }
        for header in &headers {
            transited.push(
                r.string(header)?
                    .ok_or_else(|| r.error("a transited service whose name is null"))?,
            );
        }
    } else if count != 0 {
        return Err(r.error("a count of transited services whose pointer is null"));
    }
    r.finish()?;
    Ok(Delegation {
        proxy_target,
        transited,
    })
}
