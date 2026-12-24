// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::{FILETIME_OF_1970, utf16};

const NEVER: u64 = 0x7FFF_FFFF_FFFF_FFFF;

pub(crate) struct StringHeader {
    length: u16,
    maximum: u16,
    present: bool,
}

pub(crate) struct Reader<'a> {
    body: &'a [u8],
    at: usize,
    base: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn serialized(bytes: &'a [u8], base: usize) -> Result<Reader<'a>> {
        if bytes.len() < 16 {
            return Err(Error::new("a serialized type shorter than its headers", base));
        }
        if bytes[0] != 1 {
            return Err(Error::new("a type serialization whose version is not 1", base));
        }
        if bytes[1] != 0x10 {
            return Err(Error::new(
                "a type serialization that is not little-endian",
                base + 1,
            ));
        }
        if u16::from_le_bytes([bytes[2], bytes[3]]) != 8 {
            return Err(Error::new("a common type header whose length is not 8", base + 2));
        }
        let length = u32::from_le_bytes(bytes[8..12].try_into().expect("four bytes")) as usize;
        let body = &bytes[16..];
        if length > body.len() {
            return Err(Error::new("a serialized type longer than its buffer", base + 8));
        }
        Ok(Reader {
            body: &body[..length],
            at: 0,
            base: base + 16,
        })
    }

    pub(crate) fn error(&self, what: &'static str) -> Error {
        Error::new(what, self.base + self.at)
    }

    pub(crate) fn align(&mut self, to: usize) -> Result<()> {
        let pad = (to - self.at % to) % to;
        self.skip(pad)
    }

    pub(crate) fn skip(&mut self, count: usize) -> Result<()> {
        self.take(count).map(|_| ())
    }

    pub(crate) fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(count)
            .filter(|end| *end <= self.body.len())
            .ok_or_else(|| self.error("a serialized type that ends early"))?;
        let bytes = &self.body[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        self.align(2)?;
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("two bytes")))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        self.align(4)?;
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("four bytes")))
    }

    pub(crate) fn u64s(&mut self, count: usize) -> Result<Vec<u64>> {
        self.align(8)?;
        let size = count
            .checked_mul(8)
            .ok_or_else(|| self.error("a serialized type that ends early"))?;
        let bytes = self.take(size)?;
        Ok(bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|word| u64::from_le_bytes(*word))
            .collect())
    }

    pub(crate) fn pointer(&mut self) -> Result<bool> {
        Ok(self.u32()? != 0)
    }

    pub(crate) fn conformance(&mut self, count: usize) -> Result<()> {
        if self.u32()? as usize != count {
            return Err(self.error("an array whose count is not the structure's"));
        }
        Ok(())
    }

    pub(crate) fn position(&self) -> usize {
        self.base + self.at
    }

    pub(crate) fn terminated(&mut self) -> Result<String> {
        let maximum = self.u32()?;
        let offset = self.u32()?;
        let actual = self.u32()?;
        if offset != 0 || actual > maximum || actual == 0 {
            return Err(self.error("a varying array whose offset or count does not hold"));
        }
        let bytes = self.take(actual as usize * 2)?;
        let text = bytes
            .strip_suffix(&[0, 0])
            .filter(|text| !text.as_chunks::<2>().0.contains(&[0, 0]))
            .ok_or_else(|| self.error("a string that does not end at its only NUL"))?;
        utf16(text).ok_or_else(|| self.error("a string that is not UTF-16"))
    }

    pub(crate) fn filetime(&mut self) -> Result<Option<SystemTime>> {
        let low = u64::from(self.u32()?);
        let high = u64::from(self.u32()?);
        let value = high << 32 | low;
        if value == NEVER {
            return Ok(None);
        }
        let time = if value >= FILETIME_OF_1970 {
            UNIX_EPOCH.checked_add(intervals(value - FILETIME_OF_1970))
        } else {
            UNIX_EPOCH.checked_sub(intervals(FILETIME_OF_1970 - value))
        };
        time.map(Some)
            .ok_or_else(|| self.error("a FILETIME past what the clock holds"))
    }

    pub(crate) fn string_header(&mut self) -> Result<StringHeader> {
        Ok(StringHeader {
            length: self.u16()?,
            maximum: self.u16()?,
            present: self.pointer()?,
        })
    }

    pub(crate) fn string(&mut self, header: &StringHeader) -> Result<Option<String>> {
        let Some(actual) = self.string_units(header)? else {
            return Ok(None);
        };
        let mut units = Vec::with_capacity(actual);
        for _ in 0..actual {
            units.push(self.u16()?);
        }
        String::from_utf16(&units)
            .map(Some)
            .map_err(|_| self.error("a string that is not UTF-16"))
    }

    pub(crate) fn skip_string(&mut self, header: &StringHeader) -> Result<()> {
        match self.string_units(header)? {
            Some(actual) => self.skip(actual * 2),
            None => Ok(()),
        }
    }

    fn string_units(&mut self, header: &StringHeader) -> Result<Option<usize>> {
        if !header.present {
            if header.length != 0 {
                return Err(self.error("a string whose buffer is null and whose length is not 0"));
            }
            return Ok(None);
        }
        let maximum = self.u32()?;
        let offset = self.u32()?;
        let actual = self.u32()?;
        if offset != 0 || actual > maximum {
            return Err(self.error("a varying array whose offset or count does not hold"));
        }
        if u64::from(header.length) != u64::from(actual) * 2
            || u64::from(header.maximum) != u64::from(maximum) * 2
        {
            return Err(self.error("a string whose lengths are not those of its buffer"));
        }
        Ok(Some(actual as usize))
    }

    pub(crate) fn finish(&self) -> Result<()> {
        if self.body.len() - self.at >= 8 {
            return Err(self.error("bytes after the end of a serialized type"));
        }
        Ok(())
    }
}

fn intervals(count: u64) -> Duration {
    Duration::new(count / 10_000_000, (count % 10_000_000) as u32 * 100)
}
