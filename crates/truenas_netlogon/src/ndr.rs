// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! NDR as C706 §14 writes it, little-endian, with each primitive aligned to its own size from the start of
//! the stub (§14.2.2).
//!
//! A unique pointer is a referent id, which is 0 for null, and its referent follows where §14.3.12 defers it.
//! A string is a conformant and varying array of UTF-16 code units with its terminating NUL (§14.3.4), and an
//! `RPC_UNICODE_STRING` (MS-DTYP 2.3.10) holds its lengths in bytes beside a pointer to a buffer without one.

/// Why bytes did not decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "malformed NDR: {}", self.0)
    }
}

impl std::error::Error for Malformed {}

/// What a decode of NDR gives, which fails on bytes that do not hold what was asked for.
pub type Result<T> = std::result::Result<T, Malformed>;

/// Writes NDR into a stub.
#[derive(Debug, Default)]
pub struct Writer {
    out: Vec<u8>,
    referent: u32,
}

impl Writer {
    /// A writer of an empty stub.
    pub fn new() -> Writer {
        Writer::default()
    }

    /// The stub written.
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    /// Pad with zeros to a multiple of `to` from the start of the stub.
    pub fn align(&mut self, to: usize) {
        while !self.out.len().is_multiple_of(to) {
            self.out.push(0);
        }
    }

    /// An unsigned `small` (§14.2.5), one byte that needs no alignment.
    pub fn u8(&mut self, value: u8) {
        self.out.push(value);
    }

    /// A 16-bit integer, which an `enum` is too (§14.2.5).
    pub fn u16(&mut self, value: u16) {
        self.align(2);
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// An unsigned `long` (§14.2.5), four bytes little-endian after the zeros that align them to a multiple
    /// of 4 from the start of the stub.
    pub fn u32(&mut self, value: u32) {
        self.align(4);
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// Bytes as they are, with no alignment.
    pub fn bytes(&mut self, value: &[u8]) {
        self.out.extend_from_slice(value);
    }

    /// The referent id of a unique pointer that is not null, each one the next from 0x00020000 as common
    /// implementations number them.
    pub fn referent(&mut self) {
        self.referent += 4;
        self.u32(0x0002_0000 + self.referent - 4);
    }

    /// A null pointer.
    pub fn null(&mut self) {
        self.u32(0);
    }

    /// A `[string] wchar_t` array, its counts and then its code units with the NUL.
    pub fn string(&mut self, text: &str) {
        let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
        self.varying(&units);
    }

    /// An `RPC_UNICODE_STRING`'s lengths and its buffer's referent id, whose referent
    /// [`buffer`](Self::buffer) writes where it is deferred to.
    pub fn unicode_string(&mut self, text: &str) {
        let bytes = (text.encode_utf16().count() * 2) as u16;
        self.u16(bytes);
        self.u16(bytes);
        if text.is_empty() {
            self.null();
        } else {
            self.referent();
        }
    }

    /// The deferred buffer of an `RPC_UNICODE_STRING` that [`unicode_string`](Self::unicode_string) wrote,
    /// without a NUL, and nothing for an empty one.
    pub fn buffer(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let units: Vec<u16> = text.encode_utf16().collect();
        self.varying(&units);
    }

    /// A conformant array of bytes, its count and then the bytes (§14.3.3.2).
    pub fn conformant(&mut self, value: &[u8]) {
        self.u32(value.len() as u32);
        self.bytes(value);
    }

    fn varying(&mut self, units: &[u16]) {
        let count = units.len() as u32;
        self.u32(count);
        self.u32(0);
        self.u32(count);
        for unit in units {
            self.out.extend_from_slice(&unit.to_le_bytes());
        }
    }
}

/// Reads NDR from a stub.
#[derive(Debug)]
pub struct Reader<'a> {
    stub: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A reader of `stub`.
    pub fn new(stub: &'a [u8]) -> Reader<'a> {
        Reader { stub, at: 0 }
    }

    /// Skip to a multiple of `to` from the start of the stub.
    pub fn align(&mut self, to: usize) -> Result<()> {
        while !self.at.is_multiple_of(to) {
            self.take(1)?;
        }
        Ok(())
    }

    /// The next `count` bytes.
    pub fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(count)
            .ok_or(Malformed("a length past the stub"))?;
        let taken = self
            .stub
            .get(self.at..end)
            .ok_or(Malformed("a stub that ends too soon"))?;
        self.at = end;
        Ok(taken)
    }

    /// An unsigned `small` (§14.2.5), the next byte, which needs no alignment. A stub that has no byte left
    /// is [`Malformed`].
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// An unsigned `short`, which an `enum` is too (§14.2.5), two bytes little-endian after skipping to a
    /// multiple of 2 from the start of the stub. A stub that ends before them is [`Malformed`].
    pub fn u16(&mut self) -> Result<u16> {
        self.align(2)?;
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }

    /// An unsigned `long` (§14.2.5), four bytes little-endian after skipping to a multiple of 4 from the
    /// start of the stub. A stub that ends before them is [`Malformed`].
    pub fn u32(&mut self) -> Result<u32> {
        self.align(4)?;
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }

    /// Eight bytes, as a `NETLOGON_CREDENTIAL` is.
    pub fn eight(&mut self) -> Result<[u8; 8]> {
        Ok(self.take(8)?.try_into().expect("8 bytes"))
    }

    /// A conformant array of bytes.
    pub fn conformant(&mut self) -> Result<&'a [u8]> {
        let count = self.u32()? as usize;
        self.take(count)
    }

    /// Whether every byte was read.
    pub fn is_empty(&self) -> bool {
        self.at == self.stub.len()
    }

    /// Fail unless every byte was read.
    pub fn finish(&self) -> Result<()> {
        match self.is_empty() {
            true => Ok(()),
            false => Err(Malformed("bytes after the stub's last parameter")),
        }
    }
}
