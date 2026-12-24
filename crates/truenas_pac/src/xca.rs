// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use crate::error::{Error, Result};

const TABLE: usize = 256;
const BLOCK: usize = 65536;
const CODE_BITS: u32 = 15;
const END_OF_DATA: u16 = 256;
const CHUNK: usize = 4096;

pub(crate) fn huffman(input: &[u8], size: usize, base: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size.min(BLOCK));
    let mut at = 0;
    loop {
        if input.len() - at < TABLE {
            return Err(Error::new(
                "a block without room for its Huffman table",
                base + at,
            ));
        }
        let code = Code::new(&input[at..at + TABLE]).ok_or_else(|| {
            Error::new(
                "a Huffman table whose lengths do not make a complete prefix code",
                base + at,
            )
        })?;
        let mut bits = Bits::new(input, at + TABLE, base)?;
        let end = (out.len() + BLOCK).min(size);
        while out.len() < end {
            let symbol = bits.symbol(&code)?;
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            let symbol = symbol - 256;
            let mut length = usize::from(symbol % 16);
            if length == 15 {
                length = usize::from(bits.byte()?);
                if length == 255 {
                    length = usize::from(bits.word()?);
                    if length == 0 {
                        length = bits.dword()? as usize;
                    }
                    if length < 15 {
                        return Err(bits.error("a match length below its minimum"));
                    }
                    length -= 15;
                }
                length += 15;
            }
            length += 3;
            let offset_bits = u32::from(symbol / 16);
            let offset = bits.take(offset_bits)? as usize + (1 << offset_bits);
            let reach = out.len();
            copy(&mut out, reach, offset, length, size).map_err(|what| bits.error(what))?;
        }
        if out.len() == size {
            if bits.symbol(&code)? != END_OF_DATA {
                return Err(bits.error("compressed data that does not end with the end-of-data symbol"));
            }
            if bits.at != input.len() {
                return Err(bits.error("bytes after the end of compressed data"));
            }
            return Ok(out);
        }
        at = bits.at;
    }
}

pub(crate) fn lz77(input: &[u8], size: usize, base: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size.min(BLOCK));
    let mut at = 0;
    let mut flags = 0;
    let mut flag_count = 0;
    let mut half = None;
    let error = |what, at| Error::new(what, base + at);
    let read = |at: usize, count: usize| -> Result<&[u8]> {
        input
            .get(at..at + count)
            .ok_or_else(|| error("compressed data that ends early", at))
    };
    loop {
        if flag_count == 0 {
            flags = u32::from_le_bytes(read(at, 4)?.try_into().expect("four bytes"));
            at += 4;
            flag_count = 32;
        }
        flag_count -= 1;
        if flags & (1 << flag_count) == 0 {
            let byte = read(at, 1)?[0];
            if out.len() == size {
                return Err(error("a literal past the declared size", at));
            }
            out.push(byte);
            at += 1;
            continue;
        }
        if at == input.len() {
            if out.len() != size {
                return Err(error("compressed data that ends before its declared size", at));
            }
            return Ok(out);
        }
        let start = at;
        let match_bytes = u16::from_le_bytes(read(at, 2)?.try_into().expect("two bytes"));
        at += 2;
        let mut length = usize::from(match_bytes % 8);
        let offset = usize::from(match_bytes / 8) + 1;
        if length == 7 {
            length = match half.take() {
                None => {
                    let byte = read(at, 1)?[0];
                    half = Some(at);
                    at += 1;
                    usize::from(byte % 16)
                }
                Some(position) => usize::from(input[position] / 16),
            };
            if length == 15 {
                length = usize::from(read(at, 1)?[0]);
                at += 1;
                if length == 255 {
                    length = usize::from(u16::from_le_bytes(read(at, 2)?.try_into().expect("two bytes")));
                    at += 2;
                    if length == 0 {
                        length = u32::from_le_bytes(read(at, 4)?.try_into().expect("four bytes")) as usize;
                        at += 4;
                    }
                    if length < 15 + 7 {
                        return Err(error("a match length below its minimum", start));
                    }
                    length -= 15 + 7;
                }
                length += 15;
            }
            length += 7;
        }
        length += 3;
        let reach = out.len();
        copy(&mut out, reach, offset, length, size).map_err(|what| error(what, start))?;
    }
}

pub(crate) fn lznt1(input: &[u8], size: usize, base: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size.min(BLOCK));
    let mut at = 0;
    let mut short = false;
    let error = |what, at| Error::new(what, base + at);
    while at < input.len() {
        let header = input
            .get(at..at + 2)
            .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
            .ok_or_else(|| error("a chunk header that ends early", at))?;
        if header == 0 {
            if at + 2 != input.len() {
                return Err(error("bytes after the end of a compressed buffer", at + 2));
            }
            break;
        }
        if (header >> 12) & 7 != 3 {
            return Err(error("a chunk whose signature is not 3", at));
        }
        let end = at + usize::from(header & 0x0fff) + 3;
        if end > input.len() {
            return Err(error("a chunk that overruns its buffer", at));
        }
        if short {
            return Err(error("a chunk after one of fewer than 4096 bytes", at));
        }
        let start = out.len();
        let limit = size.min(start + CHUNK);
        let mut pos = at + 2;
        if header & 0x8000 == 0 {
            if end - pos > limit - start {
                return Err(error(
                    "a chunk past the declared size or of more than 4096 bytes",
                    at,
                ));
            }
            out.extend_from_slice(&input[pos..end]);
        } else {
            while pos < end {
                let flags = input[pos];
                pos += 1;
                for bit in 0..8 {
                    if pos == end {
                        break;
                    }
                    if flags & (1 << bit) == 0 {
                        if out.len() == limit {
                            return Err(error(
                                "a chunk past the declared size or of more than 4096 bytes",
                                pos,
                            ));
                        }
                        out.push(input[pos]);
                        pos += 1;
                        continue;
                    }
                    if end - pos < 2 {
                        return Err(error("a compressed word that overruns its chunk", pos));
                    }
                    let word = u32::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
                    let written = out.len() - start;
                    let displacement_bits = (4..=12_u32)
                        .rev()
                        .find(|bits| 1_usize << (bits - 1) < written)
                        .unwrap_or(4);
                    let length_bits = 16 - displacement_bits;
                    let displacement = (word >> length_bits) as usize + 1;
                    let length = (word & ((1 << length_bits) - 1)) as usize + 3;
                    copy(&mut out, written, displacement, length, limit).map_err(|what| error(what, pos))?;
                    pos += 2;
                }
            }
        }
        short = out.len() - start < CHUNK;
        at = end;
    }
    if out.len() != size {
        return Err(error("compressed data whose size is not the declared size", at));
    }
    Ok(out)
}

fn copy(
    out: &mut Vec<u8>,
    reach: usize,
    offset: usize,
    length: usize,
    limit: usize,
) -> std::result::Result<(), &'static str> {
    if offset > reach {
        return Err("a match that reaches before the start of its data");
    }
    if length > limit - out.len() {
        return Err("a match that runs past the end of its output");
    }
    let from = out.len() - offset;
    for at in from..from + length {
        out.push(out[at]);
    }
    Ok(())
}

fn length_of(lengths: &[u8], symbol: u16) -> u8 {
    let byte = lengths[usize::from(symbol / 2)];
    if symbol.is_multiple_of(2) {
        byte & 0x0f
    } else {
        byte >> 4
    }
}

struct Code {
    counts: [u32; 16],
    symbols: Vec<u16>,
}

impl Code {
    fn new(lengths: &[u8]) -> Option<Code> {
        let mut counts = [0; 16];
        for symbol in 0..512 {
            counts[usize::from(length_of(lengths, symbol))] += 1;
        }
        let mut left = 1_i64;
        for count in &counts[1..] {
            left = 2 * left - i64::from(*count);
            if left < 0 {
                return None;
            }
        }
        if left != 0 {
            return None;
        }
        let mut next = [0; 16];
        for length in 2..16 {
            next[length] = next[length - 1] + counts[length - 1] as usize;
        }
        let mut symbols = vec![0; next[15] + counts[15] as usize];
        for symbol in 0..512 {
            let length = usize::from(length_of(lengths, symbol));
            if length != 0 {
                symbols[next[length]] = symbol;
                next[length] += 1;
            }
        }
        Some(Code { counts, symbols })
    }
}

struct Bits<'a> {
    input: &'a [u8],
    at: usize,
    next: u32,
    extra: i32,
    base: usize,
}

impl<'a> Bits<'a> {
    fn new(input: &'a [u8], at: usize, base: usize) -> Result<Bits<'a>> {
        let mut bits = Bits {
            input,
            at,
            next: 0,
            extra: 16,
            base,
        };
        let high = bits.word()?;
        let low = bits.word()?;
        bits.next = u32::from(high) << 16 | u32::from(low);
        Ok(bits)
    }

    fn error(&self, what: &'static str) -> Error {
        Error::new(what, self.base + self.at)
    }

    fn word(&mut self) -> Result<u16> {
        let bytes = self
            .input
            .get(self.at..self.at + 2)
            .ok_or_else(|| self.error("compressed data that ends early"))?;
        self.at += 2;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn dword(&mut self) -> Result<u32> {
        let bytes = self
            .input
            .get(self.at..self.at + 4)
            .ok_or_else(|| self.error("compressed data that ends early"))?;
        self.at += 4;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn byte(&mut self) -> Result<u8> {
        let byte = *self
            .input
            .get(self.at)
            .ok_or_else(|| self.error("compressed data that ends early"))?;
        self.at += 1;
        Ok(byte)
    }

    fn consume(&mut self, count: u32) -> Result<()> {
        self.next <<= count;
        self.extra -= count as i32;
        if self.extra < 0 {
            let word = self.word()?;
            self.next |= u32::from(word) << -self.extra;
            self.extra += 16;
        }
        Ok(())
    }

    fn take(&mut self, count: u32) -> Result<u32> {
        if count == 0 {
            return Ok(0);
        }
        let value = self.next >> (32 - count);
        self.consume(count)?;
        Ok(value)
    }

    fn symbol(&mut self, code: &Code) -> Result<u16> {
        let peek = self.next >> (32 - CODE_BITS);
        let (mut first, mut index) = (0, 0);
        for length in 1..=CODE_BITS {
            let value = peek >> (CODE_BITS - length);
            let count = code.counts[length as usize];
            if value < first + count {
                self.consume(length)?;
                return Ok(code.symbols[(index + value - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(self.error("a code that its Huffman table does not hold"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abc() -> Vec<u8> {
        b"abc".repeat(100)
    }

    fn table_of(nonzero: &[(usize, u8)]) -> Vec<u8> {
        let mut table = vec![0; TABLE];
        for (at, byte) in nonzero {
            table[*at] = *byte;
        }
        table
    }

    /// [MS-XCA] 3.1, the first example.
    #[test]
    fn lz77_of_the_alphabet() {
        let mut input = vec![0x3f, 0x00, 0x00, 0x00];
        input.extend(b"abcdefghijklmnopqrstuvwxyz");
        assert_eq!(lz77(&input, 26, 0).unwrap(), b"abcdefghijklmnopqrstuvwxyz");
    }

    /// [MS-XCA] 3.1, the second example: `abc` and a match of distance 3 and length 297.
    #[test]
    fn lz77_of_a_long_match() {
        let input = [
            0xff, 0xff, 0xff, 0x1f, 0x61, 0x62, 0x63, 0x17, 0x00, 0x0f, 0xff, 0x26, 0x01,
        ];
        assert_eq!(lz77(&input, 300, 0).unwrap(), abc());
    }

    /// [MS-XCA] 2.4.4, a match length of 7 whose half byte is kept for the next such match.
    #[test]
    fn lz77_shares_a_length_byte() {
        let input = [
            // Flags: a literal, two matches, then the end.
            0x00, 0x00, 0x00, 0x7f, b'a',
            // A match of distance 1 and length 7 + 3 + 2, the low half of the next byte.
            0x07, 0x00, 0x52,
            // A match of distance 1 and length 7 + 3 + 5, the high half of that byte.
            0x07, 0x00,
        ];
        assert_eq!(lz77(&input, 28, 0).unwrap(), [b'a'; 28]);
    }

    /// [MS-XCA] 2.4.4, a four-byte length behind a two-byte length of 0.
    #[test]
    fn lz77_of_a_four_byte_length() {
        let input = [
            0x00, 0x00, 0x00, 0x7f, b'a', 0x07, 0x00, 0x0f, 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        ];
        assert_eq!(lz77(&input, 65_540, 0).unwrap(), [b'a'; 65_540]);
    }

    /// [MS-XCA] 2.4.4.
    #[test]
    fn lz77_refuses() {
        for (input, size, what) in [
            (
                vec![0x00, 0x00, 0x00, 0x40, b'a', 0x08, 0x00],
                4,
                "a match that reaches before the start of its data",
            ),
            (
                vec![0x00, 0x00, 0x00, 0x40, b'a', 0x00, 0x00],
                3,
                "a match that runs past the end of its output",
            ),
            (
                vec![0x00, 0x00, 0x00, 0x00, b'a'],
                1,
                "compressed data that ends early",
            ),
            (
                vec![0x3f, 0x00, 0x00, 0x00, b'a', b'b'],
                1,
                "a literal past the declared size",
            ),
            (
                vec![0xff, 0xff, 0xff, 0x7f, b'a'],
                2,
                "compressed data that ends before its declared size",
            ),
            (
                vec![0x00, 0x00, 0x00, 0x40, b'a', 0x07, 0x00, 0x0f, 0xff, 0x14, 0x00],
                40,
                "a match length below its minimum",
            ),
        ] {
            assert_eq!(lz77(&input, size, 0).unwrap_err().what(), what, "{input:02x?}");
        }
    }

    /// [MS-XCA] 3.2, the first example.
    #[test]
    fn huffman_of_the_alphabet() {
        let mut input = table_of(&[
            (0x30, 0x50),
            (0x31, 0x55),
            (0x32, 0x55),
            (0x33, 0x55),
            (0x34, 0x55),
            (0x35, 0x55),
            (0x36, 0x55),
            (0x37, 0x55),
            (0x38, 0x55),
            (0x39, 0x55),
            (0x3a, 0x55),
            (0x3b, 0x45),
            (0x3c, 0x44),
            (0x3d, 0x04),
            (0x80, 0x04),
        ]);
        input.extend([
            0xd8, 0x52, 0x3e, 0xd7, 0x94, 0x11, 0x5b, 0xe9, 0x19, 0x5f, 0xf9, 0xd6, 0x7c, 0xdf, 0x8d, 0x04,
            0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(huffman(&input, 26, 0).unwrap(), b"abcdefghijklmnopqrstuvwxyz");
    }

    /// [MS-XCA] 3.2, the second example: `abc`, a match of distance 3 and length 297, and the end.
    #[test]
    fn huffman_of_a_long_match() {
        assert_eq!(huffman(&long_match(), 300, 0).unwrap(), abc());
    }

    fn long_match() -> Vec<u8> {
        let mut input = table_of(&[(0x30, 0x30), (0x31, 0x23), (0x80, 0x02), (0x8f, 0x20)]);
        input.extend([0xa8, 0xdc, 0x00, 0x00, 0xff, 0x26, 0x01]);
        input
    }

    /// [MS-XCA] 2.1 and 2.2.4, a second block with a table of its own once the first has written 65536 bytes.
    #[test]
    fn huffman_of_two_blocks() {
        let mut input = table_of(&[(0x30, 0x10), (0x87, 0x10)]);
        // `a`, then a match of distance 1 and length 65535.
        input.extend([0x00, 0x40, 0x00, 0x00, 0xff, 0xfc, 0xff]);
        input.extend(table_of(&[(0x31, 0x01), (0x80, 0x01)]));
        // `b`, then the end of the data.
        input.extend([0x00, 0x40, 0x00, 0x00]);
        let mut want = vec![b'a'; 65_536];
        want.push(b'b');
        assert_eq!(huffman(&input, 65_537, 0).unwrap(), want);
    }

    /// [MS-XCA] 2.1.4.3, a match length of 65536 or more once 3 is taken off, written as 255, a two-byte 0
    /// and four bytes.
    #[test]
    fn huffman_of_a_four_byte_length() {
        let mut input = table_of(&[(0x30, 0x10), (0x80, 0x02), (0x87, 0x20)]);
        // `a`, a match of distance 1 and length 65539, and the end of the data, then 255, 0 and 65536.
        input.extend([0x00, 0x70, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!(huffman(&input, 65_540, 0).unwrap(), [b'a'; 65_540]);
    }

    fn four_byte_length(word: [u8; 2], dword: &[u8]) -> Vec<u8> {
        let mut input = table_of(&[(0x30, 0x10), (0x80, 0x02), (0x87, 0x20)]);
        input.extend([0x00, 0x70, 0x00, 0x00, 0xff]);
        input.extend(word);
        input.extend(dword);
        input
    }

    /// [MS-XCA] 2.2.4.
    #[test]
    fn huffman_refuses() {
        let mut trailing = long_match();
        trailing.extend([0x00, 0x00]);
        let mut incomplete = long_match();
        incomplete[0x80] = 0x03;
        let mut over = long_match();
        over[0x30] = 0x10;
        for (input, size, what) in [
            (
                long_match()[..TABLE - 1].to_vec(),
                300,
                "a block without room for its Huffman table",
            ),
            (
                long_match()[..TABLE + 3].to_vec(),
                300,
                "compressed data that ends early",
            ),
            (
                incomplete,
                300,
                "a Huffman table whose lengths do not make a complete prefix code",
            ),
            (
                over,
                300,
                "a Huffman table whose lengths do not make a complete prefix code",
            ),
            (
                vec![0; TABLE + 4],
                1,
                "a Huffman table whose lengths do not make a complete prefix code",
            ),
            (long_match(), 299, "a match that runs past the end of its output"),
            (
                long_match(),
                3,
                "compressed data that does not end with the end-of-data symbol",
            ),
            (trailing, 300, "bytes after the end of compressed data"),
            (
                four_byte_length([0x0e, 0x00], &[0x00; 4]),
                65_540,
                "a match length below its minimum",
            ),
            (
                four_byte_length([0x00, 0x00], &[0x0e, 0x00, 0x00, 0x00]),
                65_540,
                "a match length below its minimum",
            ),
            (
                four_byte_length([0x00, 0x00], &[0x00, 0x00, 0x01]),
                65_540,
                "compressed data that ends early",
            ),
        ] {
            assert_eq!(huffman(&input, size, 0).unwrap_err().what(), what, "size {size}");
        }
    }

    /// [MS-XCA] 2.2.4, the end-of-data symbol read as the match of distance 1 and length 3 that its value
    /// also encodes, which reaches before the start of the data.
    #[test]
    fn huffman_refuses_a_match_before_the_data() {
        let mut input = long_match();
        input[TABLE..].copy_from_slice(&[0x00, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(
            huffman(&input, 300, 0).unwrap_err().what(),
            "a match that reaches before the start of its data"
        );
    }

    /// [MS-XCA] 3.3.
    #[test]
    fn lznt1_of_the_example() {
        let input = [
            0x38, 0xb0, 0x88, 0x46, 0x23, 0x20, 0x00, 0x20, 0x47, 0x20, 0x41, 0x00, 0x10, 0xa2, 0x47, 0x01,
            0xa0, 0x45, 0x20, 0x44, 0x00, 0x08, 0x45, 0x01, 0x50, 0x79, 0x00, 0xc0, 0x45, 0x20, 0x05, 0x24,
            0x13, 0x88, 0x05, 0xb4, 0x02, 0x4a, 0x44, 0xef, 0x03, 0x58, 0x02, 0x8c, 0x09, 0x16, 0x01, 0x48,
            0x45, 0x00, 0xbe, 0x00, 0x9e, 0x00, 0x04, 0x01, 0x18, 0x90, 0x00,
        ];
        let mut want =
            b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E \
                         F# G F# E D E A F# F# G A A G F# E D D E F# E D D"
                .to_vec();
        want.push(0);
        assert_eq!(want.len(), 142);
        assert_eq!(lznt1(&input, 142, 0).unwrap(), want);
    }

    /// [MS-XCA] 2.5.1.2, an uncompressed chunk and the end-of-buffer terminal.
    #[test]
    fn lznt1_of_an_uncompressed_chunk() {
        assert_eq!(
            lznt1(&[0x02, 0x30, b'a', b'b', b'c', 0x00, 0x00], 3, 0).unwrap(),
            b"abc"
        );
    }

    /// [MS-XCA] 2.5.1.4, a displacement of 4 bits while the chunk holds 16 bytes and of 5 bits once it holds
    /// more.
    #[test]
    fn lznt1_widens_the_displacement() {
        let mut input = vec![0x16, 0xb0, 0x00];
        input.extend(b"abcdefgh");
        input.push(0x00);
        input.extend(b"ijklmnop");
        // Two compressed words, a displacement of 16 and a length of 3 in 4 and 12 bits, then a displacement
        // of 19 and a length of 3 in 5 and 11 bits.
        input.extend([0x03, 0x00, 0xf0, 0x00, 0x90]);
        assert_eq!(lznt1(&input, 22, 0).unwrap(), b"abcdefghijklmnopabcabc");
    }

    /// [MS-XCA] 2.5.1.2 and 2.5.1.4.
    #[test]
    fn lznt1_refuses() {
        for (input, size, what) in [
            (
                vec![0x02, 0x20, b'a', b'b', b'c'],
                3,
                "a chunk whose signature is not 3",
            ),
            (
                vec![0x03, 0x30, b'a', b'b', b'c'],
                4,
                "a chunk that overruns its buffer",
            ),
            (
                vec![0x02, 0x30, b'a', b'b', b'c', 0x00, 0x00, 0x00],
                3,
                "bytes after the end of a compressed buffer",
            ),
            (
                vec![0x02, 0x30, b'a', b'b', b'c', 0x02, 0x30, b'd', b'e', b'f'],
                6,
                "a chunk after one of fewer than 4096 bytes",
            ),
            (
                vec![0x00, 0xb0, 0x00, 0x02, 0x30, b'a', b'b', b'c'],
                3,
                "a chunk after one of fewer than 4096 bytes",
            ),
            (
                vec![0x02, 0x30, b'a', b'b', b'c'],
                2,
                "a chunk past the declared size or of more than 4096 bytes",
            ),
            (
                vec![0x02, 0x30, b'a', b'b', b'c'],
                4,
                "compressed data whose size is not the declared size",
            ),
            (
                vec![0x03, 0xb0, 0x02, b'a', 0x00, 0x10],
                4,
                "a match that reaches before the start of its data",
            ),
            (
                vec![0x02, 0xb0, 0x02, b'a', 0x00],
                4,
                "a compressed word that overruns its chunk",
            ),
            (vec![0x30], 1, "a chunk header that ends early"),
        ] {
            assert_eq!(lznt1(&input, size, 0).unwrap_err().what(), what, "{input:02x?}");
        }
    }
}
