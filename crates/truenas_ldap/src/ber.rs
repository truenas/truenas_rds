// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Basic Encoding Rules of X.690, as RFC 4511 §5.1 restricts them for LDAP.
//!
//! Every tag LDAP uses has a number below 31, so a tag is one byte here. Lengths are definite. An encoding
//! writes the shortest length and the shortest integer, and `FF` for a true BOOLEAN. [`Lengths::Four`] writes
//! each constructed element's length in four bytes instead, as Active Directory writes the LDAP ping of
//! [MS-ADTS] 6.3.3. A decoding takes any
//! definite length of up to four bytes, since some servers write every constructed length in four, any
//! non-zero BOOLEAN as true, and an INTEGER of up to eight bytes, which the caller then holds to its range.
//!
//! An encoding is built as a tree of [`Node`]s that borrow what they carry, measured, and written once into a
//! buffer of exactly its length. No byte of it, a password among them, is copied by a buffer that grows.

use crate::error::{Error, Result};
use std::borrow::Cow;

/// The universal tags LDAP uses, and the class and form bits of the others.
pub mod tag {
    /// The tag of a BOOLEAN, which RFC 4511 §5.1 has a sender write as 0xff for TRUE.
    pub const BOOLEAN: u8 = 0x01;
    /// The tag of an INTEGER, whose content is the value in two's complement in the fewest octets (X.690
    /// §8.3).
    pub const INTEGER: u8 = 0x02;
    /// The tag of an OCTET STRING, which RFC 4511 §5.1 has a sender write in the primitive form alone.
    pub const OCTET_STRING: u8 = 0x04;
    /// The tag of a NULL, whose content is empty (X.690 §8.8).
    pub const NULL: u8 = 0x05;
    /// The tag of an ENUMERATED, whose content is that of the INTEGER of its value (X.690 §8.4).
    pub const ENUMERATED: u8 = 0x0a;
    /// The tag of a SEQUENCE or a SEQUENCE OF, which is always constructed (X.690 §8.9).
    pub const SEQUENCE: u8 = 0x30;
    /// The tag of a SET or a SET OF, which is always constructed (X.690 §8.11).
    pub const SET: u8 = 0x31;
    /// The constructed form bit.
    pub const CONSTRUCTED: u8 = 0x20;

    /// The tag `[APPLICATION n]`, primitive or constructed.
    pub const fn application(n: u8, constructed: bool) -> u8 {
        0x40 | if constructed { CONSTRUCTED } else { 0 } | n
    }

    /// The tag `[n]` of the context-specific class, primitive or constructed.
    pub const fn context(n: u8, constructed: bool) -> u8 {
        0x80 | if constructed { CONSTRUCTED } else { 0 } | n
    }
}

/// How an encoding writes the length of a constructed element. A primitive element's length is always the
/// shortest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Lengths {
    /// The shortest form (X.690 §8.1.3).
    #[default]
    Shortest,
    /// The long form in four bytes, `84` and the length. A length past four bytes takes the shortest form.
    Four,
}

/// One element of an encoding, either a primitive one with its contents or a constructed one with its
/// children.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node<'a> {
    /// A primitive element.
    Primitive(u8, Cow<'a, [u8]>),
    /// A constructed element.
    Constructed(u8, Vec<Node<'a>>),
}

impl<'a> Node<'a> {
    /// An OCTET STRING, or another primitive of tag `tag`, that borrows its contents.
    pub fn octets(tag: u8, contents: &'a [u8]) -> Node<'a> {
        Node::Primitive(tag, Cow::Borrowed(contents))
    }

    /// An INTEGER or ENUMERATED of tag `tag`, in the fewest bytes of two's complement.
    pub fn integer(tag: u8, value: i64) -> Node<'a> {
        let bytes = value.to_be_bytes();
        let mut start = 0;
        while start < 7 {
            let (first, next) = (bytes[start], bytes[start + 1]);
            if (first == 0x00 && next & 0x80 == 0) || (first == 0xff && next & 0x80 != 0) {
                start += 1;
            } else {
                break;
            }
        }
        Node::Primitive(tag, Cow::Owned(bytes[start..].to_vec()))
    }

    /// A BOOLEAN of tag `tag`, whose true is `FF` (RFC 4511 §5.1).
    pub fn boolean(tag: u8, value: bool) -> Node<'a> {
        Node::Primitive(tag, Cow::Borrowed(if value { &[0xff] } else { &[0x00] }))
    }

    /// The tag of this element.
    pub fn tag(&self) -> u8 {
        match self {
            Node::Primitive(tag, _) | Node::Constructed(tag, _) => *tag,
        }
    }

    fn content_len(&self, lengths: Lengths) -> usize {
        match self {
            Node::Primitive(_, contents) => contents.len(),
            Node::Constructed(_, children) => children.iter().map(|child| child.len_with(lengths)).sum(),
        }
    }

    fn four(&self, lengths: Lengths, content: usize) -> bool {
        lengths == Lengths::Four && matches!(self, Node::Constructed(..)) && u32::try_from(content).is_ok()
    }

    fn len_with(&self, lengths: Lengths) -> usize {
        let content = self.content_len(lengths);
        let length = if self.four(lengths, content) {
            1 + size_of::<u32>()
        } else {
            length_len(content)
        };
        1 + length + content
    }

    /// The length of the whole element, its tag, length and contents together.
    pub fn encoded_len(&self) -> usize {
        self.len_with(Lengths::Shortest)
    }

    /// The element encoded, in a buffer of exactly its length.
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(Lengths::Shortest)
    }

    /// The element encoded with the lengths of its constructed elements written as `lengths` says, in a
    /// buffer of exactly its length.
    pub fn encode_with(&self, lengths: Lengths) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len_with(lengths));
        self.write(&mut out, lengths);
        debug_assert_eq!(out.len(), out.capacity(), "an encoding outgrew its measure");
        out
    }

    fn write(&self, out: &mut Vec<u8>, lengths: Lengths) {
        out.push(self.tag());
        let content = self.content_len(lengths);
        if self.four(lengths, content) {
            out.push(0x80 | size_of::<u32>() as u8);
            out.extend_from_slice(&(content as u32).to_be_bytes());
        } else {
            write_length(out, content);
        }
        match self {
            Node::Primitive(_, contents) => out.extend_from_slice(contents),
            Node::Constructed(_, children) => children.iter().for_each(|child| child.write(out, lengths)),
        }
    }
}

fn length_len(len: usize) -> usize {
    if len < 0x80 {
        1
    } else {
        1 + (usize::BITS / 8 - len.leading_zeros() / 8) as usize
    }
}

fn write_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let skip = (len.leading_zeros() / 8) as usize;
    out.push(0x80 | (bytes.len() - skip) as u8);
    out.extend_from_slice(&bytes[skip..]);
}

/// The tag of the element at the start of `buf`, the length of its header and the length of its contents, or
/// `Ok(None)` until the header is whole. A stream framer asks this before the contents arrive.
pub fn peek_header(buf: &[u8]) -> Result<Option<(u8, usize, usize)>> {
    let Some(&tag) = buf.first() else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(Error::Malformed("a tag number past 30"));
    }
    let Some(&first) = buf.get(1) else {
        return Ok(None);
    };
    if first < 0x80 {
        return Ok(Some((tag, 2, first as usize)));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 {
        return Err(Error::Malformed("an indefinite length"));
    }
    if count > 4 {
        return Err(Error::Malformed("a length of more than four bytes"));
    }
    let Some(bytes) = buf.get(2..2 + count) else {
        return Ok(None);
    };
    let len = bytes.iter().fold(0usize, |len, &b| len << 8 | b as usize);
    Ok(Some((tag, 2 + count, len)))
}

/// A cursor over the elements of one encoding, or of a constructed element's contents.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf }
    }

    /// Whether every element has been read.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The tag of the next element, if there is one.
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    /// The next element, as its tag and its contents.
    pub fn element(&mut self) -> Result<(u8, &'a [u8])> {
        let Some((tag, header, len)) = peek_header(self.buf)? else {
            return Err(Error::Malformed("an element cut short"));
        };
        let Some(contents) = self.buf.get(
            header
                ..header
                    .checked_add(len)
                    .ok_or(Error::Malformed("a length past the input"))?,
        ) else {
            return Err(Error::Malformed("an element cut short"));
        };
        self.buf = &self.buf[header + len..];
        Ok((tag, contents))
    }

    /// The contents of the next element, which must have tag `tag`.
    pub fn expect(&mut self, tag: u8, what: &'static str) -> Result<&'a [u8]> {
        match self.peek_tag() {
            Some(found) if found == tag => Ok(self.element()?.1),
            _ => Err(Error::Malformed(what)),
        }
    }

    /// The contents of the next element if it has tag `tag`, and `None` if another element or none comes
    /// next.
    pub fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>> {
        if self.peek_tag() == Some(tag) {
            Ok(Some(self.element()?.1))
        } else {
            Ok(None)
        }
    }

    /// A reader over the contents of the next element, which must be constructed with tag `tag`.
    pub fn constructed(&mut self, tag: u8, what: &'static str) -> Result<Reader<'a>> {
        debug_assert!(
            tag & tag::CONSTRUCTED != 0,
            "a constructed element's tag lacks the form bit"
        );
        Ok(Reader::new(self.expect(tag, what)?))
    }

    /// The next element, an INTEGER or ENUMERATED of tag `tag`.
    pub fn integer(&mut self, tag: u8, what: &'static str) -> Result<i64> {
        decode_integer(self.expect(tag, what)?, what)
    }

    /// The next element, a BOOLEAN of tag `tag`.
    pub fn boolean(&mut self, tag: u8, what: &'static str) -> Result<bool> {
        decode_boolean(self.expect(tag, what)?, what)
    }

    /// Fails unless every element has been read.
    pub fn finish(&self, what: &'static str) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed(what))
        }
    }
}

/// The value of INTEGER or ENUMERATED contents, of one to eight bytes of two's complement.
pub fn decode_integer(contents: &[u8], what: &'static str) -> Result<i64> {
    if contents.is_empty() || contents.len() > 8 {
        return Err(Error::Malformed(what));
    }
    let fill = if contents[0] & 0x80 != 0 { 0xff } else { 0x00 };
    let mut bytes = [fill; 8];
    bytes[8 - contents.len()..].copy_from_slice(contents);
    Ok(i64::from_be_bytes(bytes))
}

/// The value of BOOLEAN contents, of exactly one byte.
pub fn decode_boolean(contents: &[u8], what: &'static str) -> Result<bool> {
    match contents {
        [b] => Ok(*b != 0),
        _ => Err(Error::Malformed(what)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// X.690 §8.1.3.
    #[test]
    fn lengths_are_minimal() {
        for (len, want) in [
            (0usize, vec![0x00]),
            (0x7f, vec![0x7f]),
            (0x80, vec![0x81, 0x80]),
            (0xff, vec![0x81, 0xff]),
            (0x100, vec![0x82, 0x01, 0x00]),
            (0x1_0000, vec![0x83, 0x01, 0x00, 0x00]),
        ] {
            let mut out = Vec::new();
            write_length(&mut out, len);
            assert_eq!(out, want, "length {len}");
            assert_eq!(length_len(len), want.len(), "length {len}");
        }
    }

    #[test]
    fn four_byte_lengths() {
        let node = Node::Constructed(
            tag::SEQUENCE,
            vec![
                Node::integer(tag::INTEGER, 5),
                Node::Constructed(
                    tag::context(0, true),
                    vec![Node::octets(tag::OCTET_STRING, b"ab")],
                ),
            ],
        );
        let four = [
            // A SEQUENCE of 13 bytes, then the INTEGER 5.
            0x30, 0x84, 0x00, 0x00, 0x00, 0x0d, 0x02, 0x01, 0x05,
            // A `[0]` of 4 bytes, then the OCTET STRING `ab`.
            0xa0, 0x84, 0x00, 0x00, 0x00, 0x04, 0x04, 0x02, b'a', b'b',
        ];
        assert_eq!(node.encode_with(Lengths::Four), four);
        assert_eq!(
            node.encode(),
            [0x30, 0x09, 0x02, 0x01, 0x05, 0xa0, 0x04, 0x04, 0x02, b'a', b'b']
        );
        let mut outer = Reader::new(&four);
        let mut sequence = outer.constructed(tag::SEQUENCE, "a SEQUENCE").unwrap();
        assert_eq!(sequence.integer(tag::INTEGER, "an INTEGER").unwrap(), 5);
        let mut context = sequence.constructed(tag::context(0, true), "a [0]").unwrap();
        assert_eq!(
            context.expect(tag::OCTET_STRING, "an OCTET STRING").unwrap(),
            b"ab"
        );
        assert!(outer.is_empty() && sequence.is_empty() && context.is_empty());
    }

    /// X.690 §8.3.2.
    #[test]
    fn integers_are_minimal() {
        for (value, want) in [
            (0i64, &[0x00][..]),
            (127, &[0x7f]),
            (128, &[0x00, 0x80]),
            (256, &[0x01, 0x00]),
            (-1, &[0xff]),
            (-128, &[0x80]),
            (-129, &[0xff, 0x7f]),
            (2_147_483_647, &[0x7f, 0xff, 0xff, 0xff]),
        ] {
            let Node::Primitive(_, contents) = Node::integer(tag::INTEGER, value) else {
                unreachable!()
            };
            assert_eq!(&*contents, want, "{value}");
            assert_eq!(decode_integer(want, "integer").unwrap(), value);
        }
    }
}
