// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! HTTP/1.1 as RFC 9112 writes its messages, for a client, without I/O.
//!
//! [`Request::encode`] writes a request, [`frame`] finds where a response ends in what a connection has
//! received, or how long it is once its header section says, and [`Response::decode`] reads one. A response
//! is to a request that is neither HEAD nor CONNECT.
//!
//! A line may end with a bare LF, which RFC 9112 §2.2 lets a recipient take. A bare CR elsewhere in a line is
//! refused, as §2.2 lets a recipient do, and so is a NUL in a field value, as RFC 9110 §5.5 does. A response
//! is refused where its length would be ambiguous or would be known only from its connection's close, which
//! RFC 9112 §6.3 leaves a recipient to read until then. Both are where one message could be read as two, and
//! so is an HTTP/1.0 response with Transfer-Encoding, whose framing §6.1 has a recipient treat as faulty.
//!
//! A response may carry the chunked transfer coding alone, which the codec removes. A request must offer no
//! other coding in a TE field, since RFC 9112 §7.4 holds a server to chunked for a request without one.
//! Any other coding is refused, and so is chunked applied twice, which §6.1 forbids.

use std::fmt;

/// What went wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A request that this codec will not write.
    Refused(&'static str),
    /// A response that is not written as RFC 9112 has it.
    Malformed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Refused(why) => write!(f, "HTTP request refused: {why}"),
            Error::Malformed(what) => write!(f, "malformed HTTP response: {what}"),
        }
    }
}

impl std::error::Error for Error {}

/// What [`Request::encode`] and [`Response::decode`] give, whose error is [`Error::Refused`] for a request
/// and [`Error::Malformed`] for a response.
pub type Result<T> = std::result::Result<T, Error>;

/// The longest header section that a response may have, with its status line, whether or not its end has been
/// received.
pub const HEAD_MAX: usize = 64 * 1024;

/// A request (RFC 9112 §3) in origin-form, `target` being a path and its query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request<'a> {
    /// The method, a token.
    pub method: &'a str,
    /// The request target, which begins with `/`.
    pub target: &'a str,
    /// The value of the Host field, the server's name or address and any port (RFC 9112 §3.2).
    pub host: &'a str,
    /// The other fields, in order.
    pub fields: Vec<(&'a str, &'a [u8])>,
    /// The content, which Content-Length gives the length of, or `None` for a request without it.
    pub body: Option<&'a [u8]>,
}

fn token(text: &[u8]) -> bool {
    !text.is_empty()
        && text
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn value(text: &[u8]) -> bool {
    !matches!(text.first(), Some(b' ' | b'\t'))
        && !matches!(text.last(), Some(b' ' | b'\t'))
        && !text.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n'))
}

impl Request<'_> {
    /// The request as the bytes that go on the wire. A method or a field name that is not a token is refused,
    /// and so are a target and a value that hold CR, LF or NUL, which would split the message (RFC 9112
    /// §11.1). A value with whitespace at either end is refused too, since its reader would not keep it. The
    /// codec writes Host and Content-Length itself and gives a request no transfer coding, so a Host,
    /// Content-Length or Transfer-Encoding field is refused.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if !token(self.method.as_bytes()) {
            return Err(Error::Refused("a method that is not a token"));
        }
        if !self.target.starts_with('/') || !self.target.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Refused(
                "a target that is not a path of visible characters",
            ));
        }
        if self.host.is_empty() || !self.host.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::Refused("a host that is not visible characters"));
        }
        let mut out = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            self.method, self.target, self.host
        )
        .into_bytes();
        for (name, field) in &self.fields {
            if !token(name.as_bytes()) {
                return Err(Error::Refused("a field name that is not a token"));
            }
            if ["host", "content-length", "transfer-encoding"]
                .iter()
                .any(|own| name.eq_ignore_ascii_case(own))
            {
                return Err(Error::Refused("a field that the codec writes itself"));
            }
            if !value(field) {
                return Err(Error::Refused(
                    "a field value with CR, LF, NUL or whitespace at an end",
                ));
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(field);
            out.extend_from_slice(b"\r\n");
        }
        if let Some(body) = self.body {
            out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        if let Some(body) = self.body {
            out.extend_from_slice(body);
        }
        Ok(out)
    }
}

/// A field line of a response, its name as sent and its value without the whitespace around it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    /// The name as it was sent, which is a token (RFC 9110 §5.1). [`Response::field`] matches it without
    /// regard to case.
    pub name: String,
    /// The value without the whitespace around it. Each obs-fold of a header field is read as one space, as
    /// RFC 9112 §5.2 has a user agent replace it.
    pub value: Vec<u8>,
}

/// A response (RFC 9112 §4 and §6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The three-digit status code of RFC 9112 §4, from 100 to 999.
    pub status: u16,
    /// The reason phrase, decoded lossily, which RFC 9112 §4 has a client not rely on.
    pub reason: String,
    /// The header fields, in order.
    pub fields: Vec<Field>,
    /// The content, with any chunked coding removed.
    pub body: Vec<u8>,
    /// The trailer fields of a chunked body (RFC 9112 §7.1.2), kept apart from the header fields.
    pub trailers: Vec<Field>,
}

/// Where a response ends in what a connection has received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// A whole response is the first this many bytes.
    Complete(usize),
    /// The response is the first this many bytes, as its Content-Length gives them, and not all of them have
    /// been received.
    Sized(usize),
    /// More bytes are needed. `in_message` says whether any of the response has come.
    Incomplete {
        /// Whether bytes of the response have been received.
        in_message: bool,
    },
    /// The bytes are no response that can be delimited, and the connection can carry nothing more.
    Invalid,
}

struct Head<'a> {
    minor: u8,
    status: u16,
    reason: &'a [u8],
    fields: Vec<Field>,
    length: usize,
}

fn lines(bytes: &[u8], mut at: usize) -> impl Iterator<Item = Result<(&[u8], usize)>> {
    std::iter::from_fn(move || {
        let end = at + bytes[at..].iter().position(|&b| b == b'\n')?;
        let line = &bytes[at..end];
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        at = end + 1;
        if line.contains(&b'\r') {
            return Some(Err(Error::Malformed("a bare CR in a line")));
        }
        Some(Ok((line, at)))
    })
}

fn head(bytes: &[u8]) -> Result<Option<Head<'_>>> {
    let mut found = lines(bytes, 0);
    let Some(status_line) = found.next() else {
        if bytes.len() > HEAD_MAX {
            return Err(Error::Malformed("a header section past HEAD_MAX"));
        }
        return Ok(None);
    };
    let (minor, status, reason) = status(status_line?.0)?;
    let mut fields: Vec<Field> = Vec::new();
    for line in found {
        let (line, end) = line?;
        if line.is_empty() {
            if end > HEAD_MAX {
                return Err(Error::Malformed("a header section past HEAD_MAX"));
            }
            return Ok(Some(Head {
                minor,
                status,
                reason,
                fields,
                length: end,
            }));
        }
        if matches!(line[0], b' ' | b'\t') {
            if line.contains(&0) {
                return Err(Error::Malformed("a NUL in a field line"));
            }
            let Some(last) = fields.last_mut() else {
                return Err(Error::Malformed("whitespace before the first field"));
            };
            let more = trim(line);
            if !more.is_empty() {
                last.value.push(b' ');
                last.value.extend_from_slice(more);
            }
            continue;
        }
        fields.push(field_line(line)?);
    }
    if bytes.len() > HEAD_MAX {
        return Err(Error::Malformed("a header section past HEAD_MAX"));
    }
    Ok(None)
}

fn field_line(line: &[u8]) -> Result<Field> {
    if line.contains(&0) {
        return Err(Error::Malformed("a NUL in a field line"));
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(Error::Malformed("a field line without a colon"))?;
    let name = &line[..colon];
    if !token(name) {
        return Err(Error::Malformed("a field name that is not a token"));
    }
    Ok(Field {
        name: String::from_utf8(name.to_vec()).expect("a token is ASCII"),
        value: trim(&line[colon + 1..]).to_vec(),
    })
}

fn trim(mut text: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = text {
        text = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = text {
        text = rest;
    }
    text
}

fn status(line: &[u8]) -> Result<(u8, u16, &[u8])> {
    let malformed = Error::Malformed("a status line that is not HTTP/1.x, a code and a reason");
    let rest = line.strip_prefix(b"HTTP/1.").ok_or(malformed.clone())?;
    let [
        minor @ (b'0' | b'1'),
        b' ',
        a @ b'1'..=b'9',
        b @ b'0'..=b'9',
        c @ b'0'..=b'9',
        rest @ ..,
    ] = rest
    else {
        return Err(malformed);
    };
    let code = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
    match rest {
        [] => Ok((minor - b'0', code, &[])),
        [b' ', reason @ ..] => Ok((minor - b'0', code, reason)),
        _ => Err(malformed),
    }
}

fn named<'a>(fields: &'a [Field], name: &str) -> impl Iterator<Item = &'a [u8]> {
    fields
        .iter()
        .filter({
            let name = name.to_owned();
            move |field| field.name.eq_ignore_ascii_case(&name)
        })
        .map(|field| field.value.as_slice())
}

fn list<'a>(values: impl Iterator<Item = &'a [u8]>) -> Vec<&'a [u8]> {
    values
        .flat_map(|value| value.split(|&b| b == b','))
        .map(trim)
        .filter(|item| !item.is_empty())
        .collect()
}

enum Body {
    None,
    Length(usize),
    Chunked,
}

fn body(head: &Head<'_>) -> Result<Body> {
    let coded = named(&head.fields, "transfer-encoding").next().is_some();
    if coded && head.minor == 0 {
        return Err(Error::Malformed("an HTTP/1.0 response with Transfer-Encoding"));
    }
    if head.status < 200 || head.status == 204 || head.status == 304 {
        return Ok(Body::None);
    }
    let sized = named(&head.fields, "content-length").next().is_some();
    if coded && sized {
        return Err(Error::Malformed(
            "a response with both Transfer-Encoding and Content-Length",
        ));
    }
    if coded {
        return match list(named(&head.fields, "transfer-encoding")).as_slice() {
            [only] if only.eq_ignore_ascii_case(b"chunked") => Ok(Body::Chunked),
            [.., last] if last.eq_ignore_ascii_case(b"chunked") => {
                Err(Error::Malformed("a Transfer-Encoding other than chunked alone"))
            }
            _ => Err(Error::Malformed("a response whose length only its close gives")),
        };
    }
    let lengths = list(named(&head.fields, "content-length"));
    let Some(first) = lengths.first() else {
        if sized {
            return Err(Error::Malformed("an empty Content-Length"));
        }
        return Err(Error::Malformed("a response whose length only its close gives"));
    };
    if lengths.iter().any(|length| length != first) {
        return Err(Error::Malformed("Content-Length values that differ"));
    }
    if !first.iter().all(u8::is_ascii_digit) {
        return Err(Error::Malformed("a Content-Length that is not digits"));
    }
    let length = std::str::from_utf8(first)
        .ok()
        .and_then(|digits| digits.parse().ok())
        .ok_or(Error::Malformed("a Content-Length past what can be held"))?;
    Ok(Body::Length(length))
}

fn chunked(bytes: &[u8], mut data: Option<&mut Vec<u8>>) -> Result<Option<(usize, Vec<Field>)>> {
    let mut at = 0;
    loop {
        let Some(found) = lines(bytes, at).next() else {
            return Ok(None);
        };
        let (line, after) = found?;
        at = after;
        let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        if digits == 0 || !matches!(trim(&line[digits..]).first(), None | Some(b';')) {
            return Err(Error::Malformed("a chunk size that is not hexadecimal"));
        }
        let size = usize::from_str_radix(
            std::str::from_utf8(&line[..digits]).expect("hex digits are ASCII"),
            16,
        )
        .map_err(|_| Error::Malformed("a chunk size past what can be held"))?;
        if size == 0 {
            break;
        }
        let Some(next) = at.checked_add(size) else {
            return Err(Error::Malformed("a chunk size past what can be held"));
        };
        let Some(chunk) = bytes.get(at..next) else {
            return Ok(None);
        };
        if let Some(data) = data.as_mut() {
            data.extend_from_slice(chunk);
        }
        at = next;
        match &bytes[at.min(bytes.len())..] {
            [b'\r', b'\n', ..] => at += 2,
            [b'\n', ..] => at += 1,
            [] | [b'\r'] => return Ok(None),
            _ => return Err(Error::Malformed("a chunk not followed by its line end")),
        }
    }
    let mut trailers = Vec::new();
    for found in lines(bytes, at) {
        let (line, end) = found?;
        if line.is_empty() {
            return Ok(Some((end, trailers)));
        }
        trailers.push(field_line(line)?);
    }
    Ok(None)
}

/// Where the first response in `received` ends, by the rules of RFC 9112 §6.3 in their order.
pub fn frame(received: &[u8]) -> Frame {
    let incomplete = Frame::Incomplete {
        in_message: !received.is_empty(),
    };
    let head = match head(received) {
        Ok(Some(head)) => head,
        Ok(None) => return incomplete,
        Err(_) => return Frame::Invalid,
    };
    match body(&head) {
        Ok(Body::None) => Frame::Complete(head.length),
        Ok(Body::Length(length)) => match head.length.checked_add(length) {
            Some(end) if end <= received.len() => Frame::Complete(end),
            Some(end) => Frame::Sized(end),
            None => Frame::Invalid,
        },
        Ok(Body::Chunked) => match chunked(&received[head.length..], None) {
            Ok(Some((length, _))) => Frame::Complete(head.length + length),
            Ok(None) => incomplete,
            Err(_) => Frame::Invalid,
        },
        Err(_) => Frame::Invalid,
    }
}

impl Response {
    /// The response that `message` holds whole, as [`frame`] delimits it. Bytes past its end are refused.
    pub fn decode(message: &[u8]) -> Result<Response> {
        let head = head(message)?.ok_or(Error::Malformed("a header section without its end"))?;
        let rest = &message[head.length..];
        let (body, trailers) = match body(&head)? {
            Body::None => (Vec::new(), Vec::new()),
            Body::Length(length) => {
                if rest.len() != length {
                    return Err(Error::Malformed(
                        "content that is not as long as its Content-Length",
                    ));
                }
                (rest.to_vec(), Vec::new())
            }
            Body::Chunked => {
                let mut data = Vec::new();
                let (length, trailers) = chunked(rest, Some(&mut data))?
                    .ok_or(Error::Malformed("a chunked body without its end"))?;
                if length != rest.len() {
                    return Err(Error::Malformed("bytes after a chunked body"));
                }
                (data, trailers)
            }
        };
        if matches!(head.status, 100..=199 | 204 | 304) && !rest.is_empty() {
            return Err(Error::Malformed("bytes after a response that has no content"));
        }
        Ok(Response {
            status: head.status,
            reason: String::from_utf8_lossy(head.reason).into_owned(),
            fields: head.fields,
            body,
            trailers,
        })
    }

    /// The value of the first header field named `name`, without regard to case.
    pub fn field(&self, name: &str) -> Option<&[u8]> {
        named(&self.fields, name).next()
    }

    /// The values of every header field named `name`, in order.
    pub fn fields_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        named(&self.fields, name)
    }

    /// The elements of every header field named `name`, without regard to case, in order, as RFC 9110 §5.6.1
    /// lists them. A value is split at every comma, even one within a quoted string. Each element is without
    /// the whitespace around it, and an empty element is left out.
    pub fn list(&self, name: &str) -> Vec<&[u8]> {
        list(named(&self.fields, name))
    }
}
