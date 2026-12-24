// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! RFC 9112, clause by clause.

use truenas_rds_common::http::{Error, Field, Frame, HEAD_MAX, Request, Response, frame};

fn field(name: &str, value: &str) -> Field {
    Field {
        name: name.into(),
        value: value.as_bytes().to_vec(),
    }
}

fn response(text: &[u8]) -> Response {
    assert_eq!(
        frame(text),
        Frame::Complete(text.len()),
        "{}",
        String::from_utf8_lossy(text)
    );
    Response::decode(text).unwrap_or_else(|err| panic!("{err}: {}", String::from_utf8_lossy(text)))
}

/// §3, §3.2 and §6.3: the request line in origin-form, Host first, the caller's fields in order, and a
/// Content-Length for content, which a request without content leaves out.
#[test]
fn rfc9112_3_a_request() {
    let post = Request {
        method: "POST",
        target: "/ipa/json",
        host: "ipa.example.com",
        fields: vec![
            ("Referer", b"https://ipa.example.com/ipa"),
            ("Content-Type", b"application/json"),
        ],
        body: Some(b"{}"),
    };
    assert_eq!(
        post.encode().unwrap(),
        b"POST /ipa/json HTTP/1.1\r\nHost: ipa.example.com\r\nReferer: https://ipa.example.com/ipa\r\n\
          Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
    );
    let get = Request {
        method: "GET",
        target: "/ipa/config/ca.crt?a=b",
        host: "[2001:db8::1]:8443",
        fields: Vec::new(),
        body: None,
    };
    assert_eq!(
        get.encode().unwrap(),
        b"GET /ipa/config/ca.crt?a=b HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n"
    );
    let empty = Request {
        body: Some(b""),
        ..get.clone()
    };
    assert!(empty.encode().unwrap().ends_with(b"Content-Length: 0\r\n\r\n"));
}

/// §3, §5.1 and §11.1: what would split the message or be read otherwise is refused.
#[test]
fn rfc9112_11_1_what_a_request_refuses() {
    let base = Request {
        method: "GET",
        target: "/",
        host: "ipa.example.com",
        fields: Vec::new(),
        body: None,
    };
    let with = |name: &'static str, value: &'static [u8]| Request {
        fields: vec![(name, value)],
        ..base.clone()
    };
    for refused in [
        Request {
            method: "GE T",
            ..base.clone()
        },
        Request {
            method: "",
            ..base.clone()
        },
        Request {
            target: "ipa/json",
            ..base.clone()
        },
        Request {
            target: "/a b",
            ..base.clone()
        },
        Request {
            target: "/a\r\nX: y",
            ..base.clone()
        },
        Request {
            host: "",
            ..base.clone()
        },
        Request {
            host: "ipa.example.com\r\nX: y",
            ..base.clone()
        },
        with("Bad Name", b"x"),
        with("X-A", b"one\r\nX-B: two"),
        with("X-A", b"one\ntwo"),
        with("X-A", b"a\0b"),
        with("X-A", b" padded"),
        with("X-A", b"padded\t"),
        with("content-length", b"5"),
        with("Transfer-Encoding", b"chunked"),
        with("HOST", b"other.example.com"),
    ] {
        assert!(matches!(refused.encode(), Err(Error::Refused(_))), "{refused:?}");
    }
}

/// §4: the status line, whose reason may be empty after its space, which a server must send but a lenient
/// reader goes without.
#[test]
fn rfc9112_4_the_status_line() {
    let ok = response(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert_eq!((ok.status, ok.reason.as_str()), (200, "OK"));
    let old = response(b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n");
    assert_eq!((old.status, old.reason.as_str()), (404, "Not Found"));
    assert_eq!(response(b"HTTP/1.1 204 \r\n\r\n").reason, "");
    assert_eq!(response(b"HTTP/1.1 204\r\n\r\n").status, 204);
    for refused in [
        &b"HTTP/2 200 OK\r\n\r\n"[..],
        b"HTTP/1.2 200 OK\r\n\r\n",
        b"http/1.1 200 OK\r\n\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 2000 OK\r\n\r\n",
        b"HTTP/1.1 099 Low\r\n\r\n",
        b"HTTP/1.1  200 OK\r\n\r\n",
    ] {
        assert_eq!(
            frame(refused),
            Frame::Invalid,
            "{}",
            String::from_utf8_lossy(refused)
        );
        assert!(Response::decode(refused).is_err());
    }
}

/// §5, §5.1 and §5.2: a field's name, its value without the whitespace around it, and an obs-fold, which a
/// user agent replaces with a space. Whitespace between a name and its colon is refused.
#[test]
fn rfc9112_5_the_fields() {
    let found = response(
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate:  Negotiate  \r\n\
          www-authenticate: Basic realm=\"x\"\r\n\
          X-Folded: one\r\n  two\r\n\tthree\r\nContent-Length: 0\r\n\r\n",
    );
    assert_eq!(
        found.fields,
        [
            field("WWW-Authenticate", "Negotiate"),
            field("www-authenticate", "Basic realm=\"x\""),
            field("X-Folded", "one two three"),
            field("Content-Length", "0"),
        ]
    );
    assert_eq!(found.field("WWW-AUTHENTICATE"), Some(&b"Negotiate"[..]));
    assert_eq!(
        found.fields_named("www-authenticate").collect::<Vec<_>>(),
        [&b"Negotiate"[..], &b"Basic realm=\"x\""[..]]
    );
    assert_eq!(found.field("Location"), None);
    assert_eq!(
        frame(b"HTTP/1.1 200 OK\r\nX-A : b\r\nContent-Length: 0\r\n\r\n"),
        Frame::Invalid
    );
    assert_eq!(
        frame(b"HTTP/1.1 200 OK\r\nno colon\r\nContent-Length: 0\r\n\r\n"),
        Frame::Invalid
    );
}

/// §2.2: a line may end with a bare LF, a bare CR elsewhere is refused, in the status line, a field line or a
/// chunk line, and so is whitespace between the status line and the first field.
#[test]
fn rfc9112_2_2_the_lines() {
    let found = response(b"HTTP/1.1 200 OK\nContent-Length: 2\n\nhi");
    assert_eq!(found.body, b"hi");
    for refused in [
        &b"HTTP/1.1 200 OK\r\nX-A: a\rb\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 200 O\rK\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;a=\rb\r\nabc\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0;\r\r\n\r\n",
    ] {
        assert_eq!(
            frame(refused),
            Frame::Invalid,
            "{}",
            String::from_utf8_lossy(refused)
        );
        assert!(Response::decode(refused).is_err());
    }
    assert_eq!(
        frame(b"HTTP/1.1 200 OK\r\n X-A: a\r\nContent-Length: 0\r\n\r\n"),
        Frame::Invalid
    );
}

/// RFC 9110 §5.5: a NUL in a field value is refused, in a header field, in the obs-fold that continues one
/// and in a trailer field.
#[test]
fn rfc9110_5_5_a_nul_in_a_field_value() {
    for refused in [
        &b"HTTP/1.1 200 OK\r\nX-A: a\0b\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nX-A: a\r\n b\0\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: a\0b\r\n\r\n",
    ] {
        assert_eq!(
            frame(refused),
            Frame::Invalid,
            "{}",
            String::from_utf8_lossy(refused)
        );
        assert!(Response::decode(refused).is_err());
    }
}

/// §6.1: an HTTP/1.0 response that carries Transfer-Encoding has faulty framing, whatever its status and even
/// with a Content-Length, while the same chunked body in HTTP/1.1 is read.
#[test]
fn rfc9112_6_1_transfer_encoding_in_http_1_0() {
    let chunked = response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n");
    assert_eq!(chunked.body, b"ab");
    for refused in [
        &b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n"[..],
        b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.0 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n",
    ] {
        assert_eq!(
            frame(refused),
            Frame::Invalid,
            "{}",
            String::from_utf8_lossy(refused)
        );
        assert!(Response::decode(refused).is_err());
    }
}

/// §6.3 rules 1, 5 and 6: a 1xx, 204 or 304 response ends with its header section whatever its fields say, a
/// Content-Length that lists one value more than once is that value, and a response's length is known once
/// its header section has come.
#[test]
fn rfc9112_6_3_lengths() {
    let head = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n";
    let mut two = head.to_vec();
    two.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
    assert_eq!(frame(&two), Frame::Complete(head.len()));
    assert_eq!(response(b"HTTP/1.1 100 Continue\r\n\r\n").status, 100);
    let listed = response(b"HTTP/1.1 200 OK\r\nContent-Length: 3, 3\r\nContent-Length: 3\r\n\r\nabc");
    assert_eq!(listed.body, b"abc");
    let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc";
    assert_eq!(frame(partial), Frame::Sized(43));
    assert_eq!(
        frame(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n"),
        Frame::Sized(43)
    );
    assert!(matches!(Response::decode(partial), Err(Error::Malformed(_))));
    let more = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab";
    assert_eq!(frame(more), Frame::Complete(more.len() - 1));
    assert!(matches!(Response::decode(more), Err(Error::Malformed(_))));
    assert_eq!(frame(b""), Frame::Incomplete { in_message: false });
    assert_eq!(
        frame(b"HTTP/1.1 200 OK\r\n"),
        Frame::Incomplete { in_message: true }
    );
}

/// §6.3 rules 3, 4, 5 and 8: what would leave the length ambiguous, or known only at the close, is refused.
/// So is a transfer coding besides chunked, which §7.4 does not let a server send to a request without TE,
/// and chunked applied twice, which §6.1 forbids.
#[test]
fn rfc9112_6_3_what_is_refused() {
    for refused in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 3, 4\r\n\r\nabcd",
        b"HTTP/1.1 200 OK\r\nContent-Length: -3\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0x3\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nabc",
        b"HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n\r\nabc",
    ] {
        assert_eq!(
            frame(refused),
            Frame::Invalid,
            "{}",
            String::from_utf8_lossy(refused)
        );
    }
}

/// §7.1, §7.1.1 and §7.1.2: chunks in order, an extension that is ignored, a last chunk of more than one
/// zero, and a trailer section kept apart from the header section.
#[test]
fn rfc9112_7_1_chunked() {
    let found = response(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
          3\r\nabc\r\nA;name=\"value\"\r\n0123456789\r\n\
          2 ; x\r\nde\r\n000\r\nExpires: never\r\n\r\n",
    );
    assert_eq!(found.body, b"abc0123456789de");
    assert_eq!(found.trailers, [field("Expires", "never")]);
    let bare = response(b"HTTP/1.1 200 OK\nTransfer-Encoding: chunked\n\n2\nab\n0\n\n");
    assert_eq!(bare.body, b"ab");
    let empty = response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
    assert_eq!((empty.body, empty.trailers), (Vec::new(), Vec::new()));
    let partial = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nab";
    assert_eq!(frame(partial), Frame::Incomplete { in_message: true });
    let unended = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n";
    assert_eq!(frame(unended), Frame::Incomplete { in_message: true });
    for refused in [
        &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n"[..],
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3 x\r\nabc\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcd\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffffff\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nno colon\r\n\r\n",
    ] {
        assert_eq!(
            frame(refused),
            Frame::Invalid,
            "{}",
            String::from_utf8_lossy(refused)
        );
    }
}

/// [`HEAD_MAX`]: a header section is held to it, so a peer that never ends one is refused rather than
/// buffered, and so is one that ends past it.
#[test]
fn a_header_section_is_bounded() {
    let sized = |length: usize| {
        let mut head = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-A: ".to_vec();
        head.resize(length - 4, b'a');
        head.extend_from_slice(b"\r\n\r\n");
        head
    };
    let whole = sized(HEAD_MAX);
    assert_eq!(frame(&whole), Frame::Complete(HEAD_MAX));
    assert_eq!(
        Response::decode(&whole).unwrap().fields[1].value.len(),
        HEAD_MAX - 45
    );
    let past = sized(HEAD_MAX + 1);
    assert_eq!(frame(&past), Frame::Invalid);
    assert!(Response::decode(&past).is_err());
    let mut endless = b"HTTP/1.1 200 OK\r\n".to_vec();
    while endless.len() <= HEAD_MAX {
        endless.extend_from_slice(b"X-A: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    assert_eq!(frame(&endless), Frame::Invalid);
    let mut one_line = b"HTTP/1.1 200 OK".to_vec();
    one_line.resize(HEAD_MAX + 1, b'a');
    assert_eq!(frame(&one_line), Frame::Invalid);
    assert_eq!(
        frame(&endless[..HEAD_MAX / 2]),
        Frame::Incomplete { in_message: true }
    );
}
