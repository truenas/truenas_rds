// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use truenas_dsd_client::wire::{self, Head, LENGTH, Outcome, Refusal, Reply, Request, VERSION};
use truenas_ros::net::server::{Framing, Response};

pub fn framing(buffered: &[u8]) -> Framing {
    match wire::length(buffered) {
        Some(body_len) => Framing::Complete {
            header_len: LENGTH,
            body_len,
        },
        None if buffered.is_empty() => Framing::More,
        None => Framing::MoreInMessage,
    }
}

pub fn hear(message: &[u8]) -> Result<Request<'_>, Response> {
    let Some(Head { version, id }) = wire::head(message) else {
        return Err(Response::Close);
    };
    let (refusal, reason) = match version {
        VERSION => match wire::decode(message) {
            Ok(request) => return Ok(request),
            Err(err) => (Refusal::BadRequest, err.to_string()),
        },
        _ => (
            Refusal::BadVersion,
            format!("the daemon speaks version {VERSION} of the protocol"),
        ),
    };
    Err(Response::Reply(refused(id, refusal, &reason)))
}

pub fn refused(id: u32, refusal: Refusal, reason: &str) -> Vec<u8> {
    let mut reply = Vec::new();
    wire::encode(&Reply::to(id, Outcome::Refused(refusal, reason)), &mut reply)
        .expect("a reason of less than 4 GiB");
    reply
}

#[cfg(test)]
mod tests {
    use truenas_dsd_client::wire::{Call, Key, REQUEST_MAX};

    use super::*;

    fn message(words: &[u32], text: &[u8]) -> Vec<u8> {
        let words = words.iter().flat_map(|word| word.to_be_bytes());
        words.chain(text.iter().copied()).collect()
    }

    fn reply(message: &[u8]) -> Vec<u8> {
        match hear(message) {
            Err(Response::Reply(reply)) => reply,
            other => panic!("{other:?}"),
        }
    }

    /// The head of `truenas_dsd.x`: a message comes behind its length, which does not count itself.
    #[test]
    fn where_a_message_ends() {
        let complete = |body_len| Framing::Complete {
            header_len: 4,
            body_len,
        };
        assert_eq!(framing(b""), Framing::More);
        assert_eq!(framing(&[0, 0, 0]), Framing::MoreInMessage);
        assert_eq!(framing(&[0, 0, 0, 12]), complete(12));
        assert_eq!(framing(&[0, 1, 0, 0, 7, 7]), complete(REQUEST_MAX));
        assert_eq!(framing(&[0xff; 9]), complete(u32::MAX as usize));
        assert_eq!(framing(&[0; 4]), complete(0));
    }

    /// `dsd_request` of `truenas_dsd.x`.
    #[test]
    fn a_request() {
        // vers, id, DSD_USER, DSD_BY_NAME, the name behind its length
        let asked = message(&[1, 7, 2, 1, 3], b"ann\0");
        let head = Head { version: 1, id: 7 };
        let call = Call::User(Key::Name("ann"));
        assert_eq!(hear(&asked).unwrap(), Request { head, call });
    }

    /// The head and `dsd_reply` of `truenas_dsd.x`: a message that is too short for vers and id is not
    /// answered, and any other is refused under its id.
    #[test]
    fn what_is_not_a_request() {
        for short in [&[][..], &[0, 0, 0, 1], &[0, 0, 0, 1, 0, 0, 0]] {
            assert!(matches!(hear(short), Err(Response::Close)), "{short:?}");
        }
        // vers, id, DSD_BAD_VERSION, the reason behind its length
        let text = b"the daemon speaks version 1 of the protocol\0";
        let expected = message(&[60, 1, 9, 1, 43], text);
        assert_eq!(reply(&message(&[2, 9], b"anything")), expected);
        assert_eq!(reply(&message(&[0, 9], b"")), expected);
        // vers, id, DSD_BAD_REQUEST
        let refused = message(&[1, 9, 2], b"");
        let requests = [
            message(&[1, 9], b""),
            message(&[1, 9, 6], b""),
            message(&[1, 9, 1], b"more"),
            message(&[1, 9, 2, 2], b""),
            message(&[1, 9, 2, 1, 1], b"a\0\0\x01"),
            message(&[1, 9, 2, 1, 1], b"\0\0\0\0"),
            message(&[1, 9, 2, 1, 1], b"\xff\0\0\0"),
        ];
        for request in requests {
            assert_eq!(reply(&request)[LENGTH..][..refused.len()], refused, "{request:?}");
        }
    }
}
