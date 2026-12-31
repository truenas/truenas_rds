// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt::Display;

use serde::{Deserialize, Serialize};
use truenas_ds_cache::{Pass, Report};
use truenas_jsonrpc::{Call, ErrorObject, Frame, Id, Incoming, Reason, Request, Response, frame, parse};
use truenas_ros::net::server::{self, Framing};

use crate::answer::Answer;

const FAILED: i64 = -32000;
const STOPPING: i64 = -32001;

pub fn failed(why: impl Display) -> ErrorObject {
    ErrorObject::new(FAILED, "What was asked for failed").with_reason(why.to_string())
}

pub fn stopping() -> ErrorObject {
    ErrorObject::new(STOPPING, "The daemon is stopping")
}

pub fn invalid(why: impl Display) -> ErrorObject {
    ErrorObject::invalid_params().with_reason(why.to_string())
}

pub fn framing(buffered: &[u8]) -> Framing {
    let whole = |body_len| Framing::Complete {
        header_len: 0,
        body_len,
    };
    match frame(buffered) {
        Frame::Complete(length) => whole(length),
        Frame::Incomplete if buffered.is_empty() => Framing::More,
        Frame::Incomplete if first(buffered).is_some() => Framing::MoreInMessage,
        Frame::Incomplete | Frame::Invalid => whole(buffered.len()),
    }
}

fn first(bytes: &[u8]) -> Option<u8> {
    bytes
        .iter()
        .copied()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
}

fn line(response: &Response) -> Vec<u8> {
    let mut bytes = response.to_bytes();
    bytes.push(b'\n');
    bytes
}

#[derive(Debug)]
pub struct Unheard {
    pub response: server::Response,
    pub why: Option<Reason>,
}

pub fn hear(message: &[u8]) -> Result<Request<'_>, Unheard> {
    let Some(first) = first(message) else {
        return Err(Unheard {
            response: server::Response::Reply(Vec::new()),
            why: None,
        });
    };
    let (id, error, why) = match parse(message) {
        Incoming::Single(Call::Valid(call)) => return Ok(call),
        Incoming::Single(Call::Invalid { id, error, reason }) => (id, error, reason),
        Incoming::Batch(_) => (
            Id::Null,
            ErrorObject::invalid_request(),
            Reason::Borrowed("a batch is not taken"),
        ),
        Incoming::Invalid { error, reason } => (Id::Null, error, reason),
    };
    let reply = line(&Response::error(id, error.with_reason(&*why)));
    let response = match first {
        b'{' | b'[' => server::Response::Reply(reply),
        _ => server::Response::ReplyClose(reply),
    };
    Err(Unheard {
        response,
        why: Some(why),
    })
}

#[derive(Debug)]
pub struct Reply(Option<(Id, Answer)>);

impl Reply {
    pub fn to(call: &Request<'_>, answer: Answer) -> Reply {
        match call.id() {
            Some(id) => Reply(Some((id.clone(), answer))),
            None => {
                answer.put(Vec::new());
                Reply(None)
            }
        }
    }

    pub fn give<T: Serialize>(self, outcome: Result<T, ErrorObject>) {
        let Some((id, answer)) = self.0 else { return };
        answer.put(line(&match outcome {
            Ok(result) => Response::success(id.clone(), &result)
                .unwrap_or_else(|_| Response::error(id, ErrorObject::internal_error())),
            Err(error) => Response::error(id, error),
        }));
    }
}

pub fn params<T: for<'a> Deserialize<'a>>(call: &Request<'_>) -> Result<T, ErrorObject> {
    match call.params() {
        Some(params) if params.is_named() => params.deserialize().map_err(invalid),
        Some(_) => Err(invalid("the parameters go by name")),
        None => Err(invalid("the method takes parameters")),
    }
}

pub fn nothing(call: &Request<'_>) -> Result<(), ErrorObject> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Nothing {}

    match call.params() {
        Some(params) => params.deserialize().map(|Nothing {}| ()).map_err(invalid),
        None => Ok(()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetLevel {
    pub level: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Kept {
    pub domains: Vec<KeptDomain>,
    pub trusts_passed_over: Vec<String>,
    pub derived: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KeptDomain {
    pub name: String,
    pub users: usize,
    pub groups: usize,
    pub pass: &'static str,
    pub changed: usize,
    pub passed_over: usize,
}

impl From<&Report> for Kept {
    fn from(report: &Report) -> Kept {
        Kept {
            domains: report
                .domains
                .iter()
                .map(|built| KeptDomain {
                    name: built.domain.clone(),
                    users: built.users,
                    groups: built.groups,
                    pass: match built.pass {
                        Pass::Whole => "whole",
                        Pass::Changes => "changes",
                        Pass::ChangesAndPresence => "changes_and_presence",
                    },
                    changed: built.changed,
                    passed_over: built.passed_over.len(),
                })
                .collect(),
            trusts_passed_over: report.passed_over.clone(),
            derived: report.derived,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub version: &'static str,
    pub config: String,
    pub log_level: &'static str,
    pub connections: Connections,
    pub cache: CacheStatus,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Connections {
    pub request: usize,
    pub control: usize,
}

#[derive(Debug, Serialize)]
pub struct CacheStatus {
    pub path: String,
    pub serving: bool,
    pub under_way: Option<&'static str>,
    pub waiting: usize,
    pub next_in: Option<u64>,
    pub last: Option<Last>,
    pub kept: Option<Kept>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Last {
    pub run: &'static str,
    pub ended: u64,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use truenas_ds_cache::{Built, PassedOver};

    use super::*;
    use crate::answer::awaited;

    fn unheard(message: &str) -> (Vec<u8>, bool, Option<String>) {
        let Unheard { response, why } = hear(message.as_bytes()).unwrap_err();
        let why = why.map(Reason::into_owned);
        match response {
            server::Response::Reply(reply) => (reply, false, why),
            server::Response::ReplyClose(reply) => (reply, true, why),
            other => panic!("{message} was heard as {other:?}"),
        }
    }

    fn refused(message: &str) -> (Value, bool) {
        let (reply, close, why) = unheard(message);
        assert_eq!(reply.last(), Some(&b'\n'));
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["error"]["data"], json!(why.unwrap()));
        (reply, close)
    }

    fn call(message: &str) -> Request<'_> {
        hear(message.as_bytes()).unwrap()
    }

    fn told<T: Serialize>(message: &str, outcome: Result<T, ErrorObject>) -> Vec<u8> {
        let (answer, pending) = awaited();
        Reply::to(&call(message), answer).give(outcome);
        pending.given().unwrap()
    }

    /// JSON-RPC 2.0 §4: a request is an object, so its end is where its braces close. What cannot begin one
    /// is taken as a message of its own, so that it is answered, and so is the whitespace between two.
    #[test]
    fn where_a_message_ends() {
        let complete = |body_len| Framing::Complete {
            header_len: 0,
            body_len,
        };
        assert_eq!(framing(b"{\"a\":1}\n{\"b\""), complete(7));
        assert_eq!(framing(b"\n{\"a\":\"}\"}"), complete(10));
        assert_eq!(framing(b""), Framing::More);
        assert_eq!(framing(b"\n"), complete(1));
        assert_eq!(framing(b" \r\n\t"), complete(4));
        assert_eq!(framing(b"\n{\"a\":"), Framing::MoreInMessage);
        assert_eq!(framing(b"{\"a\":"), Framing::MoreInMessage);
        assert_eq!(framing(b"GET / HTTP/1.1\r\n"), complete(16));
    }

    /// JSON-RPC 2.0 §5 answers a request. Whitespace is none, so it is given no bytes and its connection
    /// goes on.
    #[test]
    fn whitespace_between_messages_is_not_answered() {
        for between in ["\n", " \r\n\t"] {
            assert_eq!(unheard(between), (Vec::new(), false, None), "{between:?}");
        }
    }

    /// JSON-RPC 2.0 §5.1 gives the codes and messages, and §5 has a request whose id cannot be read answered
    /// against null.
    #[test]
    fn what_is_not_heard() {
        let error = |message: &str| {
            let (reply, close) = refused(message);
            assert_eq!(reply["jsonrpc"], "2.0");
            (
                reply["error"]["code"].as_i64().unwrap(),
                reply["error"]["message"].as_str().unwrap().to_owned(),
                reply["id"].clone(),
                close,
            )
        };
        let parse_error = (-32700, "Parse error".to_owned(), Value::Null, false);
        assert_eq!(error("{\"jsonrpc\": \"2.0\", \"method\"}"), parse_error);
        let invalid = |id, close| (-32600, "Invalid Request".to_owned(), id, close);
        assert_eq!(
            error("{\"jsonrpc\":\"1.0\",\"method\":\"m\",\"id\":7}"),
            invalid(json!(7), false)
        );
        assert_eq!(
            error("{\"jsonrpc\":\"2.0\",\"method\":1,\"id\":\"a\"}"),
            invalid(json!("a"), false)
        );
        assert_eq!(
            error("[{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"id\":1}]"),
            invalid(Value::Null, false)
        );
        assert_eq!(error("17"), invalid(Value::Null, true));
        assert_eq!(
            error("GET / HTTP/1.1\r\n"),
            (-32700, "Parse error".to_owned(), Value::Null, true)
        );
    }

    /// JSON-RPC 2.0 §5: a response has the request's id, and its result or its error.
    #[test]
    fn what_a_call_is_told() {
        assert_eq!(
            told(
                "{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"id\":\"x\"}",
                Ok(vec![1, 2])
            ),
            b"{\"jsonrpc\":\"2.0\",\"result\":[1,2],\"id\":\"x\"}\n"
        );
        assert_eq!(
            told::<()>("{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"id\":3}", Err(stopping())),
            b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"The daemon is stopping\"},\
              \"id\":3}\n"
        );
    }

    /// JSON-RPC 2.0 §4.1: a notification is not answered, so its connection does not wait for what it asked.
    #[test]
    fn a_notification_is_given_no_bytes() {
        let (answer, pending) = awaited();
        let reply = Reply::to(&call("{\"jsonrpc\":\"2.0\",\"method\":\"m\"}"), answer);
        assert_eq!(pending.given(), Some(Vec::new()));
        reply.give(Ok(1));
        assert_eq!(pending.given(), None);
    }

    #[test]
    fn the_parameters_of_the_methods() {
        fn request(params: &str) -> String {
            format!("{{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"params\":{params},\"id\":1}}")
        }
        let bare = "{\"jsonrpc\":\"2.0\",\"method\":\"m\",\"id\":1}";
        let level = |message: &str| params::<SetLevel>(&call(message)).map(|asked| asked.level);
        assert_eq!(level(&request("{\"level\":\"debug\"}")).unwrap(), "debug");
        let refused = [
            "{}",
            "[]",
            "[\"debug\"]",
            "{\"level\":7}",
            "{\"level\":\"info\",\"for\":60}",
        ];
        for text in refused {
            assert_eq!(level(&request(text)).unwrap_err().code(), -32602, "{text}");
        }
        assert_eq!(level(bare).unwrap_err().code(), -32602);
        let nothing = |message: &str| nothing(&call(message)).is_ok();
        assert!(nothing(bare) && nothing(&request("{}")) && nothing(&request("[]")));
        assert!(!nothing(&request("{\"now\":true}")) && !nothing(&request("[1]")));
    }

    #[test]
    fn what_a_run_kept() {
        let report = Report {
            domains: vec![Built {
                domain: "ad.example".into(),
                users: 3,
                groups: 2,
                pass: Pass::ChangesAndPresence,
                changed: 1,
                passed_over: vec![PassedOver {
                    entry: "AD\\bob".into(),
                    reason: "its uid is another's".into(),
                }],
            }],
            passed_over: vec!["BROOK".into()],
            derived: true,
        };
        assert_eq!(
            serde_json::to_value(Kept::from(&report)).unwrap(),
            json!({
                "domains": [{
                    "name": "ad.example",
                    "users": 3,
                    "groups": 2,
                    "pass": "changes_and_presence",
                    "changed": 1,
                    "passed_over": 1,
                }],
                "trusts_passed_over": ["BROOK"],
                "derived": true,
            })
        );
    }
}
