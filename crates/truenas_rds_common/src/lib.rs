// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Infrastructure that the crates of the workspace share.
//!
//! [`sid`] is the security identifier of [MS-DTYP] 2.4.2, [`base64`] is the base64 of RFC 4648 §4, and
//! [`http`] writes HTTP/1.1 requests and reads their responses without I/O. [`cancel`] keeps a thread's
//! cancellation out of the Rust code of a library that C calls. Under the default `event_loop` feature,
//! [`event_loop`] is the loop of `truenas_ros`'s io_uring client that the clients of the workspace run on.

pub mod base64;
pub mod cancel;
#[cfg(feature = "event_loop")]
pub mod event_loop;
pub mod http;
pub mod sid;
