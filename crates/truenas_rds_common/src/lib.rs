// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! Infrastructure that the crates of the workspace share.
//!
//! [`sid`] is the security identifier of [MS-DTYP] 2.4.2. Under the default `event_loop` feature,
//! [`event_loop`] is the loop of `truenas_ros`'s io_uring client that the clients of the workspace run on.

#![forbid(unsafe_code)]

#[cfg(feature = "event_loop")]
pub mod event_loop;
pub mod sid;
