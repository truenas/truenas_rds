// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The Netlogon Remote Protocol's secure channel to a domain controller (MS-NRPC), and the check of a PAC's
//! KDC signature that runs over it (MS-APDS 3.2.5.5).
//!
//! [`schannel`] holds the keys of a channel under AES and the signature token with which Netlogon seals each
//! message as its own security provider. [`ndr`] writes and reads the NDR of C706 §14, [`pdu`] the
//! connection-oriented PDUs of C706 §12.6 and MS-RPCE 2.2.2, and [`nrpc`] the stubs of the calls that the
//! channel and the PAC check make. [`epm`] asks the endpoint mapper for Netlogon's port.
//!
//! With the `client` feature, on by default, [`client::Channel`] opens the channel to a DC on a loop of
//! `truenas_rds_common` and makes the PAC check over it.
#![forbid(unsafe_code)]

#[cfg(feature = "client")]
pub mod client;
pub mod epm;
pub mod ndr;
pub mod nrpc;
pub mod pdu;
pub mod schannel;
