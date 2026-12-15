// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The driver on a loop of `truenas_ldap`'s client: [`Ipa`] runs a [`Domain`](crate::Domain)'s requests over
//! a connection on the loop, and each request takes a callback that the loop runs once it ends.

mod ipa;

pub use ipa::Ipa;
