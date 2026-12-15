// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The drivers on a loop of `truenas_ldap`'s client: [`Locator`] runs a [`Search`](crate::locate::Search)
//! through DNS and the LDAP ping, and [`Directory`] reads accounts, groups and trusts. Each takes a callback
//! that the loop runs once its work ends.

mod directory;
mod locator;

pub use directory::Directory;
pub use locator::Locator;
