// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The drivers on a loop of `truenas_rds_common`: [`Locator`] runs a [`Search`](crate::locate::Search)
//! through DNS and the LDAP ping, and [`Directory`] reads accounts, groups and trusts and joins a computer,
//! changes its account and leaves. [`MachinePassword`] is a computer's password. Each driver takes a callback
//! that the loop runs once its work ends.

mod directory;
mod join;
mod locator;

pub use directory::Directory;
pub use join::MachinePassword;
pub use locator::Locator;
