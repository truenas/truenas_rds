// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The module of `truenas_dsd` for glibc's Name Service Switch. It is installed as `libnss_truenas_dsd.so.2`
//! and is the service `truenas_dsd` of `nsswitch.conf`, for the `passwd`, `group` and `initgroups` databases.
//!
//! Each lookup and each page of a listing asks the daemon over a connection of its own, which is closed
//! before the function returns, and waits 10 seconds at most. The password of each entry is `*`.
//!
//! | What the daemon gives | Status | `errno` |
//! | --- | --- | --- |
//! | the entry | `NSS_STATUS_SUCCESS` | |
//! | the entry, which the caller's buffer is too small for | `NSS_STATUS_TRYAGAIN` | `ERANGE` |
//! | no entry, `DSD_AMBIGUOUS` or `DSD_UNCONFIRMED` | `NSS_STATUS_NOTFOUND` | `ENOENT` |
//! | `DSD_UNAVAILABLE`, `DSD_STOPPING` or `DSD_UNASKED` | `NSS_STATUS_TRYAGAIN` | `EAGAIN` |
//! | `DSD_BAD_VERSION`, or a reply of another version | `NSS_STATUS_UNAVAIL` | `EPROTONOSUPPORT` |
//! | `DSD_BAD_REQUEST`, or a reply that the protocol does not have | `NSS_STATUS_UNAVAIL` | `EPROTO` |
//! | `DSD_BAD_ARGUMENT` | `NSS_STATUS_UNAVAIL` | `EINVAL` |
//! | `DSD_FAILED` | `NSS_STATUS_UNAVAIL` | `EIO` |
//! | `DSD_TOO_LARGE` | `NSS_STATUS_UNAVAIL` | `EMSGSIZE` |
//! | nothing, because its socket fails | `NSS_STATUS_UNAVAIL` | that of the failure |
//! | nothing in time | `NSS_STATUS_UNAVAIL` | `ETIMEDOUT` |
//!
//! A name that is not UTF-8 has no entry. A listing belongs to the thread that asks for it, and so does the
//! group that a buffer was too small for, which the thread's next call for it takes. The module writes
//! nothing to standard output or standard error. A thread that is cancelled while it is inside the module
//! ends once its call has returned.

#[cfg(panic = "abort")]
compile_error!("the module must be built with panics that unwind");

mod ask;
mod entry;
mod fill;
mod local;
mod module;
mod state;

pub use module::{
    _nss_truenas_dsd_endgrent, _nss_truenas_dsd_endpwent, _nss_truenas_dsd_getgrent_r,
    _nss_truenas_dsd_getgrgid_r, _nss_truenas_dsd_getgrnam_r, _nss_truenas_dsd_getpwent_r,
    _nss_truenas_dsd_getpwnam_r, _nss_truenas_dsd_getpwuid_r, _nss_truenas_dsd_initgroups_dyn,
    _nss_truenas_dsd_setgrent, _nss_truenas_dsd_setpwent, truenas_dsd_nss_socket,
};
