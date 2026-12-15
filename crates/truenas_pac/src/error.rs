// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::fmt;

/// Why bytes do not decode, and the offset at which decoding stopped, counted from the start of the bytes
/// given to the call that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    what: &'static str,
    at: usize,
}

impl Error {
    pub(crate) fn new(what: &'static str, at: usize) -> Error {
        Error { what, at }
    }

    /// What was wrong.
    pub fn what(&self) -> &'static str {
        self.what
    }

    /// The offset at which decoding stopped.
    pub fn offset(&self) -> usize {
        self.at
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.what, self.at)
    }
}

impl std::error::Error for Error {}

/// The result of a decode.
pub type Result<T> = std::result::Result<T, Error>;
