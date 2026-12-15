// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

/// The answer to an account check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// Whether the account may be used, and why not.
    pub status: PamStatus,
    /// The domain the responder found the user in, where it names one.
    pub domain: Option<String>,
}

/// A PAM result, by the number Linux-PAM gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PamStatus {
    /// `PAM_SUCCESS`, 0: the account may be used.
    Success,
    /// `PAM_SYSTEM_ERR`, 4: sssd failed to decide.
    SystemError,
    /// `PAM_PERM_DENIED`, 6: the account is denied access.
    PermissionDenied,
    /// `PAM_AUTHINFO_UNAVAIL`, 9: what decides could not be reached.
    Unavailable,
    /// `PAM_USER_UNKNOWN`, 10: there is no such account.
    UnknownUser,
    /// `PAM_NEW_AUTHTOK_REQD`, 12: the password has expired.
    PasswordExpired,
    /// `PAM_ACCT_EXPIRED`, 13: the account has expired.
    AccountExpired,
    /// Any other result.
    Other(i32),
}

impl PamStatus {
    pub(crate) fn from_code(code: i32) -> PamStatus {
        match code {
            0 => PamStatus::Success,
            4 => PamStatus::SystemError,
            6 => PamStatus::PermissionDenied,
            9 => PamStatus::Unavailable,
            10 => PamStatus::UnknownUser,
            12 => PamStatus::PasswordExpired,
            13 => PamStatus::AccountExpired,
            other => PamStatus::Other(other),
        }
    }

    /// The result's number.
    pub fn code(self) -> i32 {
        match self {
            PamStatus::Success => 0,
            PamStatus::SystemError => 4,
            PamStatus::PermissionDenied => 6,
            PamStatus::Unavailable => 9,
            PamStatus::UnknownUser => 10,
            PamStatus::PasswordExpired => 12,
            PamStatus::AccountExpired => 13,
            PamStatus::Other(code) => code,
        }
    }
}
