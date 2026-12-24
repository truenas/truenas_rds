// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use truenas_rds_common::sid::Sid;

/// Whether the member boundary of [MS-PAC] 4.1.2.2 keeps `sid` in a PAC that enters the member whose own
/// account domain is `local`. It drops each SID of the AlwaysFilter class and each SID under `local`, and
/// keeps the rest, Enterprise Domain Controllers (S-1-5-9) and the accounts of every other domain among them.
pub fn member_keeps(sid: &Sid, local: &Sid) -> bool {
    !always_filtered(sid) && !under(sid, local)
}

fn under(sid: &Sid, local: &Sid) -> bool {
    sid.authority() == local.authority() && sid.sub_authorities().starts_with(local.sub_authorities())
}

fn always_filtered(sid: &Sid) -> bool {
    let sub = sid.sub_authorities();
    match sid.authority() {
        0..=2 => sub == [0],
        3 => matches!(sub, [0..=3]),
        5 => nt_authority(sub),
        6..=9 => true,
        _ => false,
    }
}

fn nt_authority(sub: &[u32]) -> bool {
    match sub {
        [9 | 15] => false,
        [21, domain @ ..] => domain.len() != 4,
        [first, ..] => *first < 1000,
        [] => true,
    }
}
