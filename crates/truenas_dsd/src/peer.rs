// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::path::Path;

use truenas_ros::Errno;
use truenas_ros::net::server::{PeerNamespace, PeerProcess, PeerProcessMask};

use crate::socket::at;

const CAP_SYS_PTRACE: u32 = 19;

pub fn asked() -> PeerProcessMask {
    PeerProcessMask::USER_NS | PeerProcessMask::PID_NS
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Beside,
    Outside,
    Gone,
    Unread(Errno),
}

impl Standing {
    pub fn of(process: &PeerProcess, reads_others: bool) -> Standing {
        Standing::told(process.user_ns(), process.pid_ns()).taken(reads_others)
    }

    fn told(user: Result<PeerNamespace, Errno>, pid: Result<PeerNamespace, Errno>) -> Standing {
        match (user, pid) {
            (Ok(user), Ok(pid)) => match user.own && pid.own {
                true => Standing::Beside,
                false => Standing::Outside,
            },
            (Ok(namespace), Err(_)) | (Err(_), Ok(namespace)) if !namespace.own => Standing::Outside,
            (Err(Errno::ESRCH), _) | (_, Err(Errno::ESRCH)) => Standing::Gone,
            (Err(errno), _) | (_, Err(errno)) => Standing::Unread(errno),
        }
    }

    fn taken(self, reads_others: bool) -> Standing {
        match self {
            Standing::Unread(Errno::EACCES) if !reads_others => Standing::Beside,
            standing => standing,
        }
    }

    pub fn said(self) -> String {
        match self {
            Standing::Beside => String::new(),
            Standing::Outside => " from another user or PID namespace".to_owned(),
            Standing::Gone => " of a process that has exited".to_owned(),
            Standing::Unread(errno) => format!(" of a process whose namespaces are not read ({errno:?})"),
        }
    }
}

pub fn reads_others() -> Result<bool, String> {
    let status = Path::new("/proc/self/status");
    let text = fs::read_to_string(status).map_err(|err| at(status, err))?;
    may_trace(&text).ok_or_else(|| at(status, "it gives no CapEff"))
}

fn may_trace(status: &str) -> Option<bool> {
    let held = status.lines().find_map(|line| line.strip_prefix("CapEff:"))?;
    let held = u64::from_str_radix(held.trim(), 16).ok()?;
    Some(held >> CAP_SYS_PTRACE & 1 == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWN: Result<PeerNamespace, Errno> = Ok(PeerNamespace {
        inode: 0xEFFF_FFFC,
        own: true,
    });
    const OTHER: Result<PeerNamespace, Errno> = Ok(PeerNamespace {
        inode: 0xF000_0001,
        own: false,
    });
    const GONE: Result<PeerNamespace, Errno> = Err(Errno::ESRCH);
    const KEPT: Result<PeerNamespace, Errno> = Err(Errno::EACCES);
    const UNASKED: Result<PeerNamespace, Errno> = Err(Errno::ENODATA);

    #[test]
    fn a_peer_is_beside_the_daemon_only_in_both_of_its_namespaces() {
        assert_eq!(Standing::told(OWN, OWN), Standing::Beside);
        for (user, pid) in [(OWN, OTHER), (OTHER, OWN), (OTHER, OTHER)] {
            assert_eq!(Standing::told(user, pid), Standing::Outside, "{user:?} {pid:?}");
        }
    }

    #[test]
    fn a_namespace_that_is_not_read_never_reads_as_the_daemons_own() {
        for unread in [GONE, KEPT, UNASKED] {
            for (user, pid) in [(OTHER, unread), (unread, OTHER)] {
                assert_eq!(Standing::told(user, pid), Standing::Outside, "{user:?} {pid:?}");
            }
        }
        for other in [OWN, GONE, KEPT, UNASKED] {
            for (user, pid) in [(GONE, other), (other, GONE)] {
                assert_eq!(Standing::told(user, pid), Standing::Gone, "{user:?} {pid:?}");
            }
        }
        for (user, pid) in [(KEPT, KEPT), (OWN, KEPT), (KEPT, OWN), (KEPT, UNASKED)] {
            assert_eq!(
                Standing::told(user, pid),
                Standing::Unread(Errno::EACCES),
                "{user:?} {pid:?}"
            );
        }
        for (user, pid) in [
            (UNASKED, UNASKED),
            (OWN, UNASKED),
            (UNASKED, OWN),
            (UNASKED, KEPT),
        ] {
            assert_eq!(
                Standing::told(user, pid),
                Standing::Unread(Errno::ENODATA),
                "{user:?} {pid:?}"
            );
        }
    }

    #[test]
    fn a_daemon_that_may_not_read_a_peer_takes_it_as_beside_it() {
        let kept = Standing::Unread(Errno::EACCES);
        assert_eq!(kept.taken(false), Standing::Beside);
        assert_eq!(kept.taken(true), kept);
        let unasked = Standing::Unread(Errno::ENODATA);
        for standing in [Standing::Beside, Standing::Outside, Standing::Gone, unasked] {
            for reads_others in [false, true] {
                assert_eq!(standing.taken(reads_others), standing);
            }
        }
    }

    #[test]
    fn how_a_stranger_is_named_in_the_log() {
        let said = [
            Standing::Beside,
            Standing::Outside,
            Standing::Gone,
            Standing::Unread(Errno::EACCES),
        ]
        .map(Standing::said);
        let expected = [
            "",
            " from another user or PID namespace",
            " of a process that has exited",
            " of a process whose namespaces are not read (EACCES)",
        ];
        assert_eq!(said, expected);
    }

    /// `CAP_SYS_PTRACE` is capability 19 of `linux/capability.h`, and `proc_pid_status(5)` gives the
    /// effective set in hexadecimal behind `CapEff:`.
    #[test]
    fn whether_the_kernel_lets_the_daemon_read_other_users_processes() {
        let status = |held: &str| format!("Name:\ttruenas_dsd\nCapPrm:\t000001ffffffffff\nCapEff:\t{held}\n");
        let reads = |held: &str| may_trace(&status(held));
        assert_eq!(reads("000001ffffffffff"), Some(true));
        assert_eq!(reads("0000000000080000"), Some(true));
        assert_eq!(reads("000001fffff7ffff"), Some(false));
        assert_eq!(reads("0000000000000000"), Some(false));
        assert_eq!(reads("not a mask"), None);
        assert_eq!(may_trace("Name:\ttruenas_dsd\nCapPrm:\t000001ffffffffff\n"), None);
    }

    /// `systemd.exec(5)`: `PrivateUsers=` and `PrivatePIDs=` set up a namespace of its own for a process of
    /// the service, and `CapabilityBoundingSet=` lists the capabilities that the service keeps.
    #[test]
    fn the_unit_leaves_the_daemon_beside_its_peers() {
        let unit = include_str!("../truenas_dsd.service");
        let set = |name: &str| {
            let values = unit
                .lines()
                .filter_map(|line| line.strip_prefix(name)?.strip_prefix('='));
            values.collect::<Vec<_>>()
        };
        assert_eq!(set("PrivateUsers"), [""; 0]);
        assert_eq!(set("PrivatePIDs"), [""; 0]);
        assert_eq!(set("CapabilityBoundingSet"), ["CAP_SYS_PTRACE"]);
    }
}
