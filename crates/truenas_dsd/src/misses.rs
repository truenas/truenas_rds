// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::time::{Duration, Instant};

const PAUSES: u32 = 10;

pub const LATE: &str = "the cache lacks the entry, and the run that asks the directory has not ended in time";
pub const FAILED: &str = "the cache lacks the entry, and the last run that asked the directory failed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub wait: Duration,
    pub apart: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            wait: Duration::from_secs(5),
            apart: Duration::from_secs(15),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ran {
    pub began: Instant,
    pub took: Duration,
}

impl Ran {
    fn asked_lately(&self, limits: &Limits, now: Instant) -> bool {
        let since = now.saturating_duration_since(self.began);
        let paused = self.took.saturating_add(self.took.saturating_mul(PAUSES));
        since < limits.apart || since < paused
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Runs {
    pub ran: Option<Ran>,
    pub under_way: Option<Duration>,
    pub failed: bool,
    pub stopping: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    Stands,
    Waits(Duration),
    Starts,
    Late,
    Failed,
    Stopping,
}

pub fn miss(limits: &Limits, runs: &Runs, now: Instant) -> Miss {
    let lately = runs.ran.is_some_and(|ran| ran.asked_lately(limits, now));
    if limits.wait.is_zero() || lately {
        return Miss::Stands;
    }
    match runs.under_way {
        _ if runs.stopping => Miss::Stopping,
        _ if runs.failed => Miss::Failed,
        Some(taken) if taken < limits.wait => Miss::Waits(limits.wait - taken),
        Some(_) => Miss::Late,
        None => Miss::Starts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        wait: Duration::from_secs(5),
        apart: Duration::from_secs(15),
    };

    fn seconds(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn millis(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    fn runs(ran: Option<Ran>, under_way: Option<Duration>) -> Runs {
        Runs {
            ran,
            under_way,
            failed: false,
            stopping: false,
        }
    }

    fn now() -> Instant {
        Instant::now() + seconds(1000)
    }

    fn ran(ago: u64, now: Instant) -> Option<Ran> {
        Some(Ran {
            began: now - seconds(ago),
            took: seconds(1),
        })
    }

    #[test]
    fn the_defaults_of_the_limits() {
        assert_eq!(Limits::default(), LIMITS);
    }

    #[test]
    fn how_long_a_run_counts_as_having_asked() {
        let began = Instant::now();
        let lately = |took: Duration, since: Duration| {
            let ran = Ran { began, took };
            miss(&LIMITS, &runs(Some(ran), None), began + since) == Miss::Stands
        };
        assert!(lately(millis(2), seconds(0)));
        assert!(lately(millis(2), millis(14_999)));
        assert!(!lately(millis(2), seconds(15)));
        assert!(lately(seconds(1), millis(14_999)));
        assert!(!lately(seconds(1), seconds(15)));
        assert!(lately(seconds(2), millis(21_999)));
        assert!(!lately(seconds(2), seconds(22)));
        assert!(lately(seconds(30), millis(329_999)));
        assert!(!lately(seconds(30), seconds(330)));
        assert!(lately(Duration::MAX, seconds(1 << 40)));

        let none = Limits {
            apart: Duration::ZERO,
            ..LIMITS
        };
        let ran = Ran {
            began,
            took: millis(100),
        };
        let at = |since| miss(&none, &runs(Some(ran), None), began + since);
        assert_eq!(at(millis(1_099)), Miss::Stands);
        assert_eq!(at(millis(1_100)), Miss::Starts);
    }

    #[test]
    fn what_a_lookup_that_finds_nothing_does() {
        let now = now();
        let (long_ago, just_now) = (ran(300, now), ran(3, now));
        let at = |runs: &Runs| miss(&LIMITS, runs, now);

        assert_eq!(at(&runs(None, None)), Miss::Starts);
        assert_eq!(at(&runs(long_ago, None)), Miss::Starts);
        assert_eq!(at(&runs(just_now, None)), Miss::Stands);

        assert_eq!(at(&runs(None, Some(Duration::ZERO))), Miss::Waits(seconds(5)));
        assert_eq!(at(&runs(long_ago, Some(millis(4_999)))), Miss::Waits(millis(1)));
        assert_eq!(at(&runs(long_ago, Some(seconds(5)))), Miss::Late);
        assert_eq!(at(&runs(long_ago, Some(Duration::MAX))), Miss::Late);
        assert_eq!(at(&runs(just_now, Some(seconds(1)))), Miss::Stands);
    }

    #[test]
    fn a_run_that_failed_is_waited_for_by_no_lookup() {
        let now = now();
        let (long_ago, just_now) = (ran(300, now), ran(3, now));
        let failed = |ran, under_way| Runs {
            failed: true,
            ..runs(ran, under_way)
        };
        let at = |runs: &Runs| miss(&LIMITS, runs, now);
        assert_eq!(at(&failed(None, None)), Miss::Failed);
        assert_eq!(at(&failed(long_ago, None)), Miss::Failed);
        assert_eq!(at(&failed(long_ago, Some(Duration::ZERO))), Miss::Failed);
        assert_eq!(at(&failed(long_ago, Some(seconds(60)))), Miss::Failed);
        assert_eq!(at(&failed(just_now, None)), Miss::Stands);
    }

    #[test]
    fn a_daemon_that_stops_asks_no_more() {
        let now = now();
        let (long_ago, just_now) = (ran(300, now), ran(3, now));
        let stopping = |ran, under_way, failed| Runs {
            failed,
            stopping: true,
            ..runs(ran, under_way)
        };
        let at = |runs: &Runs| miss(&LIMITS, runs, now);
        assert_eq!(at(&stopping(long_ago, None, false)), Miss::Stopping);
        assert_eq!(
            at(&stopping(long_ago, Some(Duration::ZERO), false)),
            Miss::Stopping
        );
        assert_eq!(at(&stopping(None, None, true)), Miss::Stopping);
        assert_eq!(at(&stopping(just_now, None, false)), Miss::Stands);
    }

    #[test]
    fn a_wait_of_nothing_lets_every_answer_stand() {
        let now = now();
        let off = Limits {
            wait: Duration::ZERO,
            ..LIMITS
        };
        let every = [
            runs(None, None),
            runs(None, Some(Duration::ZERO)),
            Runs {
                failed: true,
                ..runs(None, None)
            },
            Runs {
                stopping: true,
                ..runs(None, None)
            },
        ];
        for runs in every {
            assert_eq!(miss(&off, &runs, now), Miss::Stands, "{runs:?}");
        }
    }
}
