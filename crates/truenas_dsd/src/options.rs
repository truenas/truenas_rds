// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use truenas_ros::log::Level;

use crate::misses::Limits;

pub const USAGE: &str = "\
usage: truenas_dsd [OPTION]...

  --config PATH      the configuration of the cache, /etc/truenas_dsd.conf unless given
  --secrets PATH     the passwords of the cache's simple binds, none unless given
  --run-dir DIR      the directory of the sockets, /run/truenas_dsd unless given
  --log-level LEVEL  error, warning, notice, info or debug, notice unless given
  --miss-wait SECS   how long a lookup that finds nothing waits for a run, 5 unless given, and 0 for never
  --miss-apart SECS  the least time between the runs that such lookups start, 15 unless given
  --reload           ask the daemon of --run-dir to read its configuration again, and exit
  --help             print this and exit
  --version          print the version and exit
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub config: PathBuf,
    pub secrets: Option<PathBuf>,
    pub run_dir: PathBuf,
    pub level: Level,
    pub misses: Limits,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            config: PathBuf::from("/etc/truenas_dsd.conf"),
            secrets: None,
            run_dir: PathBuf::from("/run/truenas_dsd"),
            level: Level::default(),
            misses: Limits::default(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Asked {
    Run(Options),
    Reload(Options),
    Help,
    Version,
}

impl Asked {
    pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Asked, String> {
        let mut options = Options::default();
        let mut reload = false;
        let mut arguments = arguments.into_iter();
        while let Some(option) = arguments.next() {
            let mut value = || {
                arguments
                    .next()
                    .ok_or_else(|| format!("{} takes a value", option.display()))
            };
            match option.to_str() {
                Some("--config") => options.config = PathBuf::from(value()?),
                Some("--secrets") => options.secrets = Some(PathBuf::from(value()?)),
                Some("--run-dir") => options.run_dir = PathBuf::from(value()?),
                Some("--log-level") => {
                    let level = value()?;
                    options.level = level
                        .to_string_lossy()
                        .parse()
                        .map_err(|err| format!("--log-level: {err}"))?;
                }
                Some("--miss-wait") => options.misses.wait = seconds("--miss-wait", &value()?)?,
                Some("--miss-apart") => options.misses.apart = seconds("--miss-apart", &value()?)?,
                Some("--reload") => reload = true,
                Some("--help") => return Ok(Asked::Help),
                Some("--version") => return Ok(Asked::Version),
                _ => return Err(format!("{} is no option", option.display())),
            }
        }
        if options.run_dir.is_relative() {
            return Err(format!(
                "--run-dir: {} is not absolute",
                options.run_dir.display()
            ));
        }
        Ok(match reload {
            true => Asked::Reload(options),
            false => Asked::Run(options),
        })
    }
}

fn seconds(option: &str, value: &OsStr) -> Result<Duration, String> {
    number::<u32>(value)
        .map(|seconds| Duration::from_secs(u64::from(seconds)))
        .ok_or_else(|| format!("{option}: {} is no number of seconds", value.display()))
}

pub fn number<T: FromStr>(value: &OsStr) -> Option<T> {
    let text = value.to_str()?;
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Asked, String> {
        Asked::parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn the_defaults() {
        assert_eq!(
            parse(&[]),
            Ok(Asked::Run(Options {
                config: "/etc/truenas_dsd.conf".into(),
                secrets: None,
                run_dir: "/run/truenas_dsd".into(),
                level: Level::Notice,
                misses: Limits {
                    wait: Duration::from_secs(5),
                    apart: Duration::from_secs(15),
                },
            }))
        );
    }

    #[test]
    fn each_option_is_taken() {
        let given = [
            "--config",
            "/c",
            "--secrets",
            "/s",
            "--run-dir",
            "/r",
            "--log-level",
            "debug",
            "--miss-wait",
            "0",
            "--miss-apart",
            "4294967295",
        ];
        assert_eq!(
            parse(&given),
            Ok(Asked::Run(Options {
                config: "/c".into(),
                secrets: Some("/s".into()),
                run_dir: "/r".into(),
                level: Level::Debug,
                misses: Limits {
                    wait: Duration::ZERO,
                    apart: Duration::from_secs(4_294_967_295),
                },
            }))
        );
        assert_eq!(parse(&["--help"]), Ok(Asked::Help));
        assert_eq!(parse(&["--version"]), Ok(Asked::Version));
    }

    #[test]
    fn a_reload_takes_the_other_options() {
        let asked = Options {
            run_dir: "/r".into(),
            ..Options::default()
        };
        assert_eq!(
            parse(&["--reload", "--run-dir", "/r"]),
            Ok(Asked::Reload(asked.clone()))
        );
        assert_eq!(parse(&["--run-dir", "/r", "--reload"]), Ok(Asked::Reload(asked)));
        assert_eq!(parse(&["--reload", "--help"]), Ok(Asked::Help));
        assert!(parse(&["--reload", "now"]).is_err());
    }

    #[test]
    fn what_is_refused() {
        for refused in [
            &["--config"][..],
            &["--log-level", "loud"],
            &["--run-dir", "run"],
            &["--miss-wait"],
            &["--miss-wait", ""],
            &["--miss-wait", "+5"],
            &["--miss-wait", "5s"],
            &["--miss-apart", "-1"],
            &["--miss-apart", "4294967296"],
            &["--confog", "/c"],
            &["/etc/truenas_dsd.conf"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }
}
