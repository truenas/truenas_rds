// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A daemon that owns a host's cache of directory users and groups. It keeps the cache of `truenas_ds_cache`
//! up to date and answers for it over two Unix sockets.

mod answer;
mod control;
mod daemon;
mod lookups;
mod misses;
mod notify;
mod options;
mod peer;
mod places;
mod reads;
mod reload;
mod request;
mod server;
mod socket;

use std::process::ExitCode;

use options::{Asked, USAGE};
use server::Failure;

const FAILED: u8 = 1;
const USAGE_ERROR: u8 = 2;
const CONFIGURATION_ERROR: u8 = 78;

fn main() -> ExitCode {
    let options = match Asked::parse(std::env::args_os().skip(1)) {
        Ok(Asked::Run(options)) => options,
        Ok(Asked::Reload(options)) => {
            return match reload::reload(&options.run_dir) {
                Ok(()) => ExitCode::SUCCESS,
                Err(why) => {
                    eprintln!("truenas_dsd: the configuration is not reloaded: {why}");
                    ExitCode::from(FAILED)
                }
            };
        }
        Ok(Asked::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Asked::Version) => {
            println!("truenas_dsd {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(why) => {
            eprint!("truenas_dsd: {why}\n{USAGE}");
            return ExitCode::from(USAGE_ERROR);
        }
    };
    if !lookups::keep_to_files() {
        eprintln!("truenas_dsd: glibc does not keep the lookups of users and groups to the host's files");
        return ExitCode::from(FAILED);
    }
    match server::run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Configuration) => ExitCode::from(CONFIGURATION_ERROR),
        Err(Failure::Other) => ExitCode::from(FAILED),
    }
}
