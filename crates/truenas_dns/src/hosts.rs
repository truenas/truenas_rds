// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [`Hosts`]: the names and addresses of a hosts file, as hosts(5) lays them out.
//!
//! Each line holds an address, the host's canonical name and any aliases, apart by blanks, and `#` begins a
//! comment that runs to the end of the line. A line whose first field is not an IPv4 or IPv6 address is
//! passed over. A name is matched whatever its case, and with or without a trailing dot. A name on several
//! lines has the address of each, in the order of the file.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::path::Path;

/// The system's hosts file.
pub const HOSTS: &str = "/etc/hosts";

/// The addresses of each name that a hosts file gives.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    addresses: HashMap<String, Vec<IpAddr>>,
}

impl Hosts {
    /// The names and addresses of the hosts file `text`.
    pub fn parse(text: &str) -> Hosts {
        let mut addresses: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for line in text.lines() {
            let line = line.split_once('#').map_or(line, |(before, _)| before);
            let mut fields = line.split_ascii_whitespace();
            let Some(Ok(address)) = fields.next().map(str::parse::<IpAddr>) else {
                continue;
            };
            for name in fields {
                let held = addresses.entry(key(name)).or_default();
                if !held.contains(&address) {
                    held.push(address);
                }
            }
        }
        Hosts { addresses }
    }

    /// The names and addresses of the hosts file at `path`.
    pub fn read(path: &Path) -> io::Result<Hosts> {
        Ok(Hosts::parse(&std::fs::read_to_string(path)?))
    }

    /// The addresses of `name`, in the order of the file, or none where the file does not name it.
    pub fn addresses(&self, name: &str) -> &[IpAddr] {
        self.addresses.get(&key(name)).map_or(&[], Vec::as_slice)
    }
}

fn key(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}
