// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs;
use std::process::Command;

const CHILD: &str = "TRUENAS_NETLOGON_NULL_PROVIDER";

const NULL_ALONE: &str = "\
openssl_conf = openssl_init
[openssl_init]
providers = providers
[providers]
null = null
[null]
activate = 1
";

pub fn in_child(name: &str) -> bool {
    if let Some(entered) = std::env::var_os(CHILD) {
        fs::write(entered, b"").unwrap();
        return true;
    }
    let config = std::env::temp_dir().join(format!("truenas_netlogon-{}-{name}.cnf", std::process::id()));
    let entered = config.with_extension("entered");
    fs::write(&config, NULL_ALONE).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env("OPENSSL_CONF", &config)
        .env(CHILD, &entered)
        .status();
    fs::remove_file(&config).unwrap();
    let ran = fs::remove_file(&entered).is_ok();
    let status = status.unwrap();
    assert!(
        status.success(),
        "{name} in a child without OpenSSL's algorithms: {status}"
    );
    assert!(ran, "{name} ran no test in its child");
    false
}
