// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::fs;
use std::path::Path;

pub(crate) const PASSWD: &str = "/etc/passwd";

pub(crate) fn has_user(passwd: &Path, name: &str) -> bool {
    let Ok(file) = fs::read(passwd) else {
        return false;
    };
    !name.is_empty()
        && !name.contains(':')
        && file.split(|byte| *byte == b'\n').any(|line| {
            let line = line.trim_ascii_start();
            !line.starts_with(b"#")
                && line
                    .strip_prefix(name.as_bytes())
                    .is_some_and(|rest| rest.first() == Some(&b':'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// passwd(5): a line is an account, whose name ends at the first colon. glibc passes over the blanks that
    /// begin a line and over a line that begins with `#`.
    #[test]
    fn the_users_of_a_passwd_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("passwd");
        let lines = [
            "root:x:0:0:root:/root:/bin/sh",
            "#note:x:2:2::/:",
            "admin:x:950:950::/home/admin:/bin/zsh",
            " \tpadded:x:3:3::/:",
            "last:x:1:1::/:",
        ];
        fs::write(&path, lines.join("\n")).unwrap();
        for name in ["root", "admin", "padded", "last"] {
            assert!(has_user(&path, name), "{name}");
        }
        for name in [
            "",
            "roo",
            "root:x",
            "x",
            "adm",
            "admins",
            "#note",
            "note",
            "0",
            "/root",
            " \tpadded",
        ] {
            assert!(!has_user(&path, name), "{name}");
        }
        assert!(!has_user(&dir.path().join("none"), "root"));
    }
}
