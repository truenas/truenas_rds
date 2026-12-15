// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

const SEPARATOR: char = '\\';

pub(crate) fn fold(name: &str) -> String {
    name.chars()
        .map(|c| {
            let mut lower = c.to_lowercase();
            match (lower.next(), lower.next()) {
                (Some(one), None) if u32::from(c) <= 0xFFFF => one,
                _ => c,
            }
        })
        .collect()
}

pub(crate) fn winbind_name(netbios: &str, account: &str, bare: bool) -> String {
    let account = fold(account);
    if bare {
        account
    } else {
        format!("{netbios}{SEPARATOR}{account}")
    }
}

const UNHELD: &str = "GgNIJijLMRTtadhmvw$V";

pub(crate) fn winbind_template(template: &str, netbios: &str, account: &str) -> Result<String, char> {
    let account = inserted(&fold(account));
    let netbios = inserted(netbios);
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let after = &rest[at..];
        let (text, len) = match after.get(..2) {
            Some("%D") => (netbios.as_str(), 2),
            Some("%U" | "%u") => (account.as_str(), 2),
            _ => match after[1..].chars().next() {
                Some(letter) if UNHELD.contains(letter) => return Err(letter),
                _ => ("%", 1),
            },
        };
        out.push_str(text);
        rest = &after[len..];
    }
    out.push_str(rest);
    Ok(out)
}

fn inserted(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '$' | '`' | '"' | '\'' | ';' | '%' | '\r' | '\n' => '_',
            c => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{fold, winbind_name, winbind_template};

    #[test]
    fn folds_as_winbindd_lowers() {
        assert_eq!(fold("ΟΔΥΣΣΕΑΣ"), "οδυσσεασ");
        assert_eq!(fold("İSTANBUL"), "İstanbul");
        assert_eq!(fold("DOM\\Alice"), "dom\\alice");
        assert_eq!(fold("\u{10400}"), "\u{10400}");
    }

    #[test]
    fn specifiers_filled_from_elsewhere() {
        for letter in [
            'G', 'g', 'N', 'I', 'J', 'i', 'j', 'L', 'M', 'R', 'T', 't', 'a', 'd', 'h', 'm', 'v', 'w', '$',
            'V',
        ] {
            let template = format!("/home/%U/%{letter}");
            assert_eq!(
                winbind_template(&template, "AD", "Bob"),
                Err(letter),
                "{template}"
            );
        }
        assert_eq!(winbind_template("/home/%%G", "AD", "Bob"), Err('G'));
        assert_eq!(expand("/home/%S/%H/%P/%U%", "AD", "Bob"), "/home/%S/%H/%P/bob%");
    }

    fn expand(template: &str, netbios: &str, account: &str) -> String {
        winbind_template(template, netbios, account).unwrap()
    }

    #[test]
    fn winbind() {
        assert_eq!(winbind_name("AD", "Administrator", false), "AD\\administrator");
        assert_eq!(winbind_name("AD", "Domain Users", false), "AD\\domain users");
        assert_eq!(winbind_name("AD", "Administrator", true), "administrator");
        assert_eq!(expand("/home/%D/%U", "AD", "Alice"), "/home/AD/alice");
        assert_eq!(expand("/h/%u%%/%D", "AD", "Bob"), "/h/bob%%/AD");
        assert_eq!(expand("%%U%x%", "AD", "Bob"), "%bob%x%");
        assert_eq!(expand("/bin/sh", "AD", "Bob"), "/bin/sh");
        assert_eq!(
            expand("/home/%U", "AD", "O'Brien;$x`\"%\n"),
            "/home/o_brien__x____"
        );
    }
}
