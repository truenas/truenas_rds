// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

const SEPARATOR: char = '\\';

pub(crate) fn fold(name: &str) -> String {
    name.chars().map(lower).collect()
}

pub(crate) fn lowered_from(ours: &str, theirs: &str) -> bool {
    ours.chars().count() == theirs.chars().count()
        && ours
            .chars()
            .zip(theirs.chars())
            .all(|(our, their)| our == their || (!their.is_ascii() && our == lower(their)))
}

fn lower(c: char) -> char {
    let mut small = c.to_lowercase();
    let (Some(l), None) = (small.next(), small.next()) else {
        return c;
    };
    let mut capital = l.to_uppercase();
    match (capital.next(), capital.next()) {
        (Some(u), None) if u == c => l,
        _ => c,
    }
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

pub(crate) fn sss_home(template: &str, domain: &str, name: &str) -> String {
    let Some(share) = template.strip_suffix("/%d/%u") else {
        return template.to_owned();
    };
    let own = match name {
        "." | ".." => name.replace('.', "_"),
        _ => name.replace('/', "_"),
    };
    format!("{share}/{domain}/{own}")
}

#[cfg(test)]
mod tests {
    use super::{fold, sss_home, winbind_name, winbind_template};

    /// `config::Ipa::homedir`: a share's path followed by `/%d/%u` takes the domain's name and the user's,
    /// and the home is always one directory below the domain's. A `/` of the name goes in as `_`, and so
    /// does each dot of a name that is `.` or `..`.
    #[test]
    fn a_home_below_a_share() {
        assert_eq!(sss_home("/var/empty", "ipa.example", "alice"), "/var/empty");
        let home = |name: &str| sss_home("/mnt/tank/homes/%d/%u", "ipa.example", name);
        assert_eq!(home("alice"), "/mnt/tank/homes/ipa.example/alice");
        assert_eq!(
            home("cifs/nas.ipa.example"),
            "/mnt/tank/homes/ipa.example/cifs_nas.ipa.example"
        );
        assert_eq!(home("../../etc"), "/mnt/tank/homes/ipa.example/.._.._etc");
        assert_eq!(home(".."), "/mnt/tank/homes/ipa.example/__");
        assert_eq!(home("."), "/mnt/tank/homes/ipa.example/_");
        assert_eq!(home("a..b"), "/mnt/tank/homes/ipa.example/a..b");
    }

    /// `UnicodeData.txt`, whose fields 12 and 13 give a letter's uppercase and lowercase, and
    /// `SpecialCasing.txt`, which lowers İ and uppercases ß and a small letter with ypogegrammeni to more
    /// than one character. Unicode's stability policy keeps two characters that form a case pair a pair and
    /// never makes a pair of two that do not, so these hold in each version from Unicode 11, which added Ა.
    #[test]
    fn folds_by_the_case_pairs_of_unicode() {
        for (capital, small) in [
            ('A', 'a'),
            ('I', 'i'),
            ('Ä', 'ä'),
            ('Þ', 'þ'),
            ('Ÿ', 'ÿ'),
            ('Ǆ', 'ǆ'),
            ('Ɵ', 'ɵ'),
            ('Ʀ', 'ʀ'),
            ('Ș', 'ș'),
            ('Ț', 'ț'),
            ('Σ', 'σ'),
            ('Ϊ', 'ϊ'),
            ('Ϣ', 'ϣ'),
            ('Ё', 'ё'),
            ('Ѐ', 'ѐ'),
            ('Ӏ', 'ӏ'),
            ('Ա', 'ա'),
            ('Ⴀ', 'ⴀ'),
            ('Ꭰ', 'ꭰ'),
            ('Ა', 'ა'),
            ('Ἀ', 'ἀ'),
            ('Ⅰ', 'ⅰ'),
            ('Ⓐ', 'ⓐ'),
            ('Ａ', 'ａ'),
            ('\u{10400}', '\u{10428}'),
        ] {
            assert_eq!(fold(&capital.to_string()), small.to_string(), "{capital}");
            assert_eq!(fold(&small.to_string()), small.to_string(), "{small}");
        }
        for kept in [
            '×',
            'İ',
            'ı',
            'ǅ',
            'ϴ',
            'ς',
            'ϒ',
            'ᾈ',
            'ß',
            'ẞ',
            '\u{212A}',
            '\u{2126}',
            '\u{212B}',
            '\u{10041}',
        ] {
            assert_eq!(fold(&kept.to_string()), kept.to_string(), "{kept}");
        }
        assert_eq!(fold("ΟΔΥΣΣΕΑΣ"), "οδυσσεασ");
        assert_eq!(fold("İSTANBUL"), "İstanbul");
        assert_eq!(fold("DOM\\Alice"), "dom\\alice");
        assert_eq!(winbind_name("AD", "Ștefan", false), "AD\\ștefan");
        assert_eq!(expand("/home/%D/%U", "AD", "Țurcanu"), "/home/AD/țurcanu");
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
