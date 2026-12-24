// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

mod pairs;

use pairs::PAIRS;

const SEPARATOR: char = '\\';

pub(crate) fn fold(name: &str) -> String {
    name.chars().map(lower).collect()
}

fn lower(c: char) -> char {
    let Ok(code) = u16::try_from(u32::from(c)) else {
        return c;
    };
    match PAIRS.binary_search_by_key(&code, |&(capital, _)| capital) {
        Ok(at) => char::from_u32(u32::from(PAIRS[at].1)).unwrap_or(c),
        Err(_) => c,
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

#[cfg(test)]
mod tests {
    use super::{fold, lower, winbind_name, winbind_template};

    /// Unicode 2.1.5, `UnicodeData.txt`, whose fields 12 and 13 give a letter's uppercase and lowercase, and
    /// `SpecialCasing.txt`, which uppercases a small letter with ypogegrammeni to two characters.
    #[test]
    fn folds_by_the_case_pairs_of_unicode_2_1_5() {
        for (capital, small) in [
            ('A', 'a'),
            ('I', 'i'),
            ('Ä', 'ä'),
            ('Þ', 'þ'),
            ('Ÿ', 'ÿ'),
            ('Ǆ', 'ǆ'),
            ('Ɵ', 'ɵ'),
            ('Σ', 'σ'),
            ('Ϊ', 'ϊ'),
            ('Ϣ', 'ϣ'),
            ('Ё', 'ё'),
            ('Ա', 'ա'),
            ('Ἀ', 'ἀ'),
            ('Ⅰ', 'ⅰ'),
            ('Ⓐ', 'ⓐ'),
            ('Ａ', 'ａ'),
        ] {
            assert_eq!(fold(&capital.to_string()), small.to_string(), "{capital}");
            assert_eq!(fold(&small.to_string()), small.to_string(), "{small}");
        }
        for kept in [
            '×',
            'İ',
            'ı',
            'ǅ',
            'Ʀ',
            'Ș',
            'Ț',
            'Ѐ',
            'ς',
            'ϒ',
            'ᾈ',
            'Ⴀ',
            'ẞ',
            '\u{212A}',
            '\u{2126}',
            '\u{212B}',
            '\u{10041}',
            '\u{10400}',
        ] {
            assert_eq!(fold(&kept.to_string()), kept.to_string(), "{kept}");
        }
        assert_eq!(fold("ΟΔΥΣΣΕΑΣ"), "οδυσσεασ");
        assert_eq!(fold("İSTANBUL"), "İstanbul");
        assert_eq!(fold("DOM\\Alice"), "dom\\alice");
        assert_eq!(winbind_name("AD", "Ștefan", false), "AD\\Ștefan");
        assert_eq!(expand("/home/%D/%U", "AD", "Țurcanu"), "/home/AD/Țurcanu");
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

    /// The fold of the crate doc, which is `tolower_m` of the installed `libsamba-util.so.0` at every code
    /// point of the Basic Multilingual Plane, the lowering of names that winbindd and smbd share.
    #[test]
    fn the_installed_samba_folds_alike() {
        const GATE: &str = "TRUENAS_DS_REQUIRE_SAMBA_UTIL";
        const LOWERED: &str = "import ctypes, sys\n\
            lower = ctypes.CDLL('libsamba-util.so.0').tolower_m\n\
            lower.argtypes = [ctypes.c_uint32]\n\
            lower.restype = ctypes.c_uint32\n\
            sys.stdout.write(''.join('%04x' % lower(code) for code in range(0x10000)))\n";
        if truenas_testkit::under_memcheck() {
            return truenas_testkit::skipped("under memcheck");
        }
        let ran = std::process::Command::new("python3")
            .args(["-I", "-c", LOWERED])
            .output();
        let lowered = match ran {
            Ok(ran) if ran.status.success() => ran.stdout,
            ran => {
                let why = match &ran {
                    Ok(ran) => String::from_utf8_lossy(&ran.stderr)
                        .lines()
                        .last()
                        .unwrap_or("python3 lowered nothing")
                        .to_owned(),
                    Err(err) => format!("python3: {err}"),
                };
                assert!(
                    std::env::var_os(GATE).is_none_or(|value| value != "1"),
                    "{GATE} is set: {why}"
                );
                return truenas_testkit::skipped(&why);
            }
        };
        assert_eq!(lowered.len(), 4 * 0x10000);
        let differ: Vec<String> = lowered
            .chunks(4)
            .enumerate()
            .filter_map(|(code, theirs)| {
                let theirs = u32::from_str_radix(std::str::from_utf8(theirs).unwrap(), 16).unwrap();
                let ours = u32::from(lower(char::from_u32(u32::try_from(code).unwrap())?));
                (ours != theirs).then(|| format!("U+{code:04X} lowers to {ours:04X}, not {theirs:04X}"))
            })
            .collect();
        assert!(
            differ.is_empty(),
            "{} differ: {:?}",
            differ.len(),
            &differ[..differ.len().min(8)]
        );
    }
}
