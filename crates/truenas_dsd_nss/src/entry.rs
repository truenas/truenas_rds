// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use truenas_dsd_client::{Group, User};

const PASSWORD: &str = "*";

pub(crate) struct Passwd {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) texts: Vec<u8>,
}

pub(crate) struct Grp {
    pub(crate) gid: u32,
    pub(crate) texts: Vec<u8>,
    pub(crate) members: usize,
}

fn texts<'a>(texts: impl Iterator<Item = &'a str> + Clone) -> Vec<u8> {
    let mut all = Vec::with_capacity(texts.clone().map(|text| text.len() + 1).sum());
    for text in texts {
        all.extend_from_slice(text.as_bytes());
        all.push(0);
    }
    all
}

impl From<&User<'_>> for Passwd {
    fn from(user: &User<'_>) -> Passwd {
        Passwd {
            uid: user.uid,
            gid: user.gid,
            texts: texts([user.name, PASSWORD, user.gecos, user.home, user.shell].into_iter()),
        }
    }
}

impl From<&Group<'_>> for Grp {
    fn from(group: &Group<'_>) -> Grp {
        Grp {
            gid: group.gid,
            texts: texts(
                [group.name, PASSWORD]
                    .into_iter()
                    .chain(group.members.iter().copied()),
            ),
            members: group.members.len(),
        }
    }
}

pub(crate) fn starts(texts: &[u8]) -> impl Iterator<Item = usize> {
    let ends = texts.iter().enumerate().filter(|(_, byte)| **byte == 0);
    std::iter::once(0)
        .chain(ends.map(|(at, _)| at + 1))
        .take_while(|start| *start < texts.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// passwd(5) and group(5): a password of `*` is one that no login matches.
    #[test]
    fn the_texts_of_an_entry() {
        let user = User {
            domain: "ad.test",
            name: "AD\\ann",
            uid: 11104,
            gid: 10513,
            gecos: "",
            home: "/home/ann",
            shell: "/bin/sh",
            display_name: Some("Ann"),
            principal: None,
            sid: None,
            uuid: None,
        };
        let passwd = Passwd::from(&user);
        assert_eq!((passwd.uid, passwd.gid), (11104, 10513));
        assert_eq!(passwd.texts, b"AD\\ann\0*\0\0/home/ann\0/bin/sh\0");
        assert_eq!(starts(&passwd.texts).collect::<Vec<_>>(), [0, 7, 9, 10, 20]);

        let group = Group {
            domain: "ad.test",
            name: "staff",
            gid: 10513,
            sid: None,
            uuid: None,
            members: vec!["ann", "bo"],
        };
        let grp = Grp::from(&group);
        assert_eq!((grp.gid, grp.members), (10513, 2));
        assert_eq!(grp.texts, b"staff\0*\0ann\0bo\0");
        assert_eq!(starts(&grp.texts).collect::<Vec<_>>(), [0, 6, 8, 12]);
        let alone = Grp::from(&Group {
            members: Vec::new(),
            ..group
        });
        assert_eq!((alone.texts, alone.members), (b"staff\0*\0".to_vec(), 0));
    }
}
