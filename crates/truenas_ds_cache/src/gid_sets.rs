// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;

use crate::error::{Error, Result};

pub(crate) type Link = [[u8; 4]; 2];

pub(crate) const PART: usize = 510;

pub(crate) const ENTRY: usize = 96;

const BATCH_SHARE: usize = 16;

pub(crate) struct GidSets {
    limit: usize,
    from: Box<[u8]>,
    below: Option<Box<[u8]>>,
    of: HashMap<Box<[u8]>, u32>,
    weight: usize,
    links: Vec<Link>,
    staged: usize,
}

impl GidSets {
    pub(crate) fn new(limit: usize) -> GidSets {
        GidSets {
            limit,
            from: Box::default(),
            below: None,
            of: HashMap::new(),
            weight: 0,
            links: Vec::new(),
            staged: 0,
        }
    }

    pub(crate) fn add<'a>(&mut self, gid: u32, members: impl Iterator<Item = Cow<'a, [u8]>>) -> Result<()> {
        let mut grown: HashMap<u32, u32> = HashMap::new();
        for member in members {
            if *member < *self.from || self.below.as_ref().is_some_and(|below| *member >= **below) {
                continue;
            }
            let set = match self.of.get_mut(&*member) {
                Some(set) => set,
                None => {
                    self.weight += ENTRY + member.len();
                    self.of.entry(member.into()).or_default()
                }
            };
            *set = match grown.entry(*set) {
                Entry::Occupied(grown) => *grown.get(),
                Entry::Vacant(grown) => {
                    self.links.push([set.to_be_bytes(), gid.to_be_bytes()]);
                    let number = u32::try_from(self.staged + self.links.len())
                        .map_err(|_| Error::Record("more gid sets than a build numbers"))?;
                    *grown.insert(number)
                }
            };
            while self.weight > self.limit && self.of.len() > 1 {
                self.halve();
            }
        }
        Ok(())
    }

    fn halve(&mut self) {
        let mut names: Vec<&[u8]> = self.of.keys().map(|name| &**name).collect();
        let half = names.len() / 2;
        let below: Box<[u8]> = (*names.select_nth_unstable(half).1).into();
        self.of.retain(|name, _| *name < below);
        self.weight = self.of.keys().map(|name| ENTRY + name.len()).sum();
        self.below = Some(below);
    }

    pub(crate) fn batch(&self) -> usize {
        self.limit / BATCH_SHARE
    }

    pub(crate) fn links_full(&self) -> bool {
        self.links.len() * size_of::<Link>() > self.batch()
    }

    pub(crate) fn take_parts(&mut self) -> (usize, Vec<Link>) {
        let first = self.staged / PART;
        let mut links = std::mem::take(&mut self.links);
        links.resize(links.len().next_multiple_of(PART), Link::default());
        self.staged += links.len();
        (first, links)
    }

    pub(crate) fn take_members(&mut self) -> Vec<(Box<[u8]>, u32)> {
        let mut members: Vec<_> = self.of.drain().collect();
        members.sort_unstable();
        self.weight = 0;
        members
    }

    pub(crate) fn next_range(&mut self) -> bool {
        let Some(below) = self.below.take() else {
            return false;
        };
        self.from = below;
        true
    }
}

pub(crate) fn gids(parts: &[&[Link]], mut set: u32) -> Result<Vec<u32>> {
    let mut gids = Vec::new();
    while let Some(at) = set.checked_sub(1) {
        let at = at as usize;
        let link = parts
            .get(at / PART)
            .and_then(|part| part.get(at % PART))
            .ok_or(Error::Record("a gid set whose link is missing"))?;
        let [from, gid] = link.map(u32::from_be_bytes);
        gids.push(gid);
        set = from;
    }
    gids.sort_unstable();
    Ok(gids)
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{ENTRY, GidSets, Link, PART, gids};
    use crate::error::Error;

    fn keys<'a>(names: &'a [&str]) -> impl Iterator<Item = Cow<'a, [u8]>> {
        names.iter().map(|name| Cow::Borrowed(name.as_bytes()))
    }

    /// The store in the crate doc: a link holds the number of the set that it extends, or 0 where it begins
    /// one, and the gid that it adds, and a set's number is the place of its last link, counted from 1.
    #[test]
    fn a_group_moves_its_members_from_set_to_set() {
        let mut sets = GidSets::new(usize::MAX);
        sets.add(30, keys(&["ann", "bo", "cy"])).unwrap();
        sets.add(10, keys(&["ann", "bo", "dee"])).unwrap();
        sets.add(20, keys(&["cy"])).unwrap();
        let (first, links) = sets.take_parts();
        assert_eq!((first, links.len()), (0, PART));
        let link = |from: u8, gid: u8| [[0, 0, 0, from], [0, 0, 0, gid]];
        assert_eq!(links[..4], [link(0, 30), link(1, 10), link(0, 10), link(1, 20)]);
        assert_eq!(links[4..], [link(0, 0); PART - 4]);
        let members = sets.take_members();
        let members: Vec<(&[u8], u32)> = members.iter().map(|(name, set)| (&**name, *set)).collect();
        assert_eq!(members, [(&b"ann"[..], 2), (b"bo", 2), (b"cy", 4), (b"dee", 3)]);
        let parts = [&links[..]];
        assert_eq!(gids(&parts, 0).unwrap(), [0u32; 0]);
        assert_eq!(gids(&parts, 2).unwrap(), [10, 30]);
        assert_eq!(gids(&parts, 3).unwrap(), [10]);
        assert_eq!(gids(&parts, 4).unwrap(), [20, 30]);
        assert!(matches!(
            gids(&parts, 511),
            Err(Error::Record("a gid set whose link is missing"))
        ));
    }

    /// The store in the crate doc: a build holds a limited number of members at a time, and reads the groups
    /// once for each range of names that fits. A name that is cut can have a key that sorts behind those of
    /// names after it, so a group's keys need not come in their order.
    #[test]
    fn the_ranges_hold_each_member_once() {
        let groups: [(u32, &[&str]); 3] = [
            (1, &["a", "bb", "c", "dddd", "e", "f", "g"]),
            (2, &["bb", "dddd", "f"]),
            (3, &["g", "h", "a"]),
        ];
        let expected = [
            ("a", vec![1, 3]),
            ("bb", vec![1, 2]),
            ("c", vec![1]),
            ("dddd", vec![1, 2]),
            ("e", vec![1]),
            ("f", vec![1, 2]),
            ("g", vec![1, 3]),
            ("h", vec![3]),
        ];
        let (four, whole) = (4 * (ENTRY + 4), 8 * ENTRY + 12);
        let mut counts = Vec::new();
        for limit in 0..=whole {
            let mut staged: Vec<Vec<Link>> = Vec::new();
            let mut found = Vec::new();
            let mut ranges = 0;
            let mut sets = GidSets::new(limit);
            loop {
                ranges += 1;
                for (gid, members) in groups {
                    sets.add(gid, keys(members)).unwrap();
                    let held: usize = sets.of.keys().map(|name| ENTRY + name.len()).sum();
                    assert!(held <= limit || sets.of.len() == 1, "{limit}");
                    let (first, links) = sets.take_parts();
                    assert_eq!(first, staged.len(), "{limit}");
                    staged.extend(links.chunks(PART).map(<[Link]>::to_vec));
                }
                let parts: Vec<&[Link]> = staged.iter().map(|part| &part[..]).collect();
                for (name, set) in sets.take_members() {
                    found.push((
                        String::from_utf8(name.into()).unwrap(),
                        gids(&parts, set).unwrap(),
                    ));
                }
                if !sets.next_range() {
                    break;
                }
            }
            let found: Vec<(&str, Vec<u32>)> =
                found.iter().map(|(name, gids)| (&**name, gids.clone())).collect();
            assert_eq!(found, expected, "{limit}");
            counts.push(ranges);
        }
        assert_eq!(
            [0, four, whole - 1, whole].map(|limit| counts[limit]),
            [8, 3, 2, 1]
        );
    }

    /// The notes on the build: a build stages the links as they come to 2 MiB, which is a 16th of the members
    /// that it holds. A link takes 8 bytes, so three fill a 16th of 384.
    #[test]
    fn the_links_are_staged_as_they_fill_their_share() {
        let mut sets = GidSets::new(384);
        for (gid, full) in [(1, false), (2, false), (3, false), (4, true)] {
            sets.add(gid, keys(&["a"])).unwrap();
            assert_eq!(sets.links_full(), full, "{gid}");
        }
        sets.take_parts();
        assert!(!sets.links_full());
    }

    #[test]
    fn a_set_reaches_across_parts() {
        let names: Vec<String> = (0..600).map(|at| format!("{at:03}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut sets = GidSets::new(usize::MAX);
        for (gid, name) in (1000..).zip(&names) {
            sets.add(gid, keys(&[name])).unwrap();
        }
        sets.add(7, keys(&names)).unwrap();
        assert_eq!(sets.links.len(), 1200);
        let (first, links) = sets.take_parts();
        assert_eq!((first, links.len()), (0, 1530));
        let parts: Vec<&[Link]> = links.chunks(PART).collect();
        for ((name, set), at) in sets.take_members().iter().zip(0..) {
            assert_eq!(**name, *names[at as usize].as_bytes());
            assert_eq!(gids(&parts, *set).unwrap(), [7, 1000 + at]);
        }
    }
}
