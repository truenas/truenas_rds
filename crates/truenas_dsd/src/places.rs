// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::mem;

const KEPT_FOR_TRUSTED: usize = 64;
const SHARE: usize = 16;
const SPARE: usize = 64;
const AT_ONCE: usize = 2;
const LONG: usize = 64 << 10;
const OWED: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Full {
    User,
    Strangers,
    Others,
    Every,
}

impl Full {
    pub fn reason(self) -> &'static str {
        match self {
            Full::User => "its user holds as many as one may",
            Full::Strangers => "the peers that are not beside the daemon hold as many as one user may",
            Full::Others => "the places for requests that are left are kept for root and the daemon's user",
            Full::Every => "every place for requests is taken",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Sharer {
    User(u32),
    Strangers,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    New,
    Asking,
    Idle(u64),
    Waiting,
    Closing,
}

#[derive(Debug)]
struct Held<H> {
    uid: u32,
    sharer: Option<Sharer>,
    owed: bool,
    at: At,
    handle: Option<H>,
}

#[derive(Debug, Default)]
struct Share {
    taken: usize,
    owed: usize,
    idle: BTreeMap<u64, u64>,
}

#[derive(Clone, Copy, Debug)]
enum Among {
    Owed(Sharer),
    Sharer(Sharer),
    Others,
    All,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Idlest<H> {
    pub uid: u32,
    pub handle: H,
}

#[derive(Debug)]
pub struct Places<H> {
    size: usize,
    held: HashMap<u64, Held<H>>,
    idle: [BTreeMap<u64, u64>; 2],
    of_others: usize,
    shares: HashMap<Sharer, Share>,
    numbers: u64,
    turns: u64,
}

impl<H> Places<H> {
    pub fn new(size: usize) -> Places<H> {
        Places {
            size,
            held: HashMap::new(),
            idle: [BTreeMap::new(), BTreeMap::new()],
            of_others: 0,
            shares: HashMap::new(),
            numbers: 0,
            turns: 0,
        }
    }

    pub fn held(&self) -> usize {
        self.held.len()
    }

    #[cfg(test)]
    pub fn trusted(&self) -> usize {
        self.held.len() - self.of_others
    }

    pub fn take(&mut self, uid: u32, sharer: Option<Sharer>) -> (Result<u64, Full>, Vec<Idlest<H>>) {
        let spare = self.size / SPARE;
        let others = self.size.saturating_sub(KEPT_FOR_TRUSTED);
        let share = (others / SHARE).max(1);
        let all = self.held.len();
        let own = sharer.map_or(0, |sharer| {
            self.shares.get(&sharer).map_or(0, |share| share.taken)
        });

        let past = |taken: usize, most: usize| (taken + 1).saturating_sub(most).min(AT_ONCE);
        let crowded = [
            sharer.map(|sharer| (Among::Sharer(sharer), past(own, share / 2))),
            sharer.map(|_| (Among::Others, past(self.of_others, others.saturating_sub(spare)))),
            Some((Among::All, past(all, self.size.saturating_sub(spare)))),
        ];
        let mut idlest = Vec::new();
        for (among, past) in crowded.into_iter().flatten() {
            while idlest.len() < past
                && let Some(idle) = self.idlest(among)
            {
                idlest.push(idle);
            }
        }

        let full = match sharer {
            Some(Sharer::User(_)) if own >= share => Some(Full::User),
            Some(Sharer::Strangers) if own >= share => Some(Full::Strangers),
            Some(_) if self.of_others >= others => Some(Full::Others),
            _ if all >= self.size => Some(Full::Every),
            _ => None,
        };
        if let Some(full) = full {
            return (Err(full), idlest);
        }
        self.numbers += 1;
        let held = Held {
            uid,
            sharer,
            owed: false,
            at: At::New,
            handle: None,
        };
        self.held.insert(self.numbers, held);
        if let Some(sharer) = sharer {
            self.of_others += 1;
            self.shares.entry(sharer).or_default().taken += 1;
        }
        (Ok(self.numbers), idlest)
    }

    fn idlest(&mut self, among: Among) -> Option<Idlest<H>> {
        let first = |idle: &BTreeMap<u64, u64>| idle.first_key_value().map(|(turn, number)| (*turn, *number));
        let owed = |number: &u64| self.held.get(number).is_some_and(|held| held.owed);
        let (turn, number) = match among {
            Among::Owed(sharer) => {
                let mut idle = self.shares.get(&sharer)?.idle.iter();
                idle.find(|(_, number)| owed(number))
                    .map(|(turn, number)| (*turn, *number))?
            }
            Among::Sharer(sharer) => first(&self.shares.get(&sharer)?.idle)?,
            Among::Others => first(&self.idle[0])?,
            Among::All => first(&self.idle[0])
                .into_iter()
                .chain(first(&self.idle[1]))
                .min()?,
        };
        let held = self.held.get_mut(&number)?;
        self.idle[usize::from(held.sharer.is_none())].remove(&turn);
        if let Some(share) = held.sharer.and_then(|sharer| self.shares.get_mut(&sharer)) {
            share.idle.remove(&turn);
        }
        held.at = At::Closing;
        let (uid, handle) = (held.uid, held.handle.take()?);
        Some(Idlest { uid, handle })
    }

    pub fn asks(&mut self, number: u64, handle: impl FnOnce() -> H) -> bool {
        let Some(held) = self.held.get_mut(&number) else {
            return false;
        };
        match held.at {
            At::New => held.handle = Some(handle()),
            At::Idle(turn) => {
                self.idle[usize::from(held.sharer.is_none())].remove(&turn);
                if let Some(share) = held.sharer.and_then(|sharer| self.shares.get_mut(&sharer)) {
                    share.idle.remove(&turn);
                    share.owed -= usize::from(mem::take(&mut held.owed));
                }
            }
            At::Asking | At::Waiting => return true,
            At::Closing => return false,
        }
        held.at = At::Asking;
        true
    }

    pub fn waits(&mut self, number: u64) -> (bool, Option<Idlest<H>>) {
        let sharer = match self.held.get(&number) {
            Some(held) if held.at == At::Asking => held.sharer,
            _ => return (false, None),
        };
        let owed = sharer.map_or(0, |sharer| self.shares.get(&sharer).map_or(0, |share| share.owed));
        let idlest = match sharer {
            Some(sharer) if owed >= OWED / 2 => self.idlest(Among::Owed(sharer)),
            _ => None,
        };
        if owed >= OWED {
            return (false, idlest);
        }
        if let Some(held) = self.held.get_mut(&number) {
            held.at = At::Waiting;
            if let Some(share) = sharer.and_then(|sharer| self.shares.get_mut(&sharer)) {
                held.owed = true;
                share.owed += 1;
            }
        }
        (true, idlest)
    }

    pub fn answered(&mut self, number: u64, length: usize) {
        let Some(held) = self.held.get_mut(&number) else {
            return;
        };
        if !matches!(held.at, At::Asking | At::Waiting) {
            return;
        }
        self.turns += 1;
        held.at = At::Idle(self.turns);
        self.idle[usize::from(held.sharer.is_none())].insert(self.turns, number);
        if let Some(share) = held.sharer.and_then(|sharer| self.shares.get_mut(&sharer)) {
            share.idle.insert(self.turns, number);
            let owed = length > LONG;
            share.owed = share.owed + usize::from(owed) - usize::from(mem::replace(&mut held.owed, owed));
        }
    }

    pub fn closed(&mut self, number: u64) {
        let Some(held) = self.held.remove(&number) else {
            return;
        };
        let idle = match held.at {
            At::Idle(turn) => Some(turn),
            _ => None,
        };
        self.of_others -= usize::from(held.sharer.is_some());
        if let Some(turn) = idle {
            self.idle[usize::from(held.sharer.is_none())].remove(&turn);
        }
        if let Some(Entry::Occupied(mut share)) = held.sharer.map(|sharer| self.shares.entry(sharer)) {
            let of = share.get_mut();
            of.taken -= 1;
            of.owed -= usize::from(held.owed);
            if let Some(turn) = idle {
                of.idle.remove(&turn);
            }
            if of.taken == 0 {
                share.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEAST: usize = 992;
    const MOST: usize = 16352;
    const LONGER: usize = (64 << 10) + 1;

    fn sharer(uid: u32) -> Option<Sharer> {
        (uid != 0).then_some(Sharer::User(uid))
    }

    fn new(places: &mut Places<usize>, uid: u32) -> u64 {
        let (number, idlest) = places.take(uid, sharer(uid));
        assert_eq!(idlest, []);
        number.unwrap()
    }

    fn idle(places: &mut Places<usize>, uid: u32, handle: usize) -> u64 {
        let number = new(places, uid);
        assert!(places.asks(number, || handle));
        places.answered(number, 0);
        number
    }

    fn closed_for(places: &mut Places<usize>, uid: u32) -> Vec<(u32, usize)> {
        let (number, idlest) = places.take(uid, sharer(uid));
        number.unwrap();
        idlest
            .into_iter()
            .map(|Idlest { uid, handle }| (uid, handle))
            .collect()
    }

    fn long_read(places: &mut Places<usize>, number: u64, handle: usize, length: usize) -> Option<usize> {
        assert!(places.asks(number, || handle));
        let (waits, idlest) = places.waits(number);
        assert!(waits);
        places.answered(number, length);
        idlest.map(|idlest| idlest.handle)
    }

    #[test]
    fn the_idlest_are_closed_where_under_a_64th_of_the_places_is_free() {
        let mut places = Places::new(LEAST);
        let held: Vec<u64> = (0..976).map(|n| idle(&mut places, 0, n)).collect();
        new(&mut places, 0);
        assert_eq!(closed_for(&mut places, 0), [(0, 0)]);
        assert_eq!(closed_for(&mut places, 0), [(0, 1), (0, 2)]);
        assert!(!places.asks(held[0], || unreachable!()));
        assert_eq!(places.waits(held[0]), (false, None));
        assert_eq!(places.held(), 979);

        held[..3].iter().for_each(|number| places.closed(*number));
        assert_eq!(places.held(), 976);
        new(&mut places, 0);
        assert!(places.asks(held[3], || unreachable!()));
        places.answered(held[3], 0);
        assert_eq!(closed_for(&mut places, 0), [(0, 4)]);
        places.closed(held[5]);
        assert_eq!(closed_for(&mut places, 0), [(0, 6)]);
        assert_eq!(closed_for(&mut places, 0), [(0, 7), (0, 8)]);
        assert!(places.asks(held[3], || unreachable!()));
    }

    #[test]
    fn a_place_is_held_until_its_connection_is_closed() {
        let mut places = Places::<usize>::new(LEAST);
        let held: Vec<u64> = (0..992).map(|_| new(&mut places, 0)).collect();
        assert_eq!(places.take(0, None), (Err(Full::Every), vec![]));
        assert!(places.asks(held[7], || 7));
        assert_eq!(places.waits(held[7]), (true, None));
        assert_eq!(places.take(0, None), (Err(Full::Every), vec![]));

        places.answered(held[7], 0);
        let idlest = vec![Idlest { uid: 0, handle: 7 }];
        assert_eq!(places.take(0, None), (Err(Full::Every), idlest));
        assert_eq!(places.take(0, None), (Err(Full::Every), vec![]));
        places.closed(held[7]);
        assert!(places.take(0, None).0.is_ok());
        assert_eq!(places.take(0, None), (Err(Full::Every), vec![]));
    }

    #[test]
    fn the_last_places_are_kept_for_root_and_the_daemon() {
        let mut places = Places::<usize>::new(LEAST);
        let others: Vec<u64> = (0..928).map(|n| new(&mut places, 1000 + n / 58)).collect();
        assert_eq!(places.take(2000, sharer(2000)), (Err(Full::Others), vec![]));
        let root: Vec<u64> = (0..64).map(|_| new(&mut places, 0)).collect();
        assert_eq!(places.take(0, None), (Err(Full::Every), vec![]));
        places.closed(root[0]);
        assert_eq!(places.take(2000, sharer(2000)), (Err(Full::Others), vec![]));
        new(&mut places, 0);
        places.closed(others[0]);
        new(&mut places, 0);
        assert_eq!(places.take(2000, sharer(2000)), (Err(Full::Every), vec![]));
        places.closed(others[1]);
        new(&mut places, 2000);
    }

    #[test]
    fn the_others_give_way_among_themselves_before_their_limit() {
        let mut places = Places::new(LEAST);
        idle(&mut places, 0, 5000);
        let others: Vec<u64> = (0..912)
            .map(|n| idle(&mut places, 1000 + n as u32 / 28, n))
            .collect();
        new(&mut places, 2000);
        assert_eq!(closed_for(&mut places, 2000), [(1000, 0)]);
        assert_eq!(closed_for(&mut places, 2000), [(1000, 1), (1000, 2)]);
        others[..3].iter().for_each(|number| places.closed(*number));
        assert_eq!(closed_for(&mut places, 0), []);

        for n in 0..63 {
            idle(&mut places, 0, 5001 + n);
        }
        assert_eq!(closed_for(&mut places, 0), [(0, 5000)]);
        assert_eq!(closed_for(&mut places, 2001), [(1000, 3), (1000, 4)]);
    }

    #[test]
    fn a_user_gives_way_to_itself_from_half_of_its_share() {
        let mut places = Places::new(LEAST);
        idle(&mut places, 0, 5000);
        idle(&mut places, 1001, 6000);
        let held: Vec<u64> = (0..28).map(|n| idle(&mut places, 1000, n)).collect();
        new(&mut places, 1000);
        assert_eq!(closed_for(&mut places, 1000), [(1000, 0)]);
        assert_eq!(closed_for(&mut places, 1000), [(1000, 1), (1000, 2)]);
        assert_eq!(closed_for(&mut places, 1001), []);
        places.closed(held[0]);
        places.closed(held[1]);
        assert_eq!(closed_for(&mut places, 1000), [(1000, 3)]);
    }

    #[test]
    fn how_many_places_a_user_holds() {
        let mut places = Places::<usize>::new(LEAST);
        let held: Vec<u64> = (0..58).map(|_| new(&mut places, 1000)).collect();
        assert_eq!(places.take(1000, sharer(1000)), (Err(Full::User), vec![]));
        new(&mut places, 1001);
        places.closed(held[0]);
        new(&mut places, 1000);

        let most = |size: usize| {
            let mut places = Places::<usize>::new(size);
            (0..)
                .take_while(|_| places.take(1000, sharer(1000)).0.is_ok())
                .count()
        };
        assert_eq!([64, 80, LEAST, MOST].map(most), [0, 1, 58, 1018]);
    }

    #[test]
    fn strangers_hold_one_share_whatever_their_uids() {
        let mut places = Places::<usize>::new(LEAST);
        let stranger = |places: &mut Places<usize>, uid: u32| places.take(uid, Some(Sharer::Strangers));
        let held: Vec<u64> = (0..58)
            .map(|n| stranger(&mut places, 100_000 + n).0.unwrap())
            .collect();
        assert_eq!(stranger(&mut places, 0), (Err(Full::Strangers), vec![]));
        assert_eq!(stranger(&mut places, 200_000), (Err(Full::Strangers), vec![]));
        new(&mut places, 100_000);
        new(&mut places, 0);
        places.closed(held[0]);
        assert!(stranger(&mut places, 0).0.is_ok());
        assert_eq!(stranger(&mut places, 100_000), (Err(Full::Strangers), vec![]));
    }

    #[test]
    fn strangers_give_way_to_one_another_from_half_of_their_share() {
        let mut places = Places::new(LEAST);
        idle(&mut places, 100_000, 6000);
        let stranger = |places: &mut Places<usize>, uid: u32| {
            let (number, idlest) = places.take(uid, Some(Sharer::Strangers));
            (number.unwrap(), idlest)
        };
        for n in 0..28 {
            let (number, idlest) = stranger(&mut places, 100_000 + n as u32);
            assert_eq!(idlest, []);
            assert!(places.asks(number, || n));
            places.answered(number, 0);
        }
        assert_eq!(stranger(&mut places, 0).1, []);
        let closed = |uid, handle| Idlest { uid, handle };
        assert_eq!(stranger(&mut places, 0).1, [closed(100_000, 0)]);
        assert_eq!(
            stranger(&mut places, 950).1,
            [closed(100_001, 1), closed(100_002, 2)]
        );
        assert_eq!(closed_for(&mut places, 100_000), []);
    }

    #[test]
    fn a_trusted_connection_counts_in_no_share() {
        let mut places = Places::new(LEAST);
        let user = |places: &mut Places<usize>| places.take(0, Some(Sharer::User(0)));
        let held: Vec<u64> = (0..58).map(|_| user(&mut places).0.unwrap()).collect();
        assert_eq!(user(&mut places), (Err(Full::User), vec![]));
        for n in 0..3 {
            let trusted = places.take(0, None).0.unwrap();
            assert_eq!(long_read(&mut places, trusted, n, LONGER), None);
            assert!(places.asks(trusted, || unreachable!()));
            places.closed(trusted);
        }
        assert_eq!(user(&mut places), (Err(Full::User), vec![]));
        places.closed(held[0]);
        assert!(user(&mut places).0.is_ok());
        assert_eq!(user(&mut places), (Err(Full::User), vec![]));
    }

    #[test]
    fn how_many_long_answers_a_user_is_owed() {
        let mut places = Places::new(MOST);
        let held: Vec<u64> = (0..96).map(|_| new(&mut places, 1000)).collect();
        let other = new(&mut places, 1001);
        for (n, number) in held[..32].iter().enumerate() {
            assert_eq!(long_read(&mut places, *number, n, LONGER), None);
        }
        for (n, number) in held[32..64].iter().enumerate() {
            assert!(places.asks(*number, || 32 + n));
            assert_eq!(
                places.waits(*number),
                (true, Some(Idlest { uid: 1000, handle: n }))
            );
        }
        assert!(places.asks(held[64], || 64));
        assert_eq!(places.waits(held[64]), (false, None));
        assert_eq!(long_read(&mut places, other, 100, LONGER), None);

        places.closed(held[0]);
        assert_eq!(places.waits(held[64]), (true, None));
        assert!(places.asks(held[65], || 65));
        assert_eq!(places.waits(held[65]), (false, None));
        places.answered(held[32], 64 << 10);
        assert_eq!(places.waits(held[65]), (true, None));
        places.answered(held[33], LONGER);
        assert!(places.asks(held[66], || 66));
        assert_eq!(
            places.waits(held[66]),
            (
                false,
                Some(Idlest {
                    uid: 1000,
                    handle: 33
                })
            )
        );
        assert!(places.asks(held[32], || unreachable!()));
        assert_eq!(places.waits(held[32]), (false, None));

        for n in 0..65 {
            let number = new(&mut places, 0);
            assert_eq!(long_read(&mut places, number, n, LONGER), None);
        }
    }
}
