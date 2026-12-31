// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::fmt::{Display, Write};
use std::hash::Hash;
use std::str::FromStr;

use truenas_ds_cache::{Cache, Case, Error, Group, Identity, NameMatch, Page, Snapshot, User};
use truenas_dsd_client::wire::{
    self, Answer, Call, Domain, Key, LENGTH, Outcome, PageWriter, REPLY_MAX, Range, Refusal, Reply, Request,
};

const PAGE_MAX: usize = 1000;
const PAGE_BYTES: usize = 1 << 20;
const AT_ONCE: usize = 2;
const TEXT: usize = 64;

#[derive(Debug)]
pub enum Refused {
    Request(Refusal, String),
    Cache(Error),
}

impl From<Error> for Refused {
    fn from(err: Error) -> Refused {
        match err {
            Error::Ambiguous { matches, .. } => Refused::Request(
                Refusal::Ambiguous,
                format!(
                    "several names differ from the name in case alone: {}",
                    matches.join(", ")
                ),
            ),
            err => Refused::Cache(err),
        }
    }
}

pub fn unavailable() -> Refused {
    let reason = "no build of the cache has been kept yet";
    Refused::Request(Refusal::Unavailable, reason.to_owned())
}

fn too_large(what: &str) -> Refused {
    let reason = format!(
        "{what} takes more than the {} MiB that a reply holds",
        REPLY_MAX >> 20
    );
    Refused::Request(Refusal::TooLarge, reason)
}

#[derive(Debug)]
pub struct Queue<K, T> {
    waiting: HashMap<K, VecDeque<T>>,
    turns: VecDeque<K>,
    under_way: usize,
}

impl<K: Copy + Eq + Hash, T> Queue<K, T> {
    pub fn new() -> Queue<K, T> {
        Queue {
            waiting: HashMap::new(),
            turns: VecDeque::new(),
            under_way: 0,
        }
    }

    pub fn push(&mut self, of: K, read: T) {
        match self.waiting.entry(of) {
            Entry::Occupied(mut held) => held.get_mut().push_back(read),
            Entry::Vacant(free) => {
                free.insert(VecDeque::from([read]));
                self.turns.push_back(of);
            }
        }
    }

    pub fn begin(&mut self) -> Option<(K, T)> {
        if self.under_way == AT_ONCE {
            return None;
        }
        let of = self.turns.pop_front()?;
        let read = self.waiting.get_mut(&of)?.pop_front()?;
        self.under_way += 1;
        Some((of, read))
    }

    pub fn ended(&mut self, of: K) {
        self.under_way -= 1;
        match self.waiting.get(&of) {
            Some(reads) if !reads.is_empty() => self.turns.push_back(of),
            _ => {
                self.waiting.remove(&of);
            }
        }
    }

    pub fn clear(&mut self) -> Vec<T> {
        let waiting = self.waiting.values_mut();
        let cleared = waiting.flat_map(|reads| reads.drain(..)).collect();
        for of in self.turns.drain(..) {
            self.waiting.remove(&of);
        }
        cleared
    }
}

#[derive(Debug)]
pub struct Answered {
    pub reply: Vec<u8>,
    pub nothing: bool,
}

pub fn long(call: &Call<'_>) -> bool {
    match call {
        Call::Domains | Call::User(_) | Call::UserGids(_) => false,
        Call::Group(_) | Call::Users(_) | Call::Groups(_) => true,
    }
}

pub fn answer(cache: &Cache, request: &Request<'_>) -> Result<Answered, Refused> {
    let id = request.head.id;
    cache.read(|snapshot| {
        let mut texts = Texts::new();
        let mut nothing = false;
        let reply = match request.call {
            Call::Domains => {
                let names = snapshot.domains()?;
                let domains = names.iter().map(|name| Domain { name }).collect();
                whole(id, Answer::Domains(domains))
            }
            Call::User(key) => {
                let found = user(snapshot, key)?;
                nothing = found.is_none();
                whole(id, Answer::User(found.map(|user| texts.user(user))))
            }
            Call::Group(key) => {
                let found = group(snapshot, key)?;
                nothing = found.is_none();
                whole(id, Answer::Group(found.map(|group| texts.group(group))))
            }
            Call::Users(range) => {
                let entries = snapshot.users(&page(&range))?;
                listed(PageWriter::users(id), &range, "user", entries, |page, user| {
                    let name = user.name;
                    Ok((name, page.push(&texts.user(user))?))
                })
            }
            Call::Groups(range) => {
                let entries = snapshot.groups(&page(&range))?;
                listed(PageWriter::groups(id), &range, "group", entries, |page, group| {
                    let name = group.name;
                    Ok((name, page.push(&texts.group(group))?))
                })
            }
            Call::UserGids(key) => {
                let found = user(snapshot, key)?;
                nothing = found.is_none();
                let gids = match found {
                    Some(user) => Some(gids(user.gid, snapshot.gids_of(user.name)?)),
                    None => None,
                };
                whole(id, Answer::UserGids(gids))
            }
        }?;
        Ok(Answered { reply, nothing })
    })
}

fn user<'t>(snapshot: &Snapshot<'t>, key: Key<'_>) -> Result<Option<User<&'t str>>, Refused> {
    Ok(match key {
        Key::Name(name) => {
            let found = snapshot.user_by_name_matched(name, Case::Daemon)?;
            confirmed(found, |user| &user.identity)?
        }
        Key::Id(uid) => snapshot.user_by_uid(uid)?,
        Key::Sid(sid) => snapshot.user_by_sid(&parsed(sid)?)?,
        Key::Uuid(uuid) => snapshot.user_by_uuid(&parsed(uuid)?)?,
    })
}

fn group<'t>(snapshot: &Snapshot<'t>, key: Key<'_>) -> Result<Option<Group<&'t str>>, Refused> {
    Ok(match key {
        Key::Name(name) => {
            let found = snapshot.group_by_name_matched(name, Case::Daemon)?;
            confirmed(found, |group| &group.identity)?
        }
        Key::Id(gid) => snapshot.group_by_gid(gid)?,
        Key::Sid(sid) => snapshot.group_by_sid(&parsed(sid)?)?,
        Key::Uuid(uuid) => snapshot.group_by_uuid(&parsed(uuid)?)?,
    })
}

fn gids(primary: u32, listing: Vec<u32>) -> Vec<u32> {
    let others = listing.into_iter().filter(|gid| *gid != primary);
    [primary].into_iter().chain(others).collect()
}

fn parsed<T: FromStr<Err: Display>>(text: &str) -> Result<T, Refused> {
    text.parse()
        .map_err(|err: T::Err| Refused::Request(Refusal::BadArgument, err.to_string()))
}

fn confirmed<T>(
    found: Option<(T, NameMatch)>,
    identity: impl Fn(&T) -> &Identity,
) -> Result<Option<T>, Refused> {
    match found {
        Some((entry, NameMatch::Folded)) if matches!(identity(&entry), Identity::Ad { .. }) => {
            let reason =
                "the name matches an entry beyond ASCII case, which no domain controller has confirmed";
            Err(Refused::Request(Refusal::Unconfirmed, reason.to_owned()))
        }
        found => Ok(found.map(|(entry, _)| entry)),
    }
}

fn limit(range: &Range<'_>) -> usize {
    match range.limit {
        0 => PAGE_MAX,
        limit => PAGE_MAX.min(limit as usize),
    }
}

fn page<'a>(range: &Range<'a>) -> Page<'a> {
    Page {
        after: (!range.after.is_empty()).then_some(range.after),
        prefix: range.prefix,
        limit: limit(range) + 1,
    }
}

fn listed<'t, T, E>(
    mut page: PageWriter<T>,
    range: &Range<'_>,
    kind: &str,
    entries: impl Iterator<Item = truenas_ds_cache::Result<E>>,
    mut push: impl FnMut(&mut PageWriter<T>, E) -> truenas_ds_cache::Result<(&'t str, bool)>,
) -> Result<Vec<u8>, Refused> {
    let limit = limit(range);
    let mut last = None;
    for entry in entries {
        let entry = entry?;
        if page.entries() == limit || page.size() >= PAGE_BYTES {
            return ended(page, last);
        }
        match push(&mut page, entry)? {
            (name, true) => last = Some(name),
            (_, false) if page.entries() > 0 => return ended(page, last),
            (name, false) => return Err(too_large(&format!("the {kind} {name}"))),
        }
    }
    ended(page, None)
}

fn ended<T>(page: PageWriter<T>, next: Option<&str>) -> Result<Vec<u8>, Refused> {
    Ok(page.finish(next).map_err(Error::from)?)
}

fn whole(id: u32, answer: Answer<'_>) -> Result<Vec<u8>, Refused> {
    let reply = Reply::to(id, Outcome::Answer(answer));
    let size = wire::size(&reply).map_err(Error::from)?;
    if size > REPLY_MAX {
        return Err(too_large(&match &reply.outcome {
            Outcome::Answer(Answer::User(Some(user))) => format!("the user {}", user.name),
            Outcome::Answer(Answer::Group(Some(group))) => format!("the group {}", group.name),
            _ => "the answer".to_owned(),
        }));
    }
    let mut bytes = Vec::with_capacity(LENGTH + size);
    wire::encode(&reply, &mut bytes).map_err(Error::from)?;
    Ok(bytes)
}

struct Texts {
    sid: String,
    uuid: String,
}

impl Texts {
    fn new() -> Texts {
        Texts {
            sid: String::with_capacity(TEXT),
            uuid: String::with_capacity(TEXT),
        }
    }

    fn user<'a>(&'a mut self, user: User<&'a str>) -> wire::User<'a> {
        let (sid, uuid) = self.of(&user.identity);
        wire::User {
            domain: user.domain,
            name: user.name,
            uid: user.uid,
            gid: user.gid,
            gecos: user.gecos,
            home: user.home,
            shell: user.shell,
            display_name: user.display_name,
            principal: user.principal,
            sid,
            uuid,
        }
    }

    fn group<'a>(&'a mut self, group: Group<&'a str>) -> wire::Group<'a> {
        let (sid, uuid) = self.of(&group.identity);
        wire::Group {
            domain: group.domain,
            name: group.name,
            gid: group.gid,
            sid,
            uuid,
            members: group.members,
        }
    }

    fn of(&mut self, identity: &Identity) -> (Option<&str>, Option<&str>) {
        (
            written(&mut self.sid, identity.sid()),
            written(&mut self.uuid, identity.uuid()),
        )
    }
}

fn written(text: &mut String, value: Option<impl Display>) -> Option<&str> {
    let value = value?;
    text.clear();
    write!(text, "{value}").ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use truenas_ds_cache::{Sid, Uuid};

    use super::*;

    const LDAP: Identity = Identity::Ldap { entry_uuid: None };

    #[test]
    fn users_take_turns() {
        let mut queue = Queue::new();
        for read in ["a1", "a2", "a3"] {
            queue.push(1000, read);
        }
        assert_eq!(queue.begin(), Some((1000, "a1")));
        assert_eq!(queue.begin(), None);
        queue.push(1001, "b1");
        queue.push(1002, "c1");
        queue.push(1001, "b2");
        assert_eq!(queue.begin(), Some((1001, "b1")));
        assert_eq!(queue.begin(), None);
        queue.ended(1000);
        assert_eq!(queue.begin(), Some((1002, "c1")));
        assert_eq!(queue.begin(), None);
        queue.ended(1002);
        assert_eq!(queue.begin(), Some((1000, "a2")));
        queue.ended(1001);
        assert_eq!(queue.begin(), Some((1001, "b2")));
        queue.ended(1000);
        queue.ended(1001);
        assert_eq!(queue.begin(), Some((1000, "a3")));
        assert_eq!(queue.begin(), None);
        queue.ended(1000);
        assert!(queue.waiting.is_empty() && queue.turns.is_empty());
        assert_eq!(queue.under_way, 0);
    }

    #[test]
    fn a_cleared_queue_goes_on() {
        let mut queue = Queue::new();
        for read in ["a1", "a2"] {
            queue.push(1000, read);
        }
        queue.push(1001, "b1");
        assert_eq!(queue.begin(), Some((1000, "a1")));
        let mut cleared = queue.clear();
        cleared.sort_unstable();
        assert_eq!(cleared, ["a2", "b1"]);
        queue.push(1000, "a3");
        queue.push(1001, "b2");
        assert_eq!(queue.begin(), Some((1001, "b2")));
        assert_eq!(queue.begin(), None);
        queue.ended(1000);
        assert_eq!(queue.begin(), Some((1000, "a3")));
    }

    /// `dsd_range` and `dsd_users_page` of `truenas_dsd.x`: a limit of 0 asks for as many as may be, an empty
    /// `after` for the first page, and whether a page has a next one takes the entry behind it.
    #[test]
    fn what_a_range_asks_for() {
        let asked = |after, limit| {
            let range = Range {
                after,
                prefix: "a",
                limit,
            };
            let Page { after, prefix, limit } = page(&range);
            (after, prefix, limit)
        };
        assert_eq!(asked("", 0), (None, "a", 1001));
        assert_eq!(asked("ann", 1), (Some("ann"), "a", 2));
        assert_eq!(asked("ann", 1000), (Some("ann"), "a", 1001));
        assert_eq!(asked("ann", u32::MAX), (Some("ann"), "a", 1001));
    }

    /// `dsd_gids` of `truenas_dsd.x`: the gid of the primary group comes first and once, and the gids of the
    /// groups that list the user follow it in their order.
    #[test]
    fn the_gids_of_a_user() {
        assert_eq!(gids(3001, vec![2, 3001, 3005]), [3001, 2, 3005]);
        assert_eq!(gids(3001, vec![2, 3005]), [3001, 2, 3005]);
        assert_eq!(gids(3001, vec![3001]), [3001]);
        assert_eq!(gids(0, Vec::new()), [0]);
    }

    /// `dsd_user` and `dsd_group` of `truenas_dsd.x`. [MS-DTYP] 2.3.4.2 has the first three fields of a GUID
    /// in a packet little-endian, and 2.4.2.1 gives the text of a SID.
    #[test]
    fn the_members_of_an_entry() {
        let identity = Identity::Ad {
            sid: "S-1-5-21-1-2-3-1104".parse().unwrap(),
            guid: [
                0xae, 0x4f, 0x1d, 0xf8, 0xec, 0x7d, 0xd0, 0x11, 0xa7, 0x65, 0x00, 0xa0, 0xc9, 0x1e, 0x6b,
                0xf6,
            ],
            history: Vec::new(),
        };
        let user = User {
            domain: "ad.example",
            name: "AD\\alice",
            uid: 11104,
            gid: 10513,
            gecos: "Alice",
            home: "/var/empty",
            shell: "/usr/sbin/nologin",
            display_name: Some("Alice Liddell"),
            principal: Some("alice@AD.EXAMPLE"),
            identity,
        };
        let mut texts = Texts::new();
        let expected = wire::User {
            domain: "ad.example",
            name: "AD\\alice",
            uid: 11104,
            gid: 10513,
            gecos: "Alice",
            home: "/var/empty",
            shell: "/usr/sbin/nologin",
            display_name: Some("Alice Liddell"),
            principal: Some("alice@AD.EXAMPLE"),
            sid: Some("S-1-5-21-1-2-3-1104"),
            uuid: Some("f81d4fae-7dec-11d0-a765-00a0c91e6bf6"),
        };
        assert_eq!(texts.user(user), expected);
        let group = Group {
            domain: "ldap.example",
            name: "staff",
            gid: 3001,
            members: vec!["alice", "bob"],
            identity: LDAP,
        };
        let expected = wire::Group {
            domain: "ldap.example",
            name: "staff",
            gid: 3001,
            sid: None,
            uuid: None,
            members: vec!["alice", "bob"],
        };
        assert_eq!(texts.group(group), expected);
    }

    /// `dsd_status` of `truenas_dsd.x`.
    #[test]
    fn why_a_read_is_refused() {
        let refused = |refused| match refused {
            Refused::Request(refusal, reason) => (refusal, reason),
            Refused::Cache(err) => panic!("{err}"),
        };
        let matches = vec!["ann".to_owned(), "Ann".to_owned()];
        let name = "ANN".to_owned();
        assert_eq!(
            refused(Error::Ambiguous { name, matches }.into()),
            (
                Refusal::Ambiguous,
                "several names differ from the name in case alone: ann, Ann".to_owned()
            )
        );
        assert_eq!(
            refused(parsed::<Uuid>("ann").unwrap_err()),
            (Refusal::BadArgument, "\"ann\" is not a UUID".to_owned())
        );
        assert_eq!(refused(parsed::<Sid>("ann").unwrap_err()).0, Refusal::BadArgument);
        let failed = Error::Record("no user");
        assert!(matches!(Refused::from(failed), Refused::Cache(Error::Record(_))));
    }

    /// `DSD_REPLY_MAX` and `DSD_TOO_LARGE` of `truenas_dsd.x`.
    ///
    /// The reply to a lookup takes vers, id, status, op and the presence of the group, which are 20 bytes.
    /// The group takes its domain and its name in 8 bytes each, its gid, the absence of its sid and of its
    /// uuid and the count of its members in 4 each, and a member behind 4. A page takes the count of its
    /// entries where a lookup has the presence, and a `next` of one letter in 12 more.
    #[test]
    fn an_answer_that_no_reply_holds() {
        fn group<'a>(name: &'a str, members: Vec<&'a str>) -> wire::Group<'a> {
            wire::Group {
                domain: "d",
                name,
                gid: 3001,
                sid: None,
                uuid: None,
                members,
            }
        }
        fn too_large<T: std::fmt::Debug>(refused: Result<T, Refused>) -> String {
            match refused {
                Err(Refused::Request(Refusal::TooLarge, reason)) => reason,
                other => panic!("{other:?}"),
            }
        }
        let reason = "the group g takes more than the 64 MiB that a reply holds";
        let room = REPLY_MAX - 20 - 8 - 8 - 4 - 4 - 4 - 4 - 4;
        let member = "m".repeat(room + 1);

        let reply = whole(7, Answer::Group(Some(group("g", vec![&member[..room]])))).unwrap();
        assert_eq!(reply.len(), LENGTH + REPLY_MAX);
        drop(reply);
        let larger = Answer::Group(Some(group("g", vec![&member[..]])));
        assert_eq!(too_large(whole(7, larger)), reason);
        let names = vec![Domain { name: &member[..] }; 2];
        let reason_of_domains = "the answer takes more than the 64 MiB that a reply holds";
        assert_eq!(too_large(whole(7, Answer::Domains(names))), reason_of_domains);

        let page = |groups: Vec<wire::Group<'_>>| {
            let entries = groups.into_iter().map(Ok);
            let push = |page: &mut PageWriter<wire::Group<'static>>, group: wire::Group<'_>| {
                let name: &'static str = if group.name == "g" { "g" } else { "a" };
                Ok((name, page.push(&group)?))
            };
            listed(PageWriter::groups(7), &Range::default(), "group", entries, push)
        };
        let small = || group("a", vec!["m"]);
        let fits = || group("g", vec![&member[..room - 12]]);
        let reply = page(vec![small(), fits(), small()]).unwrap();
        let decoded: Reply<'_> = wire::decode(&reply[LENGTH..]).unwrap();
        let Outcome::Answer(Answer::Groups(held)) = decoded.outcome else {
            panic!("{decoded:?}");
        };
        assert_eq!((held.entries, held.next), (vec![small()], Some("a")));

        let reply = page(vec![fits(), small()]).unwrap();
        assert_eq!(reply.len(), LENGTH + REPLY_MAX);
        drop(reply);
        let larger = || group("g", vec![&member[..room - 11]]);
        assert_eq!(too_large(page(vec![larger(), small()])), reason);
        assert_eq!(too_large(page(vec![larger()])), reason);
    }

    /// The doc of `NameMatch`: a match of an Active Directory entry through the fold is answered only once a
    /// DC has resolved the name to the entry's SID, which this daemon does not ask of one.
    #[test]
    fn a_match_through_the_fold() {
        let ad = Identity::Ad {
            sid: "S-1-5-21-1-2-3-1104".parse().unwrap(),
            guid: [0; 16],
            history: Vec::new(),
        };
        let found = |identity: &Identity, matched| {
            confirmed(Some((identity.clone(), matched)), |identity| identity).map_err(|refused| match refused
            {
                Refused::Request(refusal, _) => refusal,
                Refused::Cache(err) => panic!("{err}"),
            })
        };
        assert_eq!(found(&ad, NameMatch::Folded), Err(Refusal::Unconfirmed));
        assert_eq!(found(&ad, NameMatch::AsciiCase), Ok(Some(ad.clone())));
        assert_eq!(found(&ad, NameMatch::Exact), Ok(Some(ad.clone())));
        assert_eq!(found(&LDAP, NameMatch::Folded), Ok(Some(LDAP)));
        assert!(
            confirmed::<Identity>(None, |identity| identity)
                .unwrap()
                .is_none()
        );
    }
}
