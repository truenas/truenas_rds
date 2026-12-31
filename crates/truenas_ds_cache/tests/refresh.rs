// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! Builds and refreshes of a generic LDAP domain against a scripted directory that changes between runs and
//! answers a read of changes by `entryCSN`.

mod common;

use std::borrow::Cow;
use std::net::TcpListener;
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::thread;

use truenas_ds_cache::config::{Config, Secrets};
use truenas_ds_cache::{Cache, Case, Error, Page, Pass, PassedOver, Report, Uuid};
use truenas_ldap::client::Loop;
use truenas_ldap::extended::PagedResults;
use truenas_ldap::{Filter, LdapResult, Message, Op, PartialAttribute, ResultCode, SearchResultEntry};
use truenas_mdb::{Db, Env, EnvOptions};
use truenas_testkit::ber_message;
use truenas_testkit::event_loop::{new_loop, wait};

use common::send;

const PEOPLE: &str = "ou=people,dc=ds,dc=test";
const GROUPS: &str = "ou=groups,dc=ds,dc=test";

#[derive(Clone)]
struct Held {
    dn: String,
    attributes: Vec<(&'static str, Vec<String>)>,
}

impl Held {
    fn csn(&self) -> &str {
        self.attributes
            .iter()
            .find(|(name, _)| *name == "entryCSN")
            .map_or("", |(_, values)| values[0].as_str())
    }
}

#[derive(Default)]
struct Directory {
    users: Vec<Held>,
    groups: Vec<Held>,
    walks: usize,
}

type Shared = Arc<Mutex<Directory>>;

fn csn(time: &str) -> String {
    format!("{time}.000000Z#000000#000#000000")
}

fn user(uid: &str, number: u32, uuid: &str, time: &str) -> Held {
    Held {
        dn: format!("uid={uid},{PEOPLE}"),
        attributes: vec![
            ("uid", vec![uid.to_owned()]),
            ("uidNumber", vec![number.to_string()]),
            ("gidNumber", vec![number.to_string()]),
            ("entryUUID", vec![uuid.to_owned()]),
            ("entryCSN", vec![csn(time)]),
        ],
    }
}

fn group(cn: &str, gid: u32, members: &[&str], uuid: &str, time: &str) -> Held {
    Held {
        dn: format!("cn={cn},{GROUPS}"),
        attributes: vec![
            ("cn", vec![cn.to_owned()]),
            ("gidNumber", vec![gid.to_string()]),
            (
                "member",
                members.iter().map(|uid| format!("uid={uid},{PEOPLE}")).collect(),
            ),
            ("entryUUID", vec![uuid.to_owned()]),
            ("entryCSN", vec![csn(time)]),
        ],
    }
}

/// RFC 4511 §4.5.1.7.6: the value of an `entryCSN>=` within the filter, whose CSNs order as their text does.
fn since(filter: &Filter<'_>) -> Option<String> {
    match filter {
        Filter::And(parts) => parts.iter().find_map(since),
        Filter::GreaterOrEqual(name, value) if name.eq_ignore_ascii_case("entryCSN") => {
            Some(String::from_utf8_lossy(value).into_owned())
        }
        _ => None,
    }
}

fn serve(listener: TcpListener, directory: Shared) {
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            while let Some(bytes) = ber_message(&mut stream) {
                let message = Message::decode(&bytes).unwrap();
                let Op::SearchRequest(search) = &message.op else {
                    assert!(matches!(message.op, Op::UnbindRequest), "{:?}", message.op);
                    break;
                };
                let after = since(&search.filter);
                let entries = {
                    let mut held = directory.lock().unwrap();
                    if search.attributes.len() == 1 && search.attributes[0] == "entryUUID" {
                        held.walks += 1;
                    }
                    match &search.base[..] {
                        PEOPLE => held.users.clone(),
                        GROUPS => held.groups.clone(),
                        other => panic!("a search under {other}"),
                    }
                };
                let wanted: Vec<String> = search
                    .attributes
                    .iter()
                    .map(|name| name.to_ascii_lowercase())
                    .collect();
                for entry in entries {
                    if after.as_deref().is_some_and(|after| entry.csn() < after) {
                        continue;
                    }
                    let attributes = entry
                        .attributes
                        .iter()
                        .filter(|(name, _)| wanted.contains(&name.to_ascii_lowercase()))
                        .map(|(name, values)| PartialAttribute {
                            name: Cow::Borrowed(*name),
                            values: values
                                .iter()
                                .map(|value| Cow::Owned(value.as_bytes().to_vec()))
                                .collect(),
                        })
                        .collect();
                    let found = Op::SearchResultEntry(SearchResultEntry {
                        dn: Cow::Owned(entry.dn.clone()),
                        attributes,
                    });
                    send(&mut stream, message.id, found, Vec::new());
                }
                let done = Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS));
                let paged = PagedResults {
                    size: 0,
                    cookie: Cow::Borrowed(&b""[..]),
                }
                .control(false);
                send(&mut stream, message.id, done, vec![paged]);
            }
        }
    });
}

struct Scripted {
    lp: Loop,
    directory: Shared,
    port: u16,
    dir: tempfile::TempDir,
}

fn scripted() -> Option<Scripted> {
    let lp = new_loop()?;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let directory: Shared = Arc::default();
    serve(listener, Arc::clone(&directory));
    let dir = tempfile::tempdir().unwrap();
    Some(Scripted {
        lp,
        directory,
        port,
        dir,
    })
}

impl Scripted {
    fn settings(&self, more: &str) -> Config {
        self.settings_under("rfc2307bis", more)
    }

    fn settings_under(&self, schema: &str, more: &str) -> Config {
        let text = format!(
            "[cache]\npath = {}\nverify = 0\n\n\
             [domain ds.test]\nkind = ldap\nuris = ldap://127.0.0.1:{}\nbase = dc=ds,dc=test\n\
             user_base = {PEOPLE}\ngroup_base = {GROUPS}\nschema = {schema}\n{more}",
            self.dir.path().join("cache").display(),
            self.port,
        );
        Config::parse(&text).unwrap()
    }

    fn run(&mut self, settings: &Config, refresh: bool) -> Report {
        let secrets = Rc::new(Secrets::default());
        let report: truenas_ds_cache::Result<Report> = wait(&mut self.lp, |lp, done| {
            if refresh {
                truenas_ds_cache::refresh(lp, settings, secrets, done);
            } else {
                truenas_ds_cache::build(lp, settings, secrets, done);
            }
        });
        report.unwrap_or_else(|err| panic!("the run: {err}"))
    }
}

const U1: &str = "11111111-1111-4111-8111-111111111111";
const U2: &str = "22222222-2222-4222-8222-222222222222";
const U3: &str = "33333333-3333-4333-8333-333333333333";
const G1: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

fn names(settings: &Config) -> Vec<String> {
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    Cache::open(&settings.cache.path)
        .unwrap()
        .users(&all)
        .unwrap()
        .into_iter()
        .map(|user| user.name)
        .collect()
}

/// The `ldap_mark` record in the crate doc: a refresh asks for what changed by the server's clock, so a
/// change on a server whose clock is years behind the cache's is read.
#[test]
fn a_change_on_a_server_behind_the_caches_clock() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![user("alice", 2001, U1, "20000101000000")];
        held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
    }
    let settings = scripted.settings("");
    assert_eq!(scripted.run(&settings, false).domains[0].pass, Pass::Whole);
    let mut alice = user("alice", 2001, U1, "20000101000010");
    alice.attributes.push(("gecos", vec!["Alice Liddell".to_owned()]));
    scripted.directory.lock().unwrap().users = vec![alice];
    let refreshed = scripted.run(&settings, true);
    assert_eq!(
        (refreshed.domains[0].pass, refreshed.domains[0].changed),
        (Pass::Changes, 1)
    );
    let cache = Cache::open(&settings.cache.path).unwrap();
    let held = cache.user_by_name("alice", Case::Sensitive).unwrap().unwrap();
    assert_eq!(held.gecos, "Alice Liddell");
}

/// The store in the crate doc: a derivation makes `memberships` of the groups that it keeps, so a refresh
/// that reads a group whose members changed gives each member's gids as the groups now list them.
#[test]
fn a_refresh_gives_the_gids_of_a_member_as_the_groups_now_list_it() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![
            user("alice", 2001, U1, "20000101000000"),
            user("bob", 2002, U2, "20000101000000"),
        ];
        held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
    }
    let settings = scripted.settings("");
    scripted.run(&settings, false);
    let cache = Cache::open(&settings.cache.path).unwrap();
    assert_eq!(cache.gids_of("alice").unwrap(), [3001]);
    assert_eq!(cache.gids_of("bob").unwrap(), [0u32; 0]);
    scripted.directory.lock().unwrap().groups = vec![group("staff", 3001, &["bob"], G1, "20000101000010")];
    let refreshed = scripted.run(&settings, true);
    assert_eq!(
        (refreshed.domains[0].pass, refreshed.domains[0].changed),
        (Pass::Changes, 1)
    );
    assert_eq!(cache.gids_of("alice").unwrap(), [0u32; 0]);
    assert_eq!(cache.gids_of("bob").unwrap(), [3001]);
}

/// The `domain_state` record in the crate doc: a refresh under settings other than those that a domain was
/// last read under reads it whole and derives it again, and the next refresh goes on from its mark.
#[test]
fn a_refresh_under_new_settings_reads_the_domain_whole() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![
            user("alice", 2001, U1, "20000101000000"),
            user("bob", 500, U2, "20000101000000"),
        ];
        held.groups = vec![group("staff", 3001, &["alice", "bob"], G1, "20000101000000")];
    }
    let strict = scripted.settings("");
    scripted.run(&strict, false);
    assert_eq!(names(&strict), ["alice"]);
    let lenient = scripted.settings("min_id = 100\n");
    let refreshed = scripted.run(&lenient, true);
    assert_eq!(
        (refreshed.domains[0].pass, refreshed.derived),
        (Pass::Whole, true)
    );
    assert_eq!(names(&lenient), ["alice", "bob"]);
    let again = scripted.run(&lenient, true);
    assert_eq!((again.domains[0].pass, again.derived), (Pass::Changes, false));
}

/// The `passed_over` record in the crate doc: an entry whose text holds a NUL is passed over and reported
/// while the build goes on, and a refresh that derives nothing reports what the last derivation passed over.
#[test]
fn an_entry_whose_text_holds_a_nul_is_passed_over() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    let mut mallory = user("mallory", 2002, U2, "20000101000000");
    mallory.attributes.push(("gecos", vec!["Mal\0lory".to_owned()]));
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![user("alice", 2001, U1, "20000101000000"), mallory];
        held.groups = vec![group("staff", 3001, &["alice", "mallory"], G1, "20000101000000")];
    }
    let settings = scripted.settings("");
    let passed_over = [PassedOver {
        entry: "mallory".to_owned(),
        reason: "its GECOS holds a NUL".to_owned(),
    }];
    let built = scripted.run(&settings, false);
    assert_eq!(built.domains[0].passed_over, passed_over);
    assert_eq!(names(&settings), ["alice"]);
    let cache = Cache::open(&settings.cache.path).unwrap();
    let staff = cache.group_by_name("staff", Case::Sensitive).unwrap().unwrap();
    assert_eq!(staff.members, ["alice"]);
    let refreshed = scripted.run(&settings, true);
    assert!(!refreshed.derived);
    assert_eq!(refreshed.domains[0].passed_over, passed_over);
}

/// The `passed_over` record in the crate doc: an entry whose DN holds a NUL is passed over and reported while
/// the build goes on, a refresh that meets it again reports it without deriving again, one that meets a new
/// such entry derives again to report it, and an entry that the mirror holds that a refresh reads with a NUL
/// in its DN is no longer served.
#[test]
fn an_entry_whose_dn_holds_a_nul_is_passed_over() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    let named = |uid: &str, number: u32, uuid: &str, time: &str, dn: &str| Held {
        dn: format!("uid={dn},{PEOPLE}"),
        ..user(uid, number, uuid, time)
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![
            user("alice", 2001, U1, "20000101000000"),
            named("mallory", 2002, U2, "20000101000000", "mal\0lory"),
        ];
        held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
    }
    let settings = scripted.settings("");
    let nul = |dn: &str| PassedOver {
        entry: format!("uid={dn},{PEOPLE}"),
        reason: "its DN holds a NUL".to_owned(),
    };
    let built = scripted.run(&settings, false);
    assert_eq!(built.domains[0].passed_over, [nul("mal\0lory")]);
    assert_eq!(names(&settings), ["alice"]);
    let again = scripted.run(&settings, true);
    assert!(!again.derived);
    assert_eq!(again.domains[0].passed_over, [nul("mal\0lory")]);
    let eve = named("eve", 2003, U3, "20000101000100", "e\0ve");
    scripted.directory.lock().unwrap().users.push(eve);
    let met = scripted.run(&settings, true);
    assert_eq!((met.domains[0].changed, met.derived), (0, true));
    assert_eq!(met.domains[0].passed_over, [nul("mal\0lory"), nul("e\0ve")]);
    scripted.directory.lock().unwrap().users[0] = named("alice", 2001, U1, "20000101000200", "al\0ice");
    let gone = scripted.run(&settings, true);
    assert_eq!((gone.domains[0].changed, gone.derived), (1, true));
    assert_eq!(
        gone.domains[0].passed_over,
        [nul("al\0ice"), nul("mal\0lory"), nul("e\0ve")]
    );
    assert_eq!(names(&settings), Vec::<String>::new());
    let cache = Cache::open(&settings.cache.path).unwrap();
    let staff = cache.group_by_name("staff", Case::Sensitive).unwrap().unwrap();
    assert_eq!(staff.members, Vec::<String>::new());
}

/// [`truenas_ds_cache::refresh`]: a refresh that runs once more with the check reports an entry whose DN
/// holds a NUL that its first run met, though the second run does not meet it again.
#[test]
fn a_refresh_run_again_reports_what_its_first_run_passed_over() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![user("alice", 2001, U1, "20000101000000")];
        held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
    }
    let settings = scripted.settings("");
    scripted.run(&settings, false);
    let mallory = Held {
        dn: format!("uid=mal\0lory,{PEOPLE}"),
        ..user("mallory", 2002, U2, "20000101000100")
    };
    scripted.directory.lock().unwrap().users = vec![user("alice", 2001, U3, "20000101003000"), mallory];
    let walks = scripted.walks();
    let refreshed = scripted.run(&settings, true);
    assert_eq!(scripted.walks() - walks, 2);
    let reported = PassedOver {
        entry: format!("uid=mal\0lory,{PEOPLE}"),
        reason: "its DN holds a NUL".to_owned(),
    };
    assert_eq!(refreshed.domains[0].passed_over, [reported]);
    assert_eq!(names(&settings), ["alice"]);
}

/// The readers and the store in the crate doc: a user's second `uid` and a group's second `cn` find the entry
/// under its name, a listing gives each entry once, and a refresh that reads the entry without the value
/// takes the alias out.
#[test]
fn the_other_values_of_a_name_are_aliases() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    let mut alice = user("alice", 2001, U1, "20000101000000");
    alice.attributes[0].1.push("ally".to_owned());
    let mut staff = group("staff", 3001, &["alice"], G1, "20000101000000");
    staff.attributes[0].1.push("crew".to_owned());
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![alice];
        held.groups = vec![staff];
    }
    let settings = scripted.settings("");
    scripted.run(&settings, false);
    let cache = Cache::open(&settings.cache.path).unwrap();
    let ally = cache.user_by_name("ally", Case::Daemon).unwrap();
    assert_eq!(ally.map(|user| user.name).as_deref(), Some("alice"));
    let crew = cache.group_by_name("crew", Case::Daemon).unwrap();
    assert_eq!(crew.map(|group| group.name).as_deref(), Some("staff"));
    assert_eq!(names(&settings), ["alice"]);
    scripted.directory.lock().unwrap().users = vec![user("alice", 2001, U1, "20000101000100")];
    let refreshed = scripted.run(&settings, true);
    assert_eq!((refreshed.domains[0].changed, refreshed.derived), (1, true));
    let cache = Cache::open(&settings.cache.path).unwrap();
    assert_eq!(cache.user_by_name("ally", Case::Daemon).unwrap(), None);
    assert!(cache.user_by_name("alice", Case::Daemon).unwrap().is_some());
}

fn dns_kept(settings: &Config) -> (bool, bool) {
    let options = EnvOptions {
        map_size: 8 << 30,
        max_dbs: 48,
        ..EnvOptions::default()
    };
    let env = Env::open_with(&settings.cache.path, &options).unwrap();
    let held = |name: &str| {
        let db = Db::open(&env, name).unwrap();
        env.read(|txn| Ok(txn.cursor(&db)?.first()?.is_some())).unwrap()
    };
    (held("mirror_dns"), held("mirror_renames"))
}

/// The mirror in the crate doc: a generic LDAP domain under RFC 2307, whose members are names, keeps neither
/// `mirror_dns` nor an old DN through a read that moves an entry, and one under RFC 2307bis keeps both.
#[test]
fn only_rfc2307bis_keeps_the_dns_of_its_entries() {
    for (schema, kept) in [("rfc2307", false), ("rfc2307bis", true)] {
        let Some(mut scripted) = scripted() else {
            return;
        };
        {
            let mut held = scripted.directory.lock().unwrap();
            held.users = vec![user("alice", 2001, U1, "20000101000000")];
            held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
        }
        let settings = scripted.settings_under(schema, "");
        scripted.run(&settings, false);
        let mut moved = user("alice", 2001, U1, "20000101000100");
        moved.dn = format!("uid=alice,ou=moved,{PEOPLE}");
        scripted.directory.lock().unwrap().users = vec![moved];
        let refreshed = scripted.run(&settings, true);
        assert_eq!(refreshed.domains[0].changed, 1, "{schema}");
        assert_eq!(dns_kept(&settings), (kept, kept), "{schema}");
    }
}

impl Scripted {
    fn walks(&self) -> usize {
        self.directory.lock().unwrap().walks
    }
}

/// The `domain_state` record in the crate doc: an account deleted and made again under its name leaves the
/// mirror two entries that share a key, and a refresh that had not checked for removals runs once more with
/// the check, which takes out the deleted one.
#[test]
fn an_account_made_again_under_its_name() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![user("alice", 2001, U1, "20000101000000")];
        held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
    }
    let settings = scripted.settings("");
    scripted.run(&settings, false);
    scripted.directory.lock().unwrap().users = vec![user("alice", 2001, U2, "20000101000100")];
    let walks = scripted.walks();
    let refreshed = scripted.run(&settings, true);
    assert_eq!(refreshed.domains[0].pass, Pass::ChangesAndPresence);
    assert_eq!(refreshed.domains[0].passed_over, []);
    assert_eq!(scripted.walks() - walks, 2);
    let cache = Cache::open(&settings.cache.path).unwrap();
    let alice = cache.user_by_name("alice", Case::Sensitive).unwrap().unwrap();
    assert_eq!(alice.identity.uuid(), Some(U2.parse::<Uuid>().unwrap()));
}

/// The `domain_state` record in the crate doc: entries that go on sharing a key after the check are passed
/// over and reported while the rest is kept, and a later refresh that meets them again does not check again.
#[test]
fn entries_that_go_on_sharing_a_key() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![
            user("alice", 2001, U1, "20000101000000"),
            user("bob", 2002, U2, "20000101000000"),
            user("carol", 2003, U3, "20000101000000"),
        ];
        held.groups = vec![group(
            "staff",
            3001,
            &["alice", "bob", "carol"],
            G1,
            "20000101000000",
        )];
    }
    let settings = scripted.settings("");
    scripted.run(&settings, false);
    scripted.directory.lock().unwrap().users[1] = user("bob", 2001, U2, "20000101000100");
    let walks = scripted.walks();
    let first = scripted.run(&settings, true);
    assert_eq!(first.domains[0].pass, Pass::ChangesAndPresence);
    assert_eq!(scripted.walks() - walks, 2);
    let passed_over = [
        PassedOver {
            entry: "alice".to_owned(),
            reason: "its uid is also that of bob".to_owned(),
        },
        PassedOver {
            entry: "bob".to_owned(),
            reason: "its uid is also that of alice".to_owned(),
        },
    ];
    assert_eq!(first.domains[0].passed_over, passed_over);
    assert_eq!((first.domains[0].users, first.domains[0].groups), (1, 1));
    assert_eq!(names(&settings), ["carol"]);
    let cache = Cache::open(&settings.cache.path).unwrap();
    let staff = cache.group_by_name("staff", Case::Sensitive).unwrap().unwrap();
    assert_eq!(staff.members, ["carol"]);
    let mut carol = user("carol", 2003, U3, "20000101000200");
    carol.attributes.push(("gecos", vec!["Carol".to_owned()]));
    scripted.directory.lock().unwrap().users[2] = carol;
    let walks = scripted.walks();
    let second = scripted.run(&settings, true);
    assert_eq!((second.domains[0].pass, second.derived), (Pass::Changes, true));
    assert_eq!(scripted.walks() - walks, 0);
    assert_eq!(second.domains[0].passed_over, passed_over);
}

type Outcome = truenas_ds_cache::Result<Report>;

fn twice(lp: &mut Loop, settings: &Config) -> (Outcome, Outcome) {
    let again = settings.clone();
    wait(lp, |lp, answer| {
        truenas_ds_cache::build(lp, settings, Rc::new(Secrets::default()), move |lp, first| {
            let second = thread::spawn(move || {
                let mut lp = new_loop().expect("a loop on a second thread");
                wait(&mut lp, |lp, answer| {
                    truenas_ds_cache::build(lp, &again, Rc::new(Secrets::default()), answer)
                })
            })
            .join()
            .unwrap();
            answer(lp, (first, second));
        })
    })
}

/// [`truenas_ds_cache::build`]: a build lets the cache go before `done` runs, so a build that `done` starts
/// on another thread is not refused, whether the first stopped at a read or at the check against the
/// domain's daemon.
#[test]
fn a_build_that_stopped_lets_the_cache_go_before_done() {
    let Some(mut scripted) = scripted() else {
        return;
    };
    {
        let mut held = scripted.directory.lock().unwrap();
        held.users = vec![user("alice", 2001, U1, "20000101000000")];
        held.groups = vec![group("staff", 3001, &["alice"], G1, "20000101000000")];
    }
    let text = |verify: u32, port: u16| {
        format!(
            "[cache]\npath = {}\nverify = {verify}\n\n\
             [domain ds.test]\nkind = ldap\nuris = ldap://127.0.0.1:{port}\nbase = dc=ds,dc=test\n\
             user_base = {PEOPLE}\ngroup_base = {GROUPS}\nschema = rfc2307bis\n",
            scripted.dir.path().join("cache").display(),
        )
    };
    let (first, second) = twice(&mut scripted.lp, &Config::parse(&text(0, 1)).unwrap());
    assert!(matches!(first, Err(Error::Ldap(_))), "{first:?}");
    assert!(matches!(second, Err(Error::Ldap(_))), "{second:?}");
    let checked = Config::parse(&text(1, scripted.port)).unwrap();
    let (first, second) = twice(&mut scripted.lp, &checked);
    for outcome in [first, second] {
        let stopped = match &outcome {
            Err(Error::Verify { domain, name, .. }) => Some((domain.as_str(), name.as_str())),
            _ => None,
        };
        assert_eq!(stopped, Some(("ds.test", "alice")), "{outcome:?}");
    }
}
