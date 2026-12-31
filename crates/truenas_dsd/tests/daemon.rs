// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later
//! The daemon as its peers meet it, run as a process of its own over a scripted directory: what it answers on
//! its two sockets, when it reads the directory, and how it starts and stops.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process, waitid};
use serde_json::{Value, json};
use tempfile::TempDir;
use truenas_dsd_client::wire::{self, Answer, Call, Head, LENGTH, Outcome, REQUEST_MAX, Reply, Request};
use truenas_dsd_client::{Client, Domain, Error, Group, Key, Page, Range, Refusal, User};
use truenas_ldap::extended::PagedResults;
use truenas_ldap::{Control, LdapResult, Message, Op, PartialAttribute, ResultCode, SearchResultEntry};
use truenas_ros::net::server::{
    Endian, PeerProcessMask, PrefixWidth, Server, ServerAddr, ServerConfig, length_prefixed,
};
use truenas_testkit::event_loop::new_loop;
use truenas_testkit::{ber_message, framed, skipped, under_memcheck};

const LIMIT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(20);
const CONNECTS: &str = "TRUENAS_DSD_TEST_CONNECTS";

const PEOPLE: &str = "ou=people,dc=ds,dc=test";
const GROUPS: &str = "ou=groups,dc=ds,dc=test";

const ALICE: &str = "11111111-1111-4111-8111-111111111111";
const BOB: &str = "22222222-2222-4222-8222-222222222222";
const CAROL: &str = "33333333-3333-4333-8333-333333333333";
const STAFF: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const CREW: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const CSN: &str = "20000101000000.000000Z#000000#000#000000";

type Held = (String, Vec<(&'static str, String)>);

fn person(uid: &str, number: u32, uuid: &str) -> Held {
    let attributes = vec![
        ("uid", uid.to_owned()),
        ("uidNumber", number.to_string()),
        ("gidNumber", "3001".to_owned()),
        ("gecos", format!("{uid} of the test")),
        ("entryUUID", uuid.to_owned()),
        ("entryCSN", CSN.to_owned()),
    ];
    (format!("uid={uid},{PEOPLE}"), attributes)
}

fn uuid(number: u32) -> String {
    format!("00000000-0000-4000-8000-{number:012}")
}

fn verbose() -> impl Iterator<Item = Held> {
    (20_000..20_150).map(|number| {
        let (dn, mut attributes) = person(&format!("w{number}"), number, &uuid(number));
        for (name, value) in &mut attributes {
            if *name == "gecos" {
                *value = "g".repeat(8 << 10);
            }
        }
        (dn, attributes)
    })
}

fn team(cn: &str, gid: u32, member: &str, uuid: &str) -> Held {
    let attributes = vec![
        ("cn", cn.to_owned()),
        ("gidNumber", gid.to_string()),
        ("member", format!("uid={member},{PEOPLE}")),
        ("entryUUID", uuid.to_owned()),
        ("entryCSN", CSN.to_owned()),
    ];
    (format!("cn={cn},{GROUPS}"), attributes)
}

#[derive(Default)]
struct Directory {
    users: Vec<Held>,
    groups: Vec<Held>,
    silent_from: Option<usize>,
    closed: bool,
    searches: usize,
}

type Shared = Arc<(Mutex<Directory>, Condvar)>;

fn send(stream: &mut TcpStream, id: i32, op: Op<'_>, controls: Vec<Control<'_>>) -> bool {
    stream.write_all(&Message { id, op, controls }.encode()).is_ok()
}

fn answer(mut stream: TcpStream, directory: &Shared) {
    let (held, changed) = &**directory;
    while let Some(bytes) = ber_message(&mut stream) {
        let message = Message::decode(&bytes).unwrap();
        let Op::SearchRequest(search) = &message.op else {
            return;
        };
        let entries = {
            let mut directory = held.lock().unwrap();
            directory.searches += 1;
            let number = directory.searches;
            let entries = match &search.base[..] {
                PEOPLE => directory.users.clone(),
                GROUPS => directory.groups.clone(),
                other => panic!("a search under {other}"),
            };
            changed.notify_all();
            let directory = changed
                .wait_while(directory, |directory| {
                    directory.silent_from.is_some_and(|from| number >= from)
                })
                .unwrap();
            if directory.closed {
                return;
            }
            entries
        };
        for (dn, attributes) in entries {
            let attributes = attributes
                .iter()
                .filter(|(name, _)| {
                    search
                        .attributes
                        .iter()
                        .any(|asked| asked.eq_ignore_ascii_case(name))
                })
                .map(|(name, value)| PartialAttribute {
                    name: Cow::Borrowed(*name),
                    values: vec![Cow::Borrowed(value.as_bytes())],
                })
                .collect();
            let entry = SearchResultEntry {
                dn: Cow::Borrowed(&dn),
                attributes,
            };
            if !send(&mut stream, message.id, Op::SearchResultEntry(entry), Vec::new()) {
                return;
            }
        }
        let done = Op::SearchResultDone(LdapResult::new(ResultCode::SUCCESS));
        let paged = PagedResults {
            size: 0,
            cookie: Cow::Borrowed(&b""[..]),
        };
        if !send(&mut stream, message.id, done, vec![paged.control(false)]) {
            return;
        }
    }
}

fn serve(listener: TcpListener, directory: Shared) {
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            if directory.0.lock().unwrap().closed {
                continue;
            }
            let directory = Arc::clone(&directory);
            thread::spawn(move || answer(stream, &directory));
        }
    });
}

fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !done() {
        assert!(Instant::now() < deadline, "{what}");
        thread::sleep(POLL);
    }
}

fn available() -> bool {
    if new_loop().is_none() {
        return false;
    }
    let dir = tempfile::tempdir().unwrap();
    let config = ServerConfig {
        unix_peercred: true,
        unix_peerpidfd: PeerProcessMask::USER_NS | PeerProcessMask::PID_NS,
        ..ServerConfig::default()
    };
    let protocol = length_prefixed(PrefixWidth::U32, Endian::Big, false, |_, _, _| None);
    let made = Server::with_config([ServerAddr::Unix(dir.path().join("probe"))], config, protocol);
    let Err(err) = made else {
        return true;
    };
    assert!(
        std::env::var_os("TRUENAS_REQUIRE_IO_URING").is_none_or(|gate| gate != "1"),
        "io_uring does not give a peer's credentials and namespaces: {err}"
    );
    skipped(&format!(
        "io_uring does not give a peer's credentials and namespaces: {err}"
    ));
    false
}

#[derive(Debug)]
struct Json {
    stream: BufReader<UnixStream>,
    calls: u64,
}

impl Json {
    fn send(&mut self, text: &str) {
        self.stream.get_mut().write_all(text.as_bytes()).unwrap();
    }

    fn receive(&mut self) -> Option<Value> {
        let mut line = String::new();
        self.stream.read_line(&mut line).unwrap();
        (!line.is_empty()).then(|| serde_json::from_str(&line).unwrap())
    }

    fn ask(&mut self, method: &str, params: Value) {
        self.calls += 1;
        let call = json!({"jsonrpc": "2.0", "method": method, "params": params, "id": self.calls});
        self.send(&call.to_string());
    }

    fn outcome(&mut self) -> Result<Value, i64> {
        let mut reply = self.receive().expect("a reply");
        assert_eq!(
            (&reply["jsonrpc"], &reply["id"]),
            (&json!("2.0"), &json!(self.calls))
        );
        match reply["error"]["code"].as_i64() {
            Some(code) => Err(code),
            None => Ok(reply["result"].take()),
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, i64> {
        self.ask(method, params);
        self.outcome()
    }

    fn closed(&mut self) -> bool {
        self.receive().is_none()
    }

    fn status_becomes(&mut self, at: &str, value: Value) {
        let deadline = Instant::now() + LIMIT;
        loop {
            let status = self.call("daemon.status", json!({})).unwrap();
            if status.pointer(at) == Some(&value) {
                return;
            }
            assert!(Instant::now() < deadline, "{status}");
            thread::sleep(POLL);
        }
    }

    fn connections_become(&mut self, connections: Value) {
        self.status_becomes("/connections", connections);
    }

    fn lookups_wait(&mut self, waiting: usize) {
        self.status_becomes("/cache/waiting", json!(waiting));
    }
}

#[derive(Debug)]
struct Raw(BufReader<UnixStream>);

impl Raw {
    fn send(&mut self, bytes: &[u8]) {
        self.0.get_mut().write_all(bytes).unwrap();
    }

    fn receive(&mut self) -> Vec<u8> {
        framed::message(&mut self.0).expect("a reply")
    }

    fn answered(&mut self) -> bool {
        self.0.get_ref().set_nonblocking(true).unwrap();
        let arrived = self.0.fill_buf().is_ok();
        self.0.get_ref().set_nonblocking(false).unwrap();
        arrived
    }

    fn closed(&mut self) -> bool {
        let mut rest = Vec::new();
        let ended = self.0.read_to_end(&mut rest);
        let waited = ended.is_err_and(|err| err.kind() == ErrorKind::WouldBlock);
        rest.is_empty() && !waited
    }

    fn closed_behind(&mut self, last: &[u8]) -> bool {
        let _ = self.0.get_mut().write_all(last);
        let _ = self.0.get_ref().shutdown(Shutdown::Write);
        self.closed()
    }
}

fn asked(version: u32, id: u32, call: Call<'_>) -> Vec<u8> {
    let head = Head { version, id };
    let mut request = Vec::new();
    wire::encode(&Request { head, call }, &mut request).unwrap();
    request
}

struct Rig {
    dir: TempDir,
    directory: Shared,
    port: u16,
    open_files: Option<u32>,
    options: &'static [&'static str],
    child: Option<Child>,
}

impl Rig {
    fn new() -> Option<Rig> {
        if !available() {
            return None;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let directory = Shared::default();
        serve(listener, Arc::clone(&directory));
        let rig = Rig {
            dir: tempfile::tempdir().unwrap(),
            directory,
            port,
            open_files: None,
            options: &[],
            child: None,
        };
        rig.change(|directory| {
            directory.users = vec![person("alice", 2001, ALICE), person("bob", 2002, BOB)];
            directory.groups = vec![team("staff", 3001, "alice", STAFF)];
        });
        rig.configure("");
        Some(rig)
    }

    fn change(&self, change: impl FnOnce(&mut Directory)) {
        change(&mut self.directory.0.lock().unwrap());
        self.directory.1.notify_all();
    }

    fn searches(&self) -> usize {
        self.directory.0.lock().unwrap().searches
    }

    fn searched(&self, times: usize) {
        let directory = self.directory.0.lock().unwrap();
        let (directory, waited) = self
            .directory
            .1
            .wait_timeout_while(directory, LIMIT, |directory| directory.searches < times)
            .unwrap();
        assert!(!waited.timed_out(), "{} searches of {times}", directory.searches);
    }

    fn reload_in_silence(&self, control: &mut Json) {
        let next = self.searches() + 1;
        self.change(|directory| directory.silent_from = Some(next));
        assert_eq!(control.call("config.reload", json!({})), Ok(Value::Null));
        self.searched(next);
    }

    fn configure(&self, more: &str) {
        self.configure_at("cache", more);
    }

    fn configure_at(&self, cache: &str, more: &str) {
        let text = format!(
            "[cache]\npath = {}\nverify = 0\n\n\
             [domain ds.test]\nkind = ldap\nuris = ldap://127.0.0.1:{}\nbase = dc=ds,dc=test\n\
             user_base = {PEOPLE}\ngroup_base = {GROUPS}\nschema = rfc2307bis\n{more}",
            self.dir.path().join(cache).display(),
            self.port,
        );
        fs::write(self.dir.path().join("conf"), text).unwrap();
    }

    fn command(&self) -> Command {
        let daemon = env!("CARGO_BIN_EXE_truenas_dsd");
        let mut command = match self.open_files {
            Some(limit) => {
                let mut shell = Command::new("sh");
                let limited = format!("ulimit -n {limit} && exec \"$0\" \"$@\"");
                shell.args(["-c", &limited, daemon]);
                shell
            }
            None => Command::new(daemon),
        };
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.dir.path().join("log"))
            .unwrap();
        command
            .arg("--config")
            .arg(self.dir.path().join("conf"))
            .arg("--run-dir")
            .arg(self.dir.path().join("run"))
            .args(self.options)
            .env_remove("JOURNAL_STREAM")
            .env_remove("NOTIFY_SOCKET")
            .env_remove("WATCHDOG_USEC")
            .env_remove("WATCHDOG_PID")
            .stderr(log);
        command
    }

    fn start(&mut self) {
        let control = self.socket("private/control");
        let child = self.child.insert(self.command().spawn().unwrap());
        until("the daemon does not listen", || {
            assert_eq!(child.try_wait().unwrap(), None, "the daemon has not started");
            UnixStream::connect(&control).is_ok()
        });
    }

    fn start_under_a_manager(&mut self, alive_within: Option<Duration>) -> UnixDatagram {
        let path = self.dir.path().join("notify");
        let manager = UnixDatagram::bind(&path).unwrap();
        manager.set_read_timeout(Some(LIMIT)).unwrap();
        let mut command = self.command();
        command.env("NOTIFY_SOCKET", path);
        if let Some(within) = alive_within {
            command.env("WATCHDOG_USEC", within.as_micros().to_string());
        }
        self.child = Some(command.spawn().unwrap());
        manager
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.dir.path().join("run").join(name)
    }

    fn connect(&self, name: &str) -> BufReader<UnixStream> {
        let stream = UnixStream::connect(self.socket(name)).unwrap();
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        BufReader::new(stream)
    }

    fn request(&self) -> Client {
        Client::new(self.socket("request"), LIMIT)
    }

    fn raw(&self) -> Raw {
        Raw(self.connect("request"))
    }

    fn control(&self) -> Json {
        Json {
            stream: self.connect("private/control"),
            calls: 0,
        }
    }

    fn pid(&self) -> Pid {
        Pid::from_child(self.child.as_ref().unwrap())
    }

    fn signal(&self, signal: Signal) {
        kill_process(self.pid(), signal).unwrap();
    }

    fn stop(&self) {
        self.signal(Signal::STOP);
        let stopped = WaitIdOptions::STOPPED | WaitIdOptions::NOWAIT;
        waitid(WaitId::Pid(self.pid()), stopped).unwrap();
    }

    fn connected_by_a_process_that_exits(&self, name: &str, test: &str) -> Raw {
        let (unix, stream) = (AddressFamily::UNIX, SocketType::STREAM);
        let socket = socket_with(unix, stream, SocketFlags::CLOEXEC, None).unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CONNECTS, self.socket(name))
            .stdin(socket.try_clone().unwrap())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let status = ended(child, "the process that connects");
        assert!(status.success(), "the process that connects failed ({status})");
        let stream = UnixStream::from(socket);
        stream.set_read_timeout(Some(LIMIT)).unwrap();
        Raw(BufReader::new(stream))
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }

    fn logged(&self, text: &str) {
        let what = format!("the log does not hold {text:?}");
        until(&what, || self.log().contains(text));
    }

    fn heard(&self, method: &str) {
        self.logged(&format!("{method:?} is asked for"));
    }

    fn exited(&mut self) -> ExitStatus {
        ended(self.child.take().unwrap(), "the daemon")
    }
}

fn told(manager: &UnixDatagram) -> String {
    let mut state = [0; 256];
    let length = loop {
        match manager.recv(&mut state) {
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            received => break received.expect("a state of the daemon"),
        }
    };
    String::from_utf8(state[..length].to_vec()).unwrap()
}

fn ended(mut child: Child, who: &str) -> ExitStatus {
    let deadline = Instant::now() + LIMIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("{who} does not stop");
        }
        thread::sleep(POLL);
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.change(|directory| directory.silent_from = None);
        if thread::panicking() {
            eprintln!("the daemon's log:\n{}", self.log());
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        } else if self.child.is_some() {
            self.signal(Signal::TERM);
            let status = self.exited();
            assert_eq!(status.code(), Some(0), "the daemon's log:\n{}", self.log());
        }
    }
}

const ALICE_AS_USER: User<'static> = User {
    domain: "ds.test",
    name: "alice",
    uid: 2001,
    gid: 3001,
    gecos: "alice of the test",
    home: "/var/empty",
    shell: "/usr/sbin/nologin",
    display_name: None,
    principal: None,
    sid: None,
    uuid: Some(ALICE),
};

const CAROL_AS_USER: User<'static> = User {
    name: "carol",
    uid: 2003,
    gecos: "carol of the test",
    uuid: Some(CAROL),
    ..ALICE_AS_USER
};

fn crew() -> Group<'static> {
    Group {
        domain: "ds.test",
        name: "crew",
        gid: 3002,
        sid: None,
        uuid: Some(CREW),
        members: vec!["carol"],
    }
}

fn staff() -> Group<'static> {
    Group {
        domain: "ds.test",
        name: "staff",
        gid: 3001,
        sid: None,
        uuid: Some(STAFF),
        members: vec!["alice"],
    }
}

fn names<'a>(page: &Page<'a, User<'a>>) -> Vec<&'a str> {
    page.entries.iter().map(|user| user.name).collect()
}

fn range<'a>(after: &'a str, prefix: &'a str, limit: u32) -> Range<'a> {
    Range { after, prefix, limit }
}

fn refusal<T: std::fmt::Debug>(outcome: Result<T, Error>) -> Refusal {
    match outcome {
        Err(Error::Refused { refusal, .. }) => refusal,
        other => panic!("{other:?}"),
    }
}

fn unasked<T: std::fmt::Debug>(outcome: Result<T, Error>) -> String {
    match outcome {
        Err(Error::Refused {
            refusal: Refusal::Unasked,
            reason,
        }) => reason,
        other => panic!("{other:?}"),
    }
}

fn outcome_of(reply: &[u8], id: u32) -> Outcome<'_> {
    let Reply { head, outcome } = wire::decode(reply).unwrap();
    assert_eq!(head, Head { version: 1, id });
    outcome
}

const LATE: &str = "the cache lacks the entry, and the run that asks the directory has not ended in time";
const FAILED: &str = "the cache lacks the entry, and the last run that asked the directory failed";

#[test]
fn what_the_two_sockets_answer() {
    let Some(mut rig) = Rig::new() else { return };
    rig.change(|directory| {
        directory.silent_from = Some(1);
        directory.users.push(person("carol", 2003, CAROL));
    });
    rig.start();
    let (mut request, mut control) = (rig.request(), rig.control());

    assert_eq!(refusal(request.user(Key::Id(2001))), Refusal::Unavailable);
    assert_eq!(refusal(request.group(Key::Id(3001))), Refusal::Unavailable);
    assert_eq!(refusal(request.domains()), Refusal::Unavailable);
    control.connections_become(json!({"request": 1, "control": 1}));
    let status = control.call("daemon.status", json!({})).unwrap();
    assert_eq!(status["cache"]["serving"], json!(false));
    assert_eq!(status["cache"]["under_way"], json!("refresh"));
    rig.change(|directory| directory.silent_from = None);
    let kept = json!({
        "domains": [{
            "name": "ds.test",
            "users": 3,
            "groups": 1,
            "pass": "changes",
            "changed": 0,
            "passed_over": 0,
        }],
        "trusts_passed_over": [],
        "derived": false,
    });
    assert_eq!(control.call("cache.refresh", json!({})), Ok(kept.clone()));
    let status = control.call("daemon.status", json!({})).unwrap();
    assert_eq!(status["cache"]["serving"], json!(true));
    assert_eq!(status["cache"]["kept"], kept);
    assert_eq!(status["cache"]["last"]["error"], Value::Null);

    for key in [Key::Name("alice"), Key::Id(2001), Key::Uuid(ALICE)] {
        assert_eq!(request.user(key).unwrap(), Some(ALICE_AS_USER), "{key:?}");
    }
    for key in [Key::Name("staff"), Key::Id(3001), Key::Uuid(STAFF)] {
        assert_eq!(request.group(key).unwrap(), Some(staff()), "{key:?}");
    }
    for absent in [
        Key::Name("dave"),
        Key::Name("ALICE"),
        Key::Name(""),
        Key::Id(1),
        Key::Sid("S-1-1-0"),
        Key::Uuid(CAROL),
    ] {
        assert_eq!(request.group(absent).unwrap(), None, "{absent:?}");
        let user = request.user(absent).unwrap().map(|user| user.name);
        assert_eq!(
            user,
            (absent == Key::Uuid(CAROL)).then_some("carol"),
            "{absent:?}"
        );
    }
    for refused in [Key::Sid("alice"), Key::Uuid("1")] {
        assert_eq!(
            refusal(request.user(refused)),
            Refusal::BadArgument,
            "{refused:?}"
        );
        assert_eq!(
            refusal(request.group(refused)),
            Refusal::BadArgument,
            "{refused:?}"
        );
    }

    let mut listed = |after, prefix, limit| {
        let page = request.users(range(after, prefix, limit)).unwrap();
        let owned = names(&page).into_iter().map(str::to_owned).collect::<Vec<_>>();
        (owned.join(" "), page.next.map(str::to_owned))
    };
    assert_eq!(listed("", "", 2), ("alice bob".into(), Some("bob".into())));
    assert_eq!(listed("bob", "", 2), ("carol".into(), None));
    assert_eq!(listed("", "", 3), ("alice bob carol".into(), None));
    assert_eq!(listed("", "b", 0), ("bob".into(), None));
    assert_eq!(listed("carol", "", 0), (String::new(), None));
    let page = request.users(Range::default()).unwrap();
    assert_eq!(page.entries[0], ALICE_AS_USER);
    let page = request.groups(Range::default()).unwrap();
    assert_eq!((page.entries, page.next), (vec![staff()], None));
    assert_eq!(request.domains().unwrap(), [Domain { name: "ds.test" }]);

    for method in ["user.get", "domains.list", ""] {
        assert_eq!(control.call(method, json!({})), Err(-32601), "{method}");
    }
    assert_eq!(
        control.call("log.set_level", json!({"level": "debug"})),
        Ok(Value::Null)
    );
    assert_eq!(
        control.call("log.set_level", json!({"level": "loud"})),
        Err(-32602)
    );
    assert_eq!(control.call("log.set_level", json!(["info"])), Err(-32602));
    let status = control.call("daemon.status", json!({})).unwrap();
    assert_eq!(status["log_level"], json!("debug"));

    drop(request);
    control.connections_become(json!({"request": 0, "control": 1}));
}

/// `dsd_users_page` of `truenas_dsd.x`: a page gives a `next` where another entry follows it, and only there.
#[test]
fn how_much_a_page_holds() {
    let Some(mut rig) = Rig::new() else { return };
    let small = |number: u32| person(&format!("s{number:04}"), 10_000 + number, &uuid(number));
    rig.change(|directory| directory.users = (0..1001).map(small).chain(verbose()).collect());
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut request = rig.request();

    for (limit, entries, next) in [
        (100, 100, "s0099"),
        (0, 1000, "s0999"),
        (5000, 1000, "s0999"),
        (u32::MAX, 1000, "s0999"),
    ] {
        let page = request.users(range("", "", limit)).unwrap();
        assert_eq!((page.entries.len(), page.next), (entries, Some(next)), "{limit}");
    }
    for (limit, next) in [(9, Some("s0008")), (10, None), (11, None)] {
        let page = request.users(range("", "s000", limit)).unwrap();
        assert_eq!((page.entries.len(), page.next), (limit.min(10) as usize, next));
    }

    let page = request.users(range("", "w", 0)).unwrap();
    let mut encoded = Vec::new();
    let size: usize = page
        .entries
        .iter()
        .map(|user| {
            wire::encode(user, &mut encoded).unwrap();
            encoded.len() - LENGTH
        })
        .sum();
    assert!((1 << 20..(1 << 20) + (9 << 10)).contains(&size), "{size}");
    assert_eq!(page.next, names(&page).last().copied());

    let mut walked = Vec::new();
    let mut after = String::new();
    loop {
        let page = request.users(range(&after, "", 300)).unwrap();
        walked.extend(names(&page).into_iter().map(str::to_owned));
        match page.next {
            Some(next) => after = next.to_owned(),
            None => break,
        }
    }
    let every = (0..1001)
        .map(|number| format!("s{number:04}"))
        .chain((20_000..20_150).map(|number| format!("w{number}")));
    assert!(walked.iter().eq(every.collect::<Vec<_>>().iter()), "{walked:?}");
}

/// The head of `truenas_dsd.x`: a message comes behind its length, the requests of a connection are answered
/// in order and under their ids, and one that is too long or too short closes the connection unanswered.
#[test]
fn how_requests_are_told_apart() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let absent = |id| asked(1, id, Call::User(Key::Id(1)));
    let page = |id| asked(1, id, Call::Users(Range::default()));
    let refused = |reply: &[u8]| {
        let Reply { head, outcome } = wire::decode(reply).unwrap();
        match outcome {
            Outcome::Refused(refusal, _) => (head, refusal),
            Outcome::Answer(answer) => panic!("{answer:?}"),
        }
    };
    let head = |id| Head { version: 1, id };

    let mut raw = rig.raw();
    raw.send(&[page(7), absent(1), absent(2)].concat());
    let whole = absent(3);
    let (first, second) = whole.split_at(2);
    raw.send(first);
    thread::sleep(POLL);
    raw.send(second);
    let reply = raw.receive();
    let Reply { head: of, outcome } = wire::decode(&reply).unwrap();
    assert_eq!(of, head(7));
    assert!(matches!(outcome, Outcome::Answer(Answer::Users(page)) if page.entries.len() == 2));
    for id in 1..=3 {
        let reply = raw.receive();
        let expected = Reply::to(id, Outcome::Answer(Answer::User(None)));
        assert_eq!(wire::decode::<Reply<'_>>(&reply).unwrap(), expected);
    }
    raw.send(&asked(2, 4, Call::Domains));
    assert_eq!(refused(&raw.receive()), (head(4), Refusal::BadVersion));
    raw.send(&[&[0, 0, 0, 12][..], &absent(5)[LENGTH..][..12]].concat());
    assert_eq!(refused(&raw.receive()), (head(5), Refusal::BadRequest));
    let longest = "a".repeat(REQUEST_MAX - 5 * LENGTH);
    let request = asked(1, 6, Call::User(Key::Name(&longest)));
    assert_eq!(request.len(), LENGTH + REQUEST_MAX);
    raw.send(&request);
    assert_eq!(wire::head(&raw.receive()), Some(head(6)));
    raw.send(&absent(8));
    raw.0.get_ref().shutdown(Shutdown::Write).unwrap();
    assert_eq!(wire::head(&raw.receive()), Some(head(8)));
    assert!(raw.closed());

    let too_short = [&[0, 0, 0, 4][..], &[0, 0, 0, 1]].concat();
    for lost in [&too_short[..], b"{\"jsonrpc\":\"2.0\"}"] {
        let mut raw = rig.raw();
        raw.send(lost);
        assert!(raw.closed(), "{lost:?}");
    }
    let mut too_long = asked(1, 9, Call::User(Key::Name(&longest)));
    too_long.push(0);
    too_long[..LENGTH].copy_from_slice(&[0, 1, 0, 1]); // the length
    assert!(rig.raw().closed_behind(&too_long));
}

/// JSON-RPC 2.0 §4.1 has no reply to a notification, and §5.1 gives the codes. A reply ends its line.
#[test]
fn how_control_messages_are_told_apart() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    let mut control = rig.control();
    let call = |id: u32| format!("{{\"jsonrpc\":\"2.0\",\"method\":\"\",\"id\":{id}}}");
    let answered = |control: &mut Json, id: u32| {
        let reply = control.receive().unwrap();
        assert_eq!(
            (&reply["error"]["code"], &reply["id"]),
            (&json!(-32601), &json!(id))
        );
    };

    control.send(&format!("{}{}\n\n{}", call(1), call(2), call(3)));
    for id in 1..=3 {
        answered(&mut control, id);
    }
    let whole = call(4);
    let (first, second) = whole.split_at(20);
    control.send(first);
    thread::sleep(POLL);
    control.send(second);
    answered(&mut control, 4);
    control.send("{\"jsonrpc\":\"2.0\",\"method\":\"\"}");
    control.send("{\"jsonrpc\":\"2.0\",\"method\":\"cache.refresh\"}");
    control.send(&call(5));
    answered(&mut control, 5);
    control.send("{not json}");
    let reply = control.receive().unwrap();
    assert_eq!(
        (&reply["error"]["code"], &reply["id"]),
        (&json!(-32700), &Value::Null)
    );
    control.send("[1]");
    let reply = control.receive().unwrap();
    assert_eq!(
        (&reply["error"]["code"], &reply["error"]["data"], &reply["id"]),
        (&json!(-32600), &json!("a batch is not taken"), &Value::Null)
    );
    let sender = format!(
        "a control message of pid {} of uid {} is refused: ",
        std::process::id(),
        fs::metadata(rig.dir.path()).unwrap().uid()
    );
    assert!(rig.log().contains(&format!("{sender}a batch is not taken")));
    assert_eq!(rig.log().matches(&sender).count(), 2);
    control.send(&call(6));
    control.stream.get_ref().shutdown(Shutdown::Write).unwrap();
    answered(&mut control, 6);
    assert!(control.closed());

    let mut lost = rig.control();
    lost.send("GET / HTTP/1.1\r\n\r\n");
    assert_eq!(lost.receive().unwrap()["error"]["code"], json!(-32700));
    assert!(lost.closed());
    assert_eq!(rig.log().matches(&sender).count(), 3);

    let of_length = |length: usize| {
        let around = "{\"jsonrpc\":\"2.0\",\"method\":\"\",\"params\":{\"pad\":\"\"},\"id\":7}".len();
        let pad = "p".repeat(length - around);
        format!("{{\"jsonrpc\":\"2.0\",\"method\":\"\",\"params\":{{\"pad\":\"{pad}\"}},\"id\":7}}")
    };
    let mut longest = rig.control();
    longest.send(&of_length(LENGTH + REQUEST_MAX));
    answered(&mut longest, 7);
    let mut long = Raw(rig.connect("private/control"));
    assert!(long.closed_behind(of_length(LENGTH + REQUEST_MAX + 1).as_bytes()));
}

#[test]
fn a_newline_behind_a_message_stalls_nothing() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    let mut control = rig.control();
    let status = |id: u32| format!("{{\"jsonrpc\":\"2.0\",\"method\":\"daemon.status\",\"id\":{id}}}\n");
    control.send(&status(1));
    assert_eq!(control.receive().unwrap()["id"], json!(1));
    thread::sleep(Duration::from_secs(7));
    control.send(&status(2));
    assert_eq!(control.receive().unwrap()["id"], json!(2));

    let asked = Instant::now();
    control.send("{\"jsonrpc\":\"2.0\",\"method\":\"daemon.stop\",\"id\":3}\n");
    let reply = control.receive().unwrap();
    assert_eq!((&reply["id"], &reply["error"]), (&json!(3), &Value::Null));
    assert!(control.closed());
    assert_eq!(rig.exited().code(), Some(0));
    let took = asked.elapsed();
    assert!(under_memcheck() || took < Duration::from_secs(3), "{took:?}");
}

#[test]
fn a_refresh_sees_what_changed_before_it_was_asked_for() {
    let Some(mut rig) = Rig::new() else { return };
    rig.change(|directory| directory.silent_from = Some(1));
    rig.start();
    rig.searched(1);
    let mut control = rig.control();
    let mut other = rig.control();
    rig.change(|directory| directory.users.push(person("carol", 2003, CAROL)));
    control.ask("cache.refresh", json!({}));
    other.ask("cache.rebuild", json!({}));
    rig.heard("cache.refresh");
    rig.heard("cache.rebuild");
    rig.change(|directory| directory.silent_from = None);
    for client in [&mut control, &mut other] {
        let kept = client.outcome().unwrap();
        let domain = &kept["domains"][0];
        assert_eq!((&domain["users"], &domain["pass"]), (&json!(3), &json!("whole")));
    }
    let mut request = rig.request();
    assert_eq!(request.user(Key::Id(2003)).unwrap().unwrap().name, "carol");
    assert_eq!(rig.searches(), 4);
}

/// `DSD_USER` and `DSD_GROUP` of `truenas_dsd.x`: a lookup that finds nothing is held until a run has asked
/// the directory.
#[test]
fn a_lookup_that_finds_nothing_starts_a_refresh() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-apart", "0", "--miss-wait", "100", "--log-level", "info"];
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut request = rig.request();
    assert_eq!(request.user(Key::Name("carol")).unwrap(), None);
    assert_eq!(request.group(Key::Name("crew")).unwrap(), None);

    let asked_by = format!(
        "a refresh is asked for by a lookup of pid {} of uid {} that found nothing",
        std::process::id(),
        fs::metadata("/proc/self").unwrap().uid()
    );
    rig.change(|directory| directory.users.push(person("carol", 2003, CAROL)));
    until("carol is not found", || {
        request.user(Key::Name("carol")).unwrap() == Some(CAROL_AS_USER)
    });
    assert!(rig.log().contains(&asked_by), "{}", rig.log());

    rig.change(|directory| directory.groups.push(team("crew", 3002, "carol", CREW)));
    until("crew is not found", || {
        request.group(Key::Id(3002)).unwrap() == Some(crew())
    });

    rig.change(|directory| directory.users.push(person("erin", 2005, &uuid(5))));
    until("erin is not found", || {
        request.user_gids(Key::Name("erin")).unwrap() == Some(vec![3001])
    });

    rig.change(|directory| directory.closed = true);
    until("no run is started for dave", || {
        match request.user(Key::Name("dave")) {
            Ok(None) => false,
            refused => {
                assert_eq!(unasked(refused), FAILED);
                true
            }
        }
    });
}

/// `dsd_gids` of `truenas_dsd.x`: the gid of the primary group comes first and once, the gids of the other
/// groups that list the user follow it as numbers, and an absent answer is that of a user that no domain has.
#[test]
fn what_the_gids_of_a_user_are() {
    let Some(mut rig) = Rig::new() else { return };
    rig.change(|directory| {
        directory.users.push(person("carol", 2003, CAROL));
        directory.groups.push(team("later", 20_000, "alice", &uuid(1)));
        directory.groups.push(team("early", 3000, "alice", &uuid(2)));
        directory.groups.push(team("crew", 3002, "bob", CREW));
    });
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut request = rig.request();
    for key in [Key::Name("alice"), Key::Id(2001), Key::Uuid(ALICE)] {
        let gids = request.user_gids(key).unwrap();
        assert_eq!(gids, Some(vec![3001, 3000, 20_000]), "{key:?}");
    }
    assert_eq!(
        request.user_gids(Key::Name("bob")).unwrap(),
        Some(vec![3001, 3002])
    );
    assert_eq!(request.user_gids(Key::Id(2003)).unwrap(), Some(vec![3001]));
    for absent in [
        Key::Name("dave"),
        Key::Name("staff"),
        Key::Name("ALICE"),
        Key::Id(3001),
        Key::Sid("S-1-1-0"),
        Key::Uuid(STAFF),
    ] {
        assert_eq!(request.user_gids(absent).unwrap(), None, "{absent:?}");
    }
    for bad in [Key::Sid("alice"), Key::Uuid("alice")] {
        assert_eq!(refusal(request.user_gids(bad)), Refusal::BadArgument, "{bad:?}");
    }
}

/// `DSD_USER` and `DSD_GROUP` of `truenas_dsd.x`: a lookup that finds nothing is held until a run has asked
/// the directory.
#[test]
fn a_lookup_that_finds_nothing_waits_for_the_run_under_way() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-wait", "100"];
    rig.start();
    let (mut control, mut status) = (rig.control(), rig.control());
    control.call("cache.refresh", json!({})).unwrap();
    rig.change(|directory| {
        directory.users.push(person("carol", 2003, CAROL));
        directory.groups.push(team("crew", 3002, "carol", CREW));
    });
    rig.reload_in_silence(&mut control);

    let (mut user, mut group, mut absent) = (rig.raw(), rig.raw(), rig.raw());
    user.send(&asked(1, 1, Call::User(Key::Name("carol"))));
    group.send(&asked(1, 2, Call::Group(Key::Name("crew"))));
    absent.send(&asked(1, 3, Call::User(Key::Id(9))));
    status.lookups_wait(3);
    assert!(!user.answered() && !group.answered() && !absent.answered());
    assert_eq!(rig.request().user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));

    rig.change(|directory| directory.silent_from = None);
    let found = Outcome::Answer(Answer::User(Some(CAROL_AS_USER)));
    assert_eq!(outcome_of(&user.receive(), 1), found);
    let found = Outcome::Answer(Answer::Group(Some(crew())));
    assert_eq!(outcome_of(&group.receive(), 2), found);
    assert_eq!(
        outcome_of(&absent.receive(), 3),
        Outcome::Answer(Answer::User(None))
    );
    status.lookups_wait(0);
}

/// `DSD_UNASKED` of `truenas_dsd.x`.
#[test]
fn a_lookup_is_refused_where_its_run_does_not_end_in_time() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-wait", "1"];
    rig.start();
    let mut control = rig.control();
    control.call("cache.refresh", json!({})).unwrap();
    rig.reload_in_silence(&mut control);

    let mut request = rig.request();
    for key in [Key::Name("carol"), Key::Id(9)] {
        assert_eq!(unasked(request.user(key)), LATE, "{key:?}");
        assert_eq!(unasked(request.group(key)), LATE, "{key:?}");
    }
    assert_eq!(request.user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));
    assert_eq!(request.group(Key::Id(3001)).unwrap(), Some(staff()));

    rig.change(|directory| directory.silent_from = None);
    control.call("cache.refresh", json!({})).unwrap();
    assert_eq!(request.user(Key::Name("carol")).unwrap(), None);
    assert_eq!(request.group(Key::Id(9)).unwrap(), None);
}

/// `DSD_UNASKED` of `truenas_dsd.x`.
#[test]
fn a_run_from_before_a_reload_answers_no_lookup() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-wait", "100"];
    rig.start();
    let (mut control, mut status) = (rig.control(), rig.control());
    control.call("cache.refresh", json!({})).unwrap();
    rig.reload_in_silence(&mut control);
    let mut waiting = rig.raw();
    waiting.send(&asked(1, 1, Call::User(Key::Name("carol"))));
    status.lookups_wait(1);

    assert_eq!(control.call("config.reload", json!({})), Ok(Value::Null));
    let mut request = rig.request();
    assert_eq!(unasked(request.user(Key::Name("dave"))), LATE);
    assert!(!waiting.answered());
    rig.change(|directory| directory.silent_from = None);
    let refused = Outcome::Refused(Refusal::Unasked, LATE);
    assert_eq!(outcome_of(&waiting.receive(), 1), refused);

    control.call("cache.refresh", json!({})).unwrap();
    assert_eq!(request.user(Key::Name("dave")).unwrap(), None);
}

/// `DSD_UNASKED` of `truenas_dsd.x`.
#[test]
fn a_lookup_is_refused_where_the_directory_cannot_be_asked() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-wait", "100", "--log-level", "info"];
    rig.start();
    let (mut control, mut status) = (rig.control(), rig.control());
    control.call("cache.refresh", json!({})).unwrap();
    rig.reload_in_silence(&mut control);

    let (mut user, mut group) = (rig.raw(), rig.raw());
    user.send(&asked(1, 1, Call::User(Key::Name("carol"))));
    group.send(&asked(1, 2, Call::Group(Key::Name("crew"))));
    status.lookups_wait(2);
    rig.change(|directory| {
        directory.closed = true;
        directory.silent_from = None;
    });
    let refused = Outcome::Refused(Refusal::Unasked, FAILED);
    assert_eq!(outcome_of(&user.receive(), 1), refused);
    assert_eq!(outcome_of(&group.receive(), 2), refused);

    let mut request = rig.request();
    for key in [Key::Name("carol"), Key::Id(9)] {
        assert_eq!(unasked(request.user(key)), FAILED, "{key:?}");
        assert_eq!(unasked(request.group(key)), FAILED, "{key:?}");
    }
    assert_eq!(request.user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));
    assert_eq!(request.group(Key::Id(3001)).unwrap(), Some(staff()));
    assert!(!rig.log().contains("a refresh is asked for"), "{}", rig.log());

    rig.change(|directory| {
        directory.closed = false;
        directory.users.push(person("carol", 2003, CAROL));
    });
    control.call("cache.refresh", json!({})).unwrap();
    assert_eq!(request.user(Key::Name("carol")).unwrap(), Some(CAROL_AS_USER));
    assert_eq!(request.user(Key::Name("dave")).unwrap(), None);
}

#[test]
fn lookups_that_find_nothing_soon_after_a_run_start_none() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-apart", "3600", "--log-level", "info"];
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let before = rig.searches();
    rig.change(|directory| {
        directory.users.push(person("carol", 2003, CAROL));
        directory.groups.push(team("crew", 3002, "carol", CREW));
    });
    let mut request = rig.request();
    for _ in 0..20 {
        for key in [Key::Name("carol"), Key::Id(2003), Key::Uuid(CAROL)] {
            assert_eq!(request.user(key).unwrap(), None, "{key:?}");
        }
        for key in [Key::Name("crew"), Key::Id(3002), Key::Uuid(CREW)] {
            assert_eq!(request.group(key).unwrap(), None, "{key:?}");
        }
    }
    assert_eq!(rig.searches(), before);
    assert!(!rig.log().contains("that found nothing"), "{}", rig.log());
}

#[test]
fn a_wait_of_nothing_holds_no_lookup() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-wait", "0"];
    rig.start();
    let mut control = rig.control();
    control.call("cache.refresh", json!({})).unwrap();
    rig.reload_in_silence(&mut control);
    let mut request = rig.request();
    assert_eq!(request.user(Key::Name("carol")).unwrap(), None);
    assert_eq!(request.group(Key::Name("crew")).unwrap(), None);
    let status = control.call("daemon.status", json!({})).unwrap();
    assert_eq!(status["cache"]["under_way"], json!("refresh"));
    assert_eq!(status["cache"]["waiting"], json!(0));
}

/// `DSD_STOPPING` of `truenas_dsd.x`.
#[test]
fn a_stop_refuses_the_lookups_that_wait() {
    let Some(mut rig) = Rig::new() else { return };
    rig.options = &["--miss-wait", "100"];
    rig.start();
    let (mut control, mut status) = (rig.control(), rig.control());
    control.call("cache.refresh", json!({})).unwrap();
    rig.reload_in_silence(&mut control);
    let (mut user, mut group) = (rig.raw(), rig.raw());
    user.send(&asked(1, 1, Call::User(Key::Name("carol"))));
    group.send(&asked(1, 2, Call::Group(Key::Name("crew"))));
    status.lookups_wait(2);
    assert_eq!(control.call("daemon.stop", json!({})), Ok(Value::Null));
    let refused = Outcome::Refused(Refusal::Stopping, "the daemon is stopping");
    assert_eq!(outcome_of(&user.receive(), 1), refused);
    assert_eq!(outcome_of(&group.receive(), 2), refused);
    assert_eq!(rig.exited().code(), Some(0));
}

#[test]
fn a_configuration_read_again() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    let mut control = rig.control();
    control.call("cache.refresh", json!({})).unwrap();
    let mut request = rig.request();
    let mut home = || request.user(Key::Id(2001)).unwrap().unwrap().home.to_owned();
    assert_eq!(home(), "/var/empty");
    rig.configure("homedir = /one/%d/%u\n");
    rig.signal(Signal::HUP);
    until("the first home is not taken", || home() == "/one/ds.test/alice");
    rig.configure("homedir = /two/%d/%u\n");
    assert_eq!(control.call("config.reload", json!({})), Ok(Value::Null));
    until("the second home is not taken", || home() == "/two/ds.test/alice");
    rig.configure("home = /three/%d/%u\n");
    rig.signal(Signal::HUP);
    assert_eq!(control.call("config.reload", json!({})), Err(-32000));
    control.call("cache.refresh", json!({})).unwrap();
    assert_eq!(home(), "/two/ds.test/alice");
}

#[test]
fn a_reload_asked_for_on_the_command_line() {
    let Some(mut rig) = Rig::new() else { return };
    let reload = |rig: &Rig| {
        let asked = rig
            .command()
            .arg("--reload")
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        (asked.status.code(), String::from_utf8(asked.stderr).unwrap())
    };
    let control = rig.socket("private/control");
    let gone = format!(
        "truenas_dsd: the configuration is not reloaded: {}: No such file or directory (os error 2)\n",
        control.display()
    );
    assert_eq!(reload(&rig), (Some(1), gone));

    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut request = rig.request();
    assert_eq!(request.user(Key::Id(2001)).unwrap().unwrap().home, "/var/empty");
    rig.configure("homedir = /one/%d/%u\n");
    assert_eq!(reload(&rig), (Some(0), String::new()));
    assert_eq!(rig.log().matches("the configuration is reloaded").count(), 1);
    rig.control().call("cache.refresh", json!({})).unwrap();
    assert_eq!(
        request.user(Key::Id(2001)).unwrap().unwrap().home,
        "/one/ds.test/alice"
    );

    rig.configure("home = /three/%d/%u\n");
    let refused = format!(
        "truenas_dsd: the configuration is not reloaded: {}: configuration [domain ds.test] home: the cache \
         does not know this option\n",
        rig.dir.path().join("conf").display()
    );
    assert_eq!(reload(&rig), (Some(1), refused));
    assert_eq!(
        request.user(Key::Id(2001)).unwrap().unwrap().home,
        "/one/ds.test/alice"
    );
}

#[test]
fn a_cache_that_moves() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    let (mut request, mut control, mut other) = (rig.request(), rig.control(), rig.control());
    let first = control.call("cache.refresh", json!({})).unwrap();
    let before = rig.searches();
    rig.change(|directory| directory.silent_from = Some(before + 1));
    other.ask("cache.refresh", json!({}));
    rig.searched(before + 1);
    rig.configure_at("moved", "");
    assert_eq!(control.call("config.reload", json!({})), Ok(Value::Null));
    assert_eq!(refusal(request.user(Key::Id(2001))), Refusal::Unavailable);

    rig.change(|directory| directory.silent_from = Some(before + 3));
    assert_eq!(other.outcome(), Ok(first));
    rig.searched(before + 3);
    let status = control.call("daemon.status", json!({})).unwrap();
    let moved = rig.dir.path().join("moved");
    assert_eq!(status["cache"]["path"], *moved.to_str().unwrap());
    assert_eq!(status["cache"]["under_way"], json!("refresh"));
    assert_eq!(status["cache"]["serving"], json!(false));
    assert_eq!(status["cache"]["kept"], Value::Null);

    rig.change(|directory| directory.silent_from = None);
    control.call("cache.refresh", json!({})).unwrap();
    assert_eq!(request.user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));
}

#[test]
fn a_restart_answers_from_the_last_build() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut request = rig.request();
    assert_eq!(request.user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));
    rig.signal(Signal::TERM);
    assert_eq!(rig.exited().code(), Some(0));
    assert!(!rig.socket("request").exists() && !rig.socket("private/control").exists());
    assert!(matches!(request.user(Key::Id(2001)), Err(Error::Io(err)) if err.kind() == ErrorKind::NotFound));

    rig.change(|directory| directory.closed = true);
    rig.start();
    assert_eq!(request.user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));
    let mut control = rig.control();
    assert_eq!(control.call("cache.refresh", json!({})), Err(-32000));
    let status = control.call("daemon.status", json!({})).unwrap();
    assert_eq!(status["cache"]["serving"], json!(true));
    assert!(status["cache"]["last"]["error"].is_string(), "{status}");
    assert!(status["cache"]["next_in"].as_u64().unwrap() <= 10, "{status}");
    assert_eq!(request.user(Key::Id(2001)).unwrap(), Some(ALICE_AS_USER));
}

#[test]
fn a_stop_while_the_directory_is_silent() {
    let Some(mut rig) = Rig::new() else { return };
    rig.change(|directory| directory.silent_from = Some(1));
    rig.start();
    rig.searched(1);
    let (mut waiting, mut idle) = (rig.control(), rig.raw());
    waiting.ask("cache.refresh", json!({}));
    rig.heard("cache.refresh");
    let mut control = rig.control();
    let asked = Instant::now();
    assert_eq!(control.call("daemon.stop", json!({})), Ok(Value::Null));
    assert_eq!(waiting.outcome(), Err(-32001));
    assert!(waiting.closed() && idle.closed() && control.closed());
    assert_eq!(rig.exited().code(), Some(0));
    assert!(asked.elapsed() < Duration::from_secs(30), "{:?}", asked.elapsed());
}

#[test]
fn long_reads_hold_up_no_lookup() {
    let Some(mut rig) = Rig::new() else { return };
    rig.change(|directory| directory.users = verbose().collect());
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut readers: Vec<Raw> = (0..32).map(|_| rig.raw()).collect();
    for reader in &mut readers {
        reader.send(&asked(1, 1, Call::Users(Range::default())));
    }
    let mut request = rig.request();
    assert_eq!(request.user(Key::Id(20_000)).unwrap().unwrap().name, "w20000");
    let answered = readers
        .iter_mut()
        .filter_map(|reader| reader.answered().then_some(()))
        .count();
    assert!(
        answered < readers.len(),
        "{answered} pages came before the lookup"
    );
    let first = readers[0].receive();
    assert_eq!(readers[1].receive(), first);
    let reply: Reply<'_> = wire::decode(&first).unwrap();
    let Outcome::Answer(Answer::Users(page)) = reply.outcome else {
        panic!("{reply:?}");
    };
    assert_eq!(page.next, names(&page).last().copied());
}

#[test]
fn the_idlest_connections_give_way_to_new_ones() {
    if under_memcheck() {
        return skipped("memcheck refuses a change of the hard limit of open files");
    }
    let Some(mut rig) = Rig::new() else { return };
    let limit = truenas_ros::fd::raise_nofile_limit().unwrap();
    assert!(limit >= 4096, "the limit of open files is {limit}");
    let domains = asked(1, 1, Call::Domains);
    let ask = |raw: &mut Raw| {
        raw.send(&domains);
        assert_eq!(wire::head(&raw.receive()), Some(Head { version: 1, id: 1 }));
    };
    let given_way = |rig: &Rig| rig.log().matches("is closed for a new one").count();

    rig.open_files = Some(1023);
    assert_eq!(rig.command().status().unwrap().code(), Some(1));
    assert!(
        rig.log()
            .contains("the limit of 1023 open files is under the 1024 that the daemon needs")
    );
    rig.open_files = Some(1024);
    rig.start();
    rig.logged("the limit of 1024 open files leaves 1024 connections and not 16384");
    let mut control = rig.control();
    control.call("cache.refresh", json!({})).unwrap();
    control.call("log.set_level", json!({"level": "debug"})).unwrap();

    let mut held: Vec<Raw> = (0..992).map(|_| rig.raw()).collect();
    control.connections_become(json!({"request": 992, "control": 1}));
    assert!(rig.raw().closed());
    rig.logged("a connection is refused: every place for requests is taken");
    assert!(rig.control().call("daemon.status", json!({})).is_ok());

    held.pop();
    control.connections_become(json!({"request": 991, "control": 1}));
    let mut kept = rig.request();
    assert_eq!(kept.domains().unwrap(), [Domain { name: "ds.test" }]);
    held.iter_mut().for_each(ask);
    assert_eq!(given_way(&rig), 0);
    assert!(rig.raw().closed());
    assert!(held[0].closed());
    control.connections_become(json!({"request": 990, "control": 1}));
    assert!(!held[1].answered());

    assert_eq!(kept.domains().unwrap(), [Domain { name: "ds.test" }]);
    assert!(held[1].closed() && held[2].closed());
    control.connections_become(json!({"request": 989, "control": 1}));

    ask(&mut held[3]);
    let mut new = rig.raw();
    ask(&mut new);
    assert!(held[4].closed() && held[5].closed());
    control.connections_become(json!({"request": 988, "control": 1}));
    assert!(!held[3].answered() && !held[6].answered());
    assert_eq!(given_way(&rig), 6);

    held.drain(6..18);
    control.connections_become(json!({"request": 976, "control": 1}));
    let mut fifteen_free = rig.raw();
    ask(&mut fifteen_free);
    control.connections_become(json!({"request": 977, "control": 1}));
    assert_eq!(given_way(&rig), 6);
    let mut fourteen_free = rig.raw();
    ask(&mut fourteen_free);
    assert!(held[6].closed());
    control.connections_become(json!({"request": 977, "control": 1}));
    assert!(!held[3].answered() && !held[7].answered());
    assert_eq!(given_way(&rig), 7);
}

/// `SO_PEERCRED` of `unix(7)`: a stream socket's peer is the process that called `connect(2)`, whoever holds
/// the socket afterwards.
#[test]
fn a_peer_whose_process_has_exited_is_a_stranger() {
    const TEST: &str = "a_peer_whose_process_has_exited_is_a_stranger";
    if let Some(path) = std::env::var_os(CONNECTS) {
        return connect(io::stdin(), &SocketAddrUnix::new(path).unwrap()).unwrap();
    }
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    rig.stop();
    let mut control = rig.connected_by_a_process_that_exits("private/control", TEST);
    let mut request = rig.connected_by_a_process_that_exits("request", TEST);
    rig.signal(Signal::CONT);

    rig.logged("a connection of a process that has exited is refused: the control socket is not open to it");
    assert!(control.closed());
    request.send(&asked(1, 1, Call::Domains));
    assert_eq!(wire::head(&request.receive()), Some(Head { version: 1, id: 1 }));
    rig.control()
        .connections_become(json!({"request": 1, "control": 1}));
}

/// `proc_pid_status(5)`: `CapEff` is the mask of a process's effective capabilities in hexadecimal, in which
/// `linux/capability.h` gives `CAP_SYS_PTRACE` bit 19.
#[test]
fn a_daemon_without_cap_sys_ptrace_says_so_as_it_starts() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    rig.logged("requests are answered on");
    let status = format!("/proc/{}/status", rig.child.as_ref().unwrap().id());
    let status = fs::read_to_string(status).unwrap();
    let held = status.lines().find_map(|line| line.strip_prefix("CapEff:"));
    let held = u64::from_str_radix(held.unwrap().trim(), 16).unwrap();
    let warned = rig.log().contains("warning: without CAP_SYS_PTRACE");
    assert_eq!(warned, held >> 19 & 1 == 0, "{}", rig.log());
}

/// `sd_notify(3)`: `READY=1` says that the start is finished and `STOPPING=1` that the shutdown begins.
#[test]
fn the_service_manager_is_told_of_a_start_and_a_stop() {
    let Some(mut rig) = Rig::new() else { return };
    let manager = rig.start_under_a_manager(None);
    assert_eq!(told(&manager), "READY=1");
    assert!(rig.log().contains("requests are answered on"), "{}", rig.log());
    let mut control = rig.control();
    assert!(control.call("daemon.status", json!({})).is_ok());
    let mut request = rig.raw();
    request.send(&asked(1, 1, Call::Domains));
    assert_eq!(wire::head(&request.receive()), Some(Head { version: 1, id: 1 }));

    rig.signal(Signal::HUP);
    rig.logged("the configuration is reloaded");
    assert_eq!(control.call("daemon.stop", json!({})), Ok(Value::Null));
    assert_eq!(told(&manager), "STOPPING=1");
    assert_eq!(rig.exited().code(), Some(0));
    manager.set_nonblocking(true).unwrap();
    let more = manager.recv(&mut [0; 256]);
    assert!(more.is_err_and(|err| err.kind() == ErrorKind::WouldBlock));
}

/// `sd_watchdog_enabled(3)`: where `$WATCHDOG_USEC` is set and `$WATCHDOG_PID` is not, the manager expects
/// keep-alives of this process, which are `WATCHDOG=1` and are sent every half of that time.
#[test]
fn the_service_manager_is_told_that_the_daemon_is_alive() {
    let Some(mut rig) = Rig::new() else { return };
    let within = Duration::from_millis(400);
    let began = Instant::now();
    let manager = rig.start_under_a_manager(Some(within));
    assert_eq!(told(&manager), "READY=1");
    for kept_alive in 1..=5 {
        assert_eq!(told(&manager), "WATCHDOG=1");
        let after = began.elapsed();
        assert!(after >= within / 2 * kept_alive, "{kept_alive} after {after:?}");
    }
    assert!(rig.control().call("daemon.status", json!({})).is_ok());
}

#[test]
fn a_second_signal_stops_it_at_once() {
    let Some(mut rig) = Rig::new() else { return };
    rig.change(|directory| directory.users = verbose().collect());
    rig.start();
    rig.control().call("cache.refresh", json!({})).unwrap();
    let mut reader = rig.raw();
    reader.send(&asked(1, 1, Call::Users(Range::default())));
    reader.0.read_exact(&mut [0]).unwrap();

    let asked = Instant::now();
    rig.signal(Signal::TERM);
    rig.logged("stopping");
    thread::sleep(25 * POLL);
    assert_eq!(rig.child.as_mut().unwrap().try_wait().unwrap(), None);
    rig.signal(Signal::TERM);
    assert_eq!(rig.exited().code(), Some(0));
    let took = asked.elapsed();
    assert!(under_memcheck() || took < Duration::from_secs(10), "{took:?}");
}

#[test]
fn how_it_exits() {
    let Some(mut rig) = Rig::new() else { return };
    rig.start();
    let second = rig.command().status().unwrap();
    assert_eq!(second.code(), Some(1));
    assert!(rig.control().call("daemon.status", json!({})).is_ok());
    assert_eq!(rig.command().arg("--colour").status().unwrap().code(), Some(2));
    fs::write(rig.dir.path().join("conf"), "[cache]\n").unwrap();
    assert_eq!(rig.command().status().unwrap().code(), Some(78));
    rig.signal(Signal::INT);
    assert_eq!(rig.exited().code(), Some(0));
}
