// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The client against real winbindd.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use truenas_ds_client::winbind::{Client, SidType, TrustKind};
use truenas_ds_client::{Backend, Error, IdKind, Sid, UnixId};

const REQUIRE: &str = "TRUENAS_DS_REQUIRE_WINBINDD";
const BIN_DIR: &str = "TRUENAS_DS_SAMBA_BIN";

const DOMAIN: &str = "TESTGROUP";
const HOST: &str = "DSCLIENT";
const USER: &str = "games";
const PRIMARY_GROUP: &str = "users";
const LOCAL_GROUP: &str = "dsgroup";
const LOCAL_GROUP_UNIX: &str = "staff";
const LOCAL_GROUP_RID: u32 = 1100;

struct Tools {
    winbindd: PathBuf,
    pdbedit: PathBuf,
    net: PathBuf,
    uid: u32,
    gid: u32,
    local_gid: u32,
}

fn tools() -> Result<Tools, String> {
    if fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid() != 0 {
        return Err("it needs root".into());
    }
    let find = |name: &str| -> Result<PathBuf, String> {
        let dirs: Vec<PathBuf> = match std::env::var_os(BIN_DIR) {
            Some(dir) => vec![dir.into()],
            None => ["/usr/sbin", "/usr/bin"]
                .into_iter()
                .map(PathBuf::from)
                .chain(std::env::split_paths(
                    &std::env::var_os("PATH").unwrap_or_default(),
                ))
                .collect(),
        };
        dirs.iter()
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| format!("no {name} found"))
    };
    let id = |file: &str, name: &str| -> Result<u32, String> {
        fs::read_to_string(file)
            .map_err(|e| e.to_string())?
            .lines()
            .map(|line| line.split(':').collect::<Vec<_>>())
            .find(|fields| fields[0] == name)
            .and_then(|fields| fields.get(2)?.parse().ok())
            .ok_or_else(|| format!("{file} has no {name}"))
    };
    for tool in ["setpriv", "unshare"] {
        let found = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .iter()
            .any(|dir| Path::new(dir).join(tool).is_file());
        if !found {
            return Err(format!("no {tool} found"));
        }
    }
    Ok(Tools {
        winbindd: find("winbindd")?,
        pdbedit: find("pdbedit")?,
        net: find("net")?,
        uid: id("/etc/passwd", USER)?,
        gid: id("/etc/group", PRIMARY_GROUP)?,
        local_gid: id("/etc/group", LOCAL_GROUP_UNIX)?,
    })
}

struct Winbindd {
    dir: tempfile::TempDir,
    child: Child,
    domain: Sid,
    user: Sid,
}

impl Winbindd {
    fn start(tools: &Tools) -> Result<Winbindd, String> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for sub in ["state", "cache", "lock", "private", "pid", "ncalrpc"] {
            fs::create_dir(root.join(sub)).unwrap();
        }
        let sockets = root.join("winbindd");
        fs::create_dir(&sockets).unwrap();
        fs::set_permissions(&sockets, fs::Permissions::from_mode(0o755)).unwrap();
        let conf = root.join("smb.conf");
        let at = |sub: &str| root.join(sub).display().to_string();
        fs::write(
            &conf,
            format!(
                "[global]\n\
                 workgroup = {DOMAIN}\n\
                 netbios name = {HOST}\n\
                 server role = classic primary domain controller\n\
                 domain logons = yes\n\
                 domain master = yes\n\
                 passdb backend = tdbsam\n\
                 state directory = {}\n\
                 cache directory = {}\n\
                 lock directory = {}\n\
                 private dir = {}\n\
                 pid directory = {}\n\
                 ncalrpc dir = {}\n\
                 winbindd socket directory = {}\n\
                 log file = {}\n\
                 idmap config * : backend = tdb\n\
                 idmap config * : range = 100000-199999\n\
                 template shell = /bin/sh\n\
                 template homedir = /home/%D/%U\n\
                 winbind expand groups = 1\n\
                 winbind enum users = yes\n\
                 winbind enum groups = yes\n",
                at("state"),
                at("cache"),
                at("lock"),
                at("private"),
                at("pid"),
                at("ncalrpc"),
                at("winbindd"),
                at("log.%m"),
            ),
        )
        .unwrap();
        let conf = conf.to_str().unwrap();

        let added = run(
            &tools.pdbedit,
            &["-s", conf, "-a", "-u", USER, "-t"],
            "x9!Passw0rd\nx9!Passw0rd\n",
        );
        let user = sid_after(&added, "User SID:");
        let local = run(&tools.net, &["-s", conf, "getlocalsid"], "");
        let domain = sid_after(&local, " is:");
        let map = |name: &str, unix: &str, rid: u32, kind: &str| {
            run(
                &tools.net,
                &[
                    "-s",
                    conf,
                    "groupmap",
                    "add",
                    &format!("ntgroup={name}"),
                    &format!("unixgroup={unix}"),
                    &format!("rid={rid}"),
                    &format!("type={kind}"),
                ],
                "",
            );
        };
        map("Domain Users", PRIMARY_GROUP, 513, "domain");
        map(LOCAL_GROUP, LOCAL_GROUP_UNIX, LOCAL_GROUP_RID, "local");
        run(
            &tools.net,
            &[
                "-s",
                conf,
                "groupmap",
                "addmem",
                &format!("{domain}-{LOCAL_GROUP_RID}"),
                &user.to_string(),
            ],
            "",
        );

        let log = fs::File::create(root.join("winbindd.out")).unwrap();
        let child = Command::new("setpriv")
            .args(["--pdeathsig", "KILL", "--", "unshare"])
            .args(["--pid", "--fork", "--kill-child", "--"])
            .args(["sh", "-c", "\"$@\" & wait", "sh"])
            .arg(&tools.winbindd)
            .args(["-s", conf, "-F", "--no-process-group", "-d", "1"])
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let rig = Winbindd {
            dir,
            child,
            domain,
            user,
        };

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match Client::connect(rig.sockets()) {
                Ok(_) => break,
                Err(Error::Version(version)) => {
                    return Err(format!("this winbindd speaks interface version {version}"));
                }
                Err(err) if Instant::now() > deadline => {
                    panic!("winbindd did not come up: {err}\n{}", rig.log());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        Ok(rig)
    }

    fn sockets(&self) -> PathBuf {
        self.dir.path().join("winbindd")
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("winbindd.out")).unwrap_or_default()
    }
}

impl Drop for Winbindd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !started_under(self.dir.path()).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn started_under(dir: &Path) -> Vec<String> {
    let needle = dir.as_os_str().as_encoded_bytes();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|pid| pid.bytes().all(|b| b.is_ascii_digit()))
        .filter(|pid| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|cmdline| cmdline.windows(needle.len()).any(|part| part == needle))
        })
        .collect()
}

fn run(tool: &Path, args: &[&str], input: &str) -> String {
    let mut child = Command::new(tool)
        .args(args)
        .env("_NO_WINBINDD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{} {args:?}: {}{}",
        tool.display(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8(output.stdout).unwrap()
}

fn sid_after(output: &str, label: &str) -> Sid {
    output
        .lines()
        .find_map(|line| line.split_once(label))
        .and_then(|(_, sid)| sid.trim().parse().ok())
        .unwrap_or_else(|| panic!("no SID after {label:?} in {output:?}"))
}

#[test]
fn winbindd() {
    let rig = match tools().and_then(|tools| Winbindd::start(&tools).map(|rig| (rig, tools))) {
        Ok(rig) => rig,
        Err(why) => return truenas_testkit::skip!(REQUIRE, why),
    };
    let (rig, tools) = rig;
    let mut client = Client::connect(rig.sockets()).unwrap();

    let group: Sid = format!("{}-{LOCAL_GROUP_RID}", rig.domain).parse().unwrap();
    truenas_testkit::check!("daemon", || daemon(&mut client));
    truenas_testkit::check!("domains", || domains(&mut client, &rig.domain));
    truenas_testkit::check!("accounts", || accounts(&mut client, &tools, &rig, &group));
    truenas_testkit::check!("mapping", || mapping(&mut client, &tools, &rig.user, &group));
    truenas_testkit::check!("lists", || lists(&mut client));
    truenas_testkit::check!("strangers", || strangers(&mut client));
    truenas_testkit::check!("either", || either(&rig, &tools, &group));

    client.ping().unwrap();

    let dir = rig.dir.path().to_owned();
    drop(rig);
    assert_eq!(started_under(&dir), Vec::<String>::new());
}

fn daemon(client: &mut Client) {
    client.ping().unwrap();
    let info = client.info().unwrap();
    assert_eq!(info.separator, '\\');
    assert!(!info.version.is_empty());
    assert_eq!(client.netbios_name().unwrap(), HOST);
    assert_eq!(client.domain_name().unwrap(), DOMAIN);
}

fn domains(client: &mut Client, sid: &Sid) {
    let domains = client.domains().unwrap();
    let builtin = domains.iter().find(|d| d.name == "BUILTIN").expect("BUILTIN");
    assert_eq!(builtin.sid, Some("S-1-5-32".parse().unwrap()));
    assert_eq!(builtin.kind, TrustKind::Local);
    assert!(builtin.online);
    let own = domains.iter().find(|d| d.name == DOMAIN).expect(DOMAIN);
    assert_eq!(own.kind, TrustKind::Pdc);
    assert!(own.online);
    assert_eq!(own.sid.as_ref(), Some(sid));

    let info = client.domain_info(DOMAIN).unwrap().unwrap();
    assert_eq!(info.name, DOMAIN);
    assert_eq!(info.sid, Some(sid.clone()));
    assert!(info.primary);
    assert!(!info.active_directory);
    assert!(!client.domain_info("BUILTIN").unwrap().unwrap().primary);
    assert_eq!(client.domain_info("NOSUCHDOMAIN").unwrap(), None);
    for (name, domain_sid) in [("BUILTIN", "S-1-5-32".parse().unwrap()), (DOMAIN, sid.clone())] {
        let named = client.lookup_sid(&domain_sid).unwrap().unwrap();
        assert_eq!(
            (named.domain.as_str(), named.name.as_str(), named.kind),
            (name, "", SidType::Domain)
        );
    }

    let dc = client.ping_dc(DOMAIN).unwrap();
    assert!(dc.to_ascii_uppercase().starts_with(HOST), "{dc}");
}

fn accounts(client: &mut Client, tools: &Tools, rig: &Winbindd, group: &Sid) {
    let (domain, user) = (&rig.domain, &rig.user);
    let qualified = format!("{DOMAIN}\\{USER}");
    assert_eq!(
        client.lookup_name(DOMAIN, USER).unwrap(),
        Some((user.clone(), SidType::User))
    );
    let name = client.lookup_sid(user).unwrap().unwrap();
    assert_eq!((name.domain.as_str(), name.name.as_str()), (DOMAIN, USER));
    assert_eq!(name.kind, SidType::User);

    let entry = client.getpwnam(&qualified).unwrap().unwrap();
    assert_eq!(entry.name, USER);
    assert_eq!((entry.uid, entry.gid), (tools.uid, tools.gid));
    assert_eq!(entry.dir, format!("/home/{DOMAIN}/{USER}"));
    assert_eq!(entry.shell, "/bin/sh");
    assert_eq!(client.getpwuid(tools.uid).unwrap(), Some(entry.clone()));
    assert_eq!(client.getpwsid(user).unwrap(), Some(entry));

    assert_eq!(
        client.lookup_name(DOMAIN, LOCAL_GROUP).unwrap(),
        Some((group.clone(), SidType::Alias))
    );
    let entry = client
        .getgrnam(&format!("{DOMAIN}\\{LOCAL_GROUP}"))
        .unwrap()
        .unwrap();
    assert_eq!(entry.name, LOCAL_GROUP);
    assert_eq!(entry.gid, tools.local_gid);
    assert_eq!(entry.members, std::slice::from_ref(&qualified));
    assert_eq!(client.getgrgid(entry.gid).unwrap(), Some(entry.clone()));

    let mut gids = client.getgrouplist(&qualified).unwrap().unwrap();
    gids.sort_unstable();
    let mut expected = [tools.gid, tools.local_gid];
    expected.sort_unstable();
    assert_eq!(gids, expected);
    let mut sids = client.user_sids(user).unwrap().unwrap();
    sids.sort();
    let primary: Sid = format!("{domain}-513").parse().unwrap();
    let mut expected = [user.clone(), primary, group.clone()];
    expected.sort();
    assert_eq!(sids, expected);
}

fn mapping(client: &mut Client, tools: &Tools, user: &Sid, group: &Sid) {
    let gid = tools.local_gid;
    let stranger: Sid = "S-1-5-21-1-2-3-500".parse().unwrap();
    let ids = client
        .sids_to_ids(&[user.clone(), stranger, group.clone()])
        .unwrap();
    assert_eq!(ids[0], Some(UnixId::uid(tools.uid)));
    assert_eq!(ids[1], None);
    assert_eq!(ids[2].map(|id| (id.kind, id.id)), Some((IdKind::Gid, gid)));

    let sids = client
        .ids_to_sids(&[UnixId::uid(tools.uid), UnixId::gid(gid)])
        .unwrap();
    assert_eq!(sids, [Some(user.clone()), Some(group.clone())]);
    assert!(client.sids_to_ids(&[]).unwrap().is_empty());
}

fn lists(client: &mut Client) {
    assert_eq!(client.user_names(DOMAIN).unwrap(), [USER]);
    assert_eq!(client.user_names("").unwrap(), [USER]);
    let groups = client.group_names(DOMAIN).unwrap();
    assert!(groups.iter().any(|g| g == "domain users"), "{groups:?}");

    assert_eq!(client.passwd_entries().unwrap().count(), 0);
    assert_eq!(client.group_entries().unwrap().count(), 0);
}

fn either(rig: &Winbindd, tools: &Tools, group: &Sid) {
    let mut client = truenas_ds_client::Client::connect_at(Backend::Winbind, rig.sockets()).unwrap();
    let qualified = format!("{DOMAIN}\\{USER}");
    let user = client.user_by_name(&qualified).unwrap().unwrap();
    assert_eq!((user.uid, user.gid), (tools.uid, tools.gid));
    assert_eq!(client.user_by_uid(tools.uid).unwrap(), Some(user));
    let entry = client.group_by_gid(tools.local_gid).unwrap().unwrap();
    assert_eq!(entry.name, LOCAL_GROUP);
    assert_eq!(
        client.group_by_name(&format!("{DOMAIN}\\{LOCAL_GROUP}")).unwrap(),
        Some(entry)
    );
    let mut gids = client.groups_of(&qualified).unwrap().unwrap();
    gids.sort_unstable();
    let mut expected = [tools.gid, tools.local_gid];
    expected.sort_unstable();
    assert_eq!(gids, expected);
    assert_eq!(client.groups_of("TESTGROUP\\nosuchuser").unwrap(), None);

    let ids = [UnixId::uid(tools.uid), UnixId::gid(tools.local_gid)];
    let sids = [rig.user.clone(), group.clone()];
    assert_eq!(client.sids_to_ids(&sids).unwrap(), ids.map(Some));
    assert_eq!(client.ids_to_sids(&ids).unwrap(), sids.map(Some));
    assert_eq!(client.users().unwrap().count(), 0);
    assert_eq!(client.groups().unwrap().count(), 0);
    let domains = client.domains().unwrap().unwrap();
    assert!(domains.iter().any(|d| d.name == DOMAIN));
    assert_eq!(client.account(&qualified, "sshd").unwrap(), None);
}

fn strangers(client: &mut Client) {
    let stranger: Sid = "S-1-5-21-1-2-3-500".parse().unwrap();
    assert_eq!(client.getpwnam("TESTGROUP\\nosuchuser").unwrap(), None);
    assert_eq!(client.getpwuid(4_000_000_000).unwrap(), None);
    assert_eq!(client.getpwsid(&stranger).unwrap(), None);
    assert_eq!(client.getgrnam("TESTGROUP\\nosuchgroup").unwrap(), None);
    assert_eq!(client.getgrgid(4_000_000_000).unwrap(), None);
    assert_eq!(client.getgrouplist("TESTGROUP\\nosuchuser").unwrap(), None);
    assert_eq!(client.lookup_name(DOMAIN, "nosuchuser").unwrap(), None);
    assert_eq!(client.lookup_sid(&stranger).unwrap(), None);
    assert_eq!(client.user_sids(&stranger).unwrap(), None);
}
