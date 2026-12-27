// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The client against real sssd.

mod on_loop;

use std::fs;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use truenas_testkit::live::client_certificate;

use truenas_ds_client::sss::{Account, Client, Pam, PamStatus};
use truenas_ds_client::{Backend, Error, Group, IdKind, Passwd, Sid, Status, UnixId};

const REQUIRE: &str = "TRUENAS_DS_REQUIRE_SSSD";
const ROOT: &str = "TRUENAS_DS_SSSD_ROOT";
const SLAPD_ROOT: &str = "TRUENAS_DS_SLAPD_ROOT";

const DOMAIN: &str = "files.test";
const DIRECTORY: &str = "ldap.test";
const IDLE: u64 = 10;

const PASSWD: &str = "\
dsalice:x:2970001:2970513:Alice A.:/home/dsalice:/bin/sh
dsbob:x:2970002:2970513:Bob B.:/home/dsbob:/bin/bash
";
const GROUP: &str = "\
dsstaff:x:2970513:
dsops:x:2970600:dsalice,dsbob
dsempty:x:2970601:
";

const SCHEMA: &str = "\
attributetype ( 1.3.6.1.4.1.32473.1.1 NAME 'dsSid'
    EQUALITY caseExactIA5Match
    SYNTAX 1.3.6.1.4.1.1466.115.121.1.26 SINGLE-VALUE )
objectclass ( 1.3.6.1.4.1.32473.2.1 NAME 'dsSidObject'
    AUXILIARY MAY ( dsSid ) )
";

const LDIF: &str = "\
dn: dc=ds,dc=test
objectClass: dcObject
objectClass: organization
dc: ds
o: ds

dn: uid=ldalice,dc=ds,dc=test
objectClass: account
objectClass: posixAccount
objectClass: shadowAccount
objectClass: dsSidObject
uid: ldalice
cn: Alice L.
gecos: Alice L.
uidNumber: 2980001
gidNumber: 2980513
homeDirectory: /home/ldalice
loginShell: /bin/sh
dsSid: S-1-5-21-11-22-33-1104
entryUUID: 00112233-4455-4677-8899-aabbccddeeff

dn: uid=ldexpired,dc=ds,dc=test
objectClass: account
objectClass: posixAccount
objectClass: shadowAccount
objectClass: dsSidObject
uid: ldexpired
cn: Expired E.
gecos: Expired E.
uidNumber: 2980002
gidNumber: 2980513
homeDirectory: /home/ldexpired
loginShell: /bin/sh
shadowExpire: 1
dsSid: S-1-5-21-11-22-33-1105
entryUUID: 10112233-4455-4677-8899-aabbccddeeff

dn: cn=ldstaff,dc=ds,dc=test
objectClass: posixGroup
objectClass: dsSidObject
cn: ldstaff
gidNumber: 2980513
dsSid: S-1-5-21-11-22-33-513
entryUUID: 20112233-4455-4677-8899-aabbccddeeff

dn: cn=ldops,dc=ds,dc=test
objectClass: posixGroup
objectClass: dsSidObject
cn: ldops
gidNumber: 2980600
memberUid: ldalice
memberUid: ldexpired
memberUid: root
dsSid: S-1-5-21-11-22-33-1200
entryUUID: 30112233-4455-4677-8899-aabbccddeeff

dn: uid=lddave,dc=ds,dc=test
objectClass: account
objectClass: posixAccount
uid: lddave
uid: root
cn: Dave D.
gecos: Dave D.
uidNumber: 2980005
gidNumber: 2980513
homeDirectory: /home/lddave
loginShell: /bin/sh
entryUUID: 40112233-4455-4677-8899-aabbccddeeff

dn: uid=root,dc=ds,dc=test
objectClass: account
objectClass: posixAccount
uid: root
cn: Root R.
gecos: Root R.
uidNumber: 2980009
gidNumber: 2980513
homeDirectory: /home/ldroot
loginShell: /bin/sh

dn: cn=root,dc=ds,dc=test
objectClass: posixGroup
cn: root
gidNumber: 2980700
memberUid: ldalice
";

const HIDDEN: [&str; 4] = ["run", "var/lib/sss", "var/log/sssd", "etc/sssd"];

const RIG: &str = r#"set -e
root=$1
state=$2
mount --make-rprivate /
if [ "$root" != / ]; then
    mount --bind /dev "$root/dev"
fi
mount -t proc proc "$root/proc"
mount -t tmpfs -o mode=0755 tmpfs "$root/run"
mount -t tmpfs -o mode=0755 tmpfs "$root/var/lib/sss"
for dir in db mc pipes pubconf/krb5.include.d keytabs secrets gpo_cache; do
    mkdir -p "$root/var/lib/sss/$dir"
done
# Builds differ in where they keep the cache.
mkdir -p "$root/run/sssd-cache/db" "$root/run/sssd-cache/mc"
chmod 700 "$root/var/lib/sss/db" "$root/run/sssd-cache/db"
mount --bind "$state/pipes" "$root/var/lib/sss/pipes"
if [ -d "$root/var/log/sssd" ]; then
    mount -t tmpfs tmpfs "$root/var/log/sssd"
fi
mount --bind "$state/passwd" "$root/etc/passwd"
mount --bind "$state/group" "$root/etc/group"
mount -t tmpfs -o mode=0755 tmpfs "$root/etc/sssd"
mkdir "$root/etc/sssd/conf.d"
cp "$state/sssd.conf" "$root/etc/sssd/sssd.conf"
chmod 600 "$root/etc/sssd/sssd.conf"
exec chroot "$root" /usr/sbin/sssd -i --logger=stderr
"#;

const ROOT_DN: &str = "cn=admin,dc=ds,dc=test";

struct Slapd {
    child: Child,
    port: u16,
    tls_port: u16,
    root_password: String,
    client: PathBuf,
    client_key: PathBuf,
}

impl Slapd {
    fn start(state: &Path) -> Result<Slapd, String> {
        let root = std::env::var_os(SLAPD_ROOT)
            .map(PathBuf::from)
            .unwrap_or_else(|| "/".into());
        let tool = |name: &str| {
            let path = root.join("usr/sbin").join(name);
            path.is_file()
                .then_some(path)
                .ok_or_else(|| format!("no {name} under {}", root.display()))
        };
        let (slapd, slapadd) = (tool("slapd")?, tool("slapadd")?);

        let dir = state.join("ldap");
        fs::create_dir_all(dir.join("db")).unwrap();
        fs::write(dir.join("ds.schema"), SCHEMA).unwrap();
        fs::write(dir.join("data.ldif"), LDIF).unwrap();
        let (server, server_key) = certificate(&dir, "server", "/CN=localhost")?;
        let (client, client_key) = certificate(&dir, "client", "/CN=client")?;
        let root_password = truenas_testkit::live::random_hex(16);
        let conf = dir.join("slapd.conf");
        let schema = root.join("etc/ldap/schema");
        fs::write(
            &conf,
            format!(
                "include {schema}/core.schema\n\
                 include {schema}/cosine.schema\n\
                 include {schema}/nis.schema\n\
                 include {dir}/ds.schema\n\
                 modulepath {modules}\n\
                 moduleload back_mdb\n\
                 pidfile {dir}/slapd.pid\n\
                 argsfile {dir}/slapd.args\n\
                 TLSCertificateFile {server}\n\
                 TLSCertificateKeyFile {server_key}\n\
                 TLSCACertificateFile {client}\n\
                 TLSVerifyClient try\n\
                 database mdb\n\
                 maxsize 16777216\n\
                 suffix \"dc=ds,dc=test\"\n\
                 directory {dir}/db\n\
                 rootdn \"{ROOT_DN}\"\n\
                 rootpw {root_password}\n\
                 access to *\n    \
                 by dn.exact=\"cn=client\" read\n    \
                 by tls_ssf=1 none\n    \
                 by * read\n",
                schema = schema.display(),
                modules = root.join("usr/lib/ldap").display(),
                dir = dir.display(),
                server = server.display(),
                server_key = server_key.display(),
                client = client.display(),
            ),
        )
        .unwrap();
        let loaded = Command::new(slapadd)
            .env("LDAPNOINIT", "1")
            .arg("-f")
            .arg(&conf)
            .arg("-l")
            .arg(dir.join("data.ldif"))
            .output()
            .map_err(|e| format!("slapadd: {e}"))?;
        assert!(
            loaded.status.success(),
            "slapadd: {}",
            String::from_utf8_lossy(&loaded.stderr)
        );

        let output = dir.join("slapd.out");
        for _ in 0..5 {
            let listeners = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
            let [port, tls_port] = listeners
                .each_ref()
                .map(|listener| listener.local_addr().unwrap().port());
            drop(listeners);
            let _ = fs::remove_file(dir.join("slapd.pid"));
            let log = fs::File::create(&output).unwrap();
            let urls = format!("ldap://127.0.0.1:{port}/ ldaps://127.0.0.1:{tls_port}/");
            let child = Command::new(&slapd)
                .arg("-f")
                .arg(&conf)
                .args(["-h", &urls, "-d", "0"])
                .env("LDAPNOINIT", "1")
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .map_err(|e| format!("slapd: {e}"))?;
            let mut served = Slapd {
                child,
                port,
                tls_port,
                root_password: root_password.clone(),
                client: client.clone(),
                client_key: client_key.clone(),
            };
            let pid = served.child.id().to_string();
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                let bound = fs::read_to_string(dir.join("slapd.pid")).is_ok_and(|text| text.trim() == pid);
                if bound && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    return Ok(served);
                }
                let gone = served.child.try_wait().unwrap();
                let said = fs::read_to_string(&output).unwrap_or_default();
                if gone.is_some() && said.contains("Address already in use") {
                    break;
                }
                assert!(
                    gone.is_none() && Instant::now() < deadline,
                    "slapd did not serve ({gone:?}): {said}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        panic!("slapd found every port it was given in use");
    }
}

impl Drop for Slapd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn certificate(dir: &Path, name: &str, subject: &str) -> Result<(PathBuf, PathBuf), String> {
    let certificate = dir.join(format!("{name}.pem"));
    let key = dir.join(format!("{name}.key"));
    let made = Command::new("openssl")
        .args([
            "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", subject,
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .map_err(|e| format!("openssl: {e}"))?;
    assert!(
        made.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&made.stderr)
    );
    Ok((certificate, key))
}

struct Sssd {
    child: Child,
    directory: Option<Slapd>,
    dir: tempfile::TempDir,
}

impl Sssd {
    fn start() -> Result<Sssd, String> {
        if fs::metadata("/proc/self").map_err(|e| e.to_string())?.uid() != 0 {
            return Err("it needs root".into());
        }
        let root = std::env::var_os(ROOT)
            .map(PathBuf::from)
            .unwrap_or_else(|| "/".into());
        if !root.join("usr/sbin/sssd").is_file() {
            return Err(format!("no sssd under {}", root.display()));
        }
        for tool in ["unshare", "mount", "chroot"] {
            let found = std::env::var_os("PATH")
                .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(tool).is_file()));
            if !found {
                return Err(format!("no {tool} found"));
            }
        }
        let made = Command::new("unshare")
            .args(["--mount", "--pid", "--fork", "--kill-child", "true"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("unshare: {e}"))?;
        if !made.status.success() {
            return Err(format!(
                "no namespaces here: {}",
                String::from_utf8_lossy(&made.stderr).trim()
            ));
        }

        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let real = state.canonicalize().unwrap();
        let real_root = root.canonicalize().unwrap();
        for hidden in HIDDEN {
            let hidden = real_root.join(hidden);
            assert!(
                !real.starts_with(&hidden),
                "the temporary directory {} is under {}, which the daemon's \
                 namespace covers: set TMPDIR elsewhere",
                real.display(),
                hidden.display()
            );
        }
        for (file, added) in [("passwd", PASSWD), ("group", GROUP)] {
            let mut text =
                fs::read_to_string(root.join("etc").join(file)).map_err(|e| format!("{file}: {e}"))?;
            if !text.ends_with('\n') {
                text.push('\n');
            }
            fs::write(state.join(file), text + added).unwrap();
        }
        let directory = match Slapd::start(state) {
            Ok(served) => Some(served),
            Err(why) if required() => return Err(why),
            Err(why) => {
                truenas_testkit::ignored!("directory_domain", why);
                None
            }
        };
        let (domains, section) = match &directory {
            None => (DOMAIN.to_owned(), String::new()),
            Some(served) => (
                format!("{DOMAIN}, {DIRECTORY}"),
                format!(
                    "\n\
                     [domain/{DIRECTORY}]\n\
                     id_provider = ldap\n\
                     ldap_uri = ldap://127.0.0.1:{}\n\
                     ldap_search_base = dc=ds,dc=test\n\
                     ldap_schema = rfc2307\n\
                     ldap_id_use_start_tls = false\n\
                     ldap_user_objectsid = dsSid\n\
                     ldap_group_objectsid = dsSid\n\
                     auth_provider = none\n\
                     access_provider = ldap\n\
                     ldap_access_order = expire\n\
                     ldap_account_expire_policy = shadow\n\
                     enumerate = true\n",
                    served.port
                ),
            ),
        };
        let private = state.join("pipes/private");
        fs::create_dir_all(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(
            state.join("sssd.conf"),
            format!(
                "[sssd]\n\
                 services = nss, pam\n\
                 domains = {domains}\n\
                 \n\
                 [nss]\n\
                 client_idle_timeout = {IDLE}\n\
                 entry_negative_timeout = 0\n\
                 \n\
                 [pam]\n\
                 \n\
                 [domain/{DOMAIN}]\n\
                 id_provider = proxy\n\
                 proxy_lib_name = files\n\
                 auth_provider = none\n\
                 access_provider = simple\n\
                 simple_allow_users = dsalice\n\
                 enumerate = true\n\
                 {section}"
            ),
        )
        .unwrap();
        fs::write(state.join("rig.sh"), RIG).unwrap();

        let log = fs::File::create(state.join("sssd.out")).unwrap();
        let child = Command::new("unshare")
            .args(["--mount", "--pid", "--fork", "--kill-child", "sh"])
            .arg(state.join("rig.sh"))
            .arg(&root)
            .arg(state)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .map_err(|e| format!("unshare: {e}"))?;
        let mut rig = Sssd {
            child,
            directory,
            dir,
        };

        let last = match rig.directory {
            Some(_) => "ldalice",
            None => "dsalice",
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let served = Client::connect(rig.pipes()).and_then(|mut client| {
                client.getpwnam("dsalice")?;
                client.getpwnam(last)
            });
            if let Ok(Some(_)) = served {
                return Ok(rig);
            }
            if let Some(status) = rig.child.try_wait().unwrap() {
                panic!("sssd exited ({status}):\n{}", rig.log());
            }
            if Instant::now() > deadline {
                panic!("sssd did not serve: {served:?}\n{}", rig.log());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn pipes(&self) -> PathBuf {
        self.dir.path().join("pipes")
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("sssd.out")).unwrap_or_default()
    }
}

impl Drop for Sssd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn required() -> bool {
    std::env::var_os(REQUIRE).is_some_and(|v| v == "1")
}

fn passwd(name: &str, uid: u32, gecos: &str, shell: &str) -> Passwd {
    Passwd {
        name: name.into(),
        uid,
        gid: 2970513,
        gecos: gecos.into(),
        dir: format!("/home/{name}"),
        shell: shell.into(),
    }
}

fn group(name: &str, gid: u32, members: &[&str]) -> Group {
    Group {
        name: name.into(),
        gid,
        members: members.iter().map(|m| (*m).to_owned()).collect(),
    }
}

#[test]
fn sssd() {
    let rig = match Sssd::start() {
        Ok(rig) => rig,
        Err(why) => return truenas_testkit::skip!(REQUIRE, why),
    };
    let mut client = Client::connect(rig.pipes()).unwrap();

    truenas_testkit::check!("users", || users(&mut client));
    truenas_testkit::check!("groups", || groups(&mut client));
    truenas_testkit::check!("strangers", || strangers(&mut client));
    truenas_testkit::check!("without_sids", || without_sids(&mut client));
    truenas_testkit::check!("walks", || walks(&mut client));
    truenas_testkit::check!("accounts", || accounts(&rig.pipes()));
    truenas_testkit::check!("either", || either(&rig.pipes()));
    if let Some(directory) = &rig.directory {
        truenas_testkit::check!("with_sids", || with_sids(&mut client, &rig.pipes()));
        truenas_testkit::check!("cache_agrees", || cache_agrees(&mut client, directory.port));
        truenas_testkit::check!("certificate_bind", || certificate_bind(directory));
    }
    truenas_testkit::check!("idle_connection", || idle_connection(&mut client, &rig.pipes()));
    if let Some(directory) = &rig.directory {
        truenas_testkit::check!("refresh_agrees", || refresh_agrees(directory));
        truenas_testkit::check!("certificate_maps", || certificate_maps(directory));
    }
}

fn certificate_maps(directory: &Slapd) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Mapping};
    use truenas_ldap::client::{Attribute, Modification};

    let published = client_certificate("ldalice");
    let other = client_certificate("nobody");
    let admin = on_loop::Conn::open(&format!("ldap://127.0.0.1:{}", directory.port)).unwrap();
    admin
        .bind_simple(ROOT_DN, directory.root_password.as_bytes())
        .unwrap();
    admin
        .modify(
            "uid=ldalice,dc=ds,dc=test",
            &[
                Modification::Add(Attribute {
                    name: "objectClass".to_owned(),
                    values: vec![b"pkiUser".to_vec()],
                }),
                Modification::Add(Attribute {
                    name: "userCertificate;binary".to_owned(),
                    values: vec![published.clone()],
                }),
            ],
        )
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let settings = Settings::parse(&format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain {DIRECTORY}]\nkind = ldap\nuris = ldap://127.0.0.1:{}\nbase = dc=ds,dc=test\n\
         schema = rfc2307\nunix_nss_info = yes\ncertificates = yes\n",
        dir.path().join("cache").display(),
        directory.port,
    ))
    .unwrap();
    on_loop::build(&settings, Secrets::default()).unwrap();
    let cache = Cache::open(&settings.cache.path).unwrap();
    let mapped = cache.user_by_certificate(&published).unwrap().unwrap();
    assert_eq!(
        (mapped.user.name.as_str(), mapped.by),
        ("ldalice", Mapping::Published)
    );
    assert_eq!(cache.user_by_certificate(&other).unwrap(), None);
    assert_eq!(cache.trusted_cas(DIRECTORY).unwrap(), Some(Vec::new()));
}

fn cache_agrees(client: &mut Client, port: u16) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Case, Identity, Page};

    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain {DIRECTORY}]\nkind = ldap\nuris = ldap://127.0.0.1:{port}\nbase = dc=ds,dc=test\n\
         schema = rfc2307\nunix_nss_info = yes\n",
        dir.path().join("cache").display(),
    );
    let settings = Settings::parse(&text).unwrap();
    on_loop::build(&settings, Secrets::default()).unwrap();
    let cache = Cache::open(&settings.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    assert_eq!(cache.domains().unwrap(), [DIRECTORY]);
    let users = cache.users(&all).unwrap();
    let groups = cache.groups(&all).unwrap();
    let names = |names: Vec<&str>| names.into_iter().map(str::to_owned).collect::<Vec<_>>();
    assert_eq!(
        users.iter().map(|user| user.name.clone()).collect::<Vec<_>>(),
        names(vec!["ldalice", "lddave", "ldexpired"])
    );
    assert_eq!(
        groups.iter().map(|group| group.name.clone()).collect::<Vec<_>>(),
        names(vec!["ldops", "ldstaff"])
    );
    let uuid = |first: u8| Identity::Ldap {
        entry_uuid: Some([
            first, 0x11, 0x22, 0x33, 0x44, 0x55, 0x46, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]),
    };
    assert_eq!(
        users.iter().map(|user| user.identity.clone()).collect::<Vec<_>>(),
        [uuid(0x00), uuid(0x40), uuid(0x10)]
    );
    assert_eq!(
        groups
            .iter()
            .map(|group| group.identity.clone())
            .collect::<Vec<_>>(),
        [uuid(0x30), uuid(0x20)]
    );
    let by_uuid = |text: &str| -> truenas_ds_cache::Uuid { text.parse().unwrap() };
    for (text, name) in [
        ("00112233-4455-4677-8899-aabbccddeeff", "ldalice"),
        ("10112233-4455-4677-8899-aabbccddeeff", "ldexpired"),
        ("40112233-4455-4677-8899-aabbccddeeff", "lddave"),
    ] {
        let user = cache.user_by_uuid(&by_uuid(text)).unwrap();
        assert_eq!(user.map(|user| user.name).as_deref(), Some(name));
    }
    for (text, name) in [
        ("20112233-4455-4677-8899-aabbccddeeff", "ldstaff"),
        ("30112233-4455-4677-8899-aabbccddeeff", "ldops"),
    ] {
        let group = cache.group_by_uuid(&by_uuid(text)).unwrap();
        assert_eq!(group.map(|group| group.name).as_deref(), Some(name));
    }
    assert_eq!(client.getpwnam("LDALICE").unwrap(), None);
    assert_eq!(client.getgrnam("LDOPS").unwrap(), None);
    assert_eq!(cache.user_by_name("LDALICE", Case::Daemon).unwrap(), None);
    assert_eq!(cache.group_by_name("LDOPS", Case::Daemon).unwrap(), None);
    let alice = cache.user_by_name("LDALICE", Case::Insensitive).unwrap();
    assert_eq!(alice.map(|user| user.name).as_deref(), Some("ldalice"));

    for user in &users {
        let entry = client.getpwnam(&user.name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("sssd does not know {}", user.name));
        assert_eq!(
            (
                &*entry.name,
                entry.uid,
                entry.gid,
                &*entry.gecos,
                &*entry.dir,
                &*entry.shell
            ),
            (
                &*user.name,
                user.uid,
                user.gid,
                &*user.gecos,
                &*user.home,
                &*user.shell
            ),
            "{user:?}"
        );
    }
    for group in &groups {
        let entry = client.getgrnam(&group.name).unwrap();
        let entry = entry.unwrap_or_else(|| panic!("sssd does not know {}", group.name));
        let mut members = entry.members.clone();
        members.sort();
        members.dedup();
        assert_eq!(
            (&*entry.name, entry.gid, &members),
            (&*group.name, group.gid, &group.members),
            "{group:?}"
        );
    }
    let qualified = format!("root@{DIRECTORY}");
    for name in ["root", qualified.as_str()] {
        assert_eq!(client.getpwnam(name).unwrap(), None, "{name}");
        assert_eq!(client.getgrnam(name).unwrap(), None, "{name}");
        assert_eq!(cache.user_by_name(name, Case::Daemon).unwrap(), None, "{name}");
        assert_eq!(cache.group_by_name(name, Case::Daemon).unwrap(), None, "{name}");
    }
    assert_eq!(client.getpwuid(2980009).unwrap(), None);
    assert_eq!(client.getgrgid(2980700).unwrap(), None);
    assert_eq!(cache.user_by_uid(2980009).unwrap(), None);
    assert_eq!(cache.group_by_gid(2980700).unwrap(), None);
}

fn refresh_agrees(directory: &Slapd) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Page, Pass};
    use truenas_ldap::client::{Attribute, Modification};

    let settings = |path: &Path, presence: u32| {
        Settings::parse(&format!(
            "[cache]\npath = {}\nverify = 0\npresence = {presence}\n\n\
             [domain {DIRECTORY}]\nkind = ldap\nuris = ldap://127.0.0.1:{}\nbase = dc=ds,dc=test\n\
             schema = rfc2307\nunix_nss_info = yes\n",
            path.display(),
            directory.port,
        ))
        .unwrap()
    };
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let kept = settings(&dir.path().join("cache"), 3600);
    let built = on_loop::build(&kept, Secrets::default()).unwrap();
    assert_eq!((built.domains[0].pass, built.derived), (Pass::Whole, true));
    let again = on_loop::refresh(&kept, Secrets::default()).unwrap();
    let domain = &again.domains[0];
    assert_eq!(
        (domain.pass, domain.changed, again.derived),
        (Pass::Changes, 0, false)
    );
    assert_eq!(
        (domain.users, domain.groups),
        (built.domains[0].users, built.domains[0].groups)
    );

    let admin = on_loop::Conn::open(&format!("ldap://127.0.0.1:{}", directory.port)).unwrap();
    admin
        .bind_simple(ROOT_DN, directory.root_password.as_bytes())
        .unwrap();
    let value = |name: &str, values: &[&str]| Attribute {
        name: name.to_owned(),
        values: values.iter().map(|value| value.as_bytes().to_vec()).collect(),
    };
    admin
        .add(
            "uid=ldcarol,dc=ds,dc=test",
            &[
                value("objectClass", &["account", "posixAccount"]),
                value("uid", &["ldcarol"]),
                value("cn", &["Carol L."]),
                value("uidNumber", &["2980003"]),
                value("gidNumber", &["2980513"]),
                value("homeDirectory", &["/home/ldcarol"]),
                value("loginShell", &["/bin/sh"]),
            ],
        )
        .unwrap();
    admin
        .modify(
            "uid=ldalice,dc=ds,dc=test",
            &[Modification::Replace(value("gecos", &["Alice Changed"]))],
        )
        .unwrap();
    admin
        .modify(
            "cn=ldops,dc=ds,dc=test",
            &[Modification::Add(value("memberUid", &["ldcarol"]))],
        )
        .unwrap();
    admin.delete("uid=ldexpired,dc=ds,dc=test").unwrap();

    let changes = on_loop::refresh(&kept, Secrets::default()).unwrap();
    assert_eq!((changes.domains[0].pass, changes.derived), (Pass::Changes, true));
    let cache = Cache::open(&kept.cache.path).unwrap();
    let names = |cache: &Cache| -> Vec<String> {
        cache
            .users(&all)
            .unwrap()
            .into_iter()
            .map(|user| user.name)
            .collect()
    };
    assert_eq!(names(&cache), ["ldalice", "ldcarol", "lddave", "ldexpired"]);
    let alice = cache
        .user_by_name("ldalice", truenas_ds_cache::Case::Daemon)
        .unwrap();
    assert_eq!(alice.map(|user| user.gecos).as_deref(), Some("Alice Changed"));

    let checking = settings(&dir.path().join("cache"), 0);
    let checked = on_loop::refresh(&checking, Secrets::default()).unwrap();
    assert_eq!(
        (
            checked.domains[0].pass,
            checked.domains[0].changed,
            checked.derived
        ),
        (Pass::ChangesAndPresence, 1, true)
    );
    assert_eq!(names(&cache), ["ldalice", "ldcarol", "lddave"]);

    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh = settings(&fresh_dir.path().join("cache"), 3600);
    on_loop::build(&fresh, Secrets::default()).unwrap();
    let rebuilt = Cache::open(&fresh.cache.path).unwrap();
    assert_eq!(cache.users(&all).unwrap(), rebuilt.users(&all).unwrap());
    assert_eq!(cache.groups(&all).unwrap(), rebuilt.groups(&all).unwrap());
    let ops = rebuilt
        .group_by_name("ldops", truenas_ds_cache::Case::Daemon)
        .unwrap()
        .unwrap();
    assert!(ops.members.contains(&"ldcarol".to_owned()), "{ops:?}");

    admin.delete("uid=ldcarol,dc=ds,dc=test").unwrap();
    admin
        .add(
            "cn=Carol Again,dc=ds,dc=test",
            &[
                value("objectClass", &["account", "posixAccount"]),
                value("uid", &["ldcarol"]),
                value("cn", &["Carol Again"]),
                value("uidNumber", &["2980004"]),
                value("gidNumber", &["2980513"]),
                value("homeDirectory", &["/home/ldcarol"]),
                value("loginShell", &["/bin/sh"]),
            ],
        )
        .unwrap();
    let settled = on_loop::refresh(&kept, Secrets::default()).unwrap();
    assert_eq!(
        (settled.domains[0].pass, settled.derived),
        (Pass::ChangesAndPresence, true)
    );
    let carol = cache
        .user_by_name("ldcarol", truenas_ds_cache::Case::Daemon)
        .unwrap()
        .unwrap();
    assert_eq!(carol.uid, 2980004);

    // RFC 4511 §4.5.3 and RFC 3296: a read that meets a continuation reference fails, since the entries that
    // it stands for would be missed.
    admin
        .add(
            "cn=elsewhere,dc=ds,dc=test",
            &[
                value("objectClass", &["referral", "extensibleObject"]),
                value("cn", &["elsewhere"]),
                value("ref", &["ldap://elsewhere.example.test/dc=ds,dc=test"]),
            ],
        )
        .unwrap();
    let referred_dir = tempfile::tempdir().unwrap();
    let referred = settings(&referred_dir.path().join("cache"), 3600);
    let err = on_loop::build(&referred, Secrets::default()).unwrap_err();
    assert!(
        matches!(
            &err,
            truenas_ds_cache::Error::Referred(uri) if uri.starts_with("ldap://elsewhere.example.test/")
        ),
        "{err}"
    );
    let manage_dsa_it = truenas_ldap::Control {
        oid: "2.16.840.1.113730.3.4.2".into(),
        critical: true,
        value: None,
    };
    admin
        .delete_with("cn=elsewhere,dc=ds,dc=test", &[manage_dsa_it])
        .unwrap();
}

fn certificate_bind(directory: &Slapd) {
    use truenas_ds_cache::config::{Config as Settings, Secrets};
    use truenas_ds_cache::{Cache, Page};

    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "[cache]\npath = {}\nverify = 0\n\n\
         [domain {DIRECTORY}]\nkind = ldap\nuris = ldaps://127.0.0.1:{}\nbase = dc=ds,dc=test\n\
         schema = rfc2307\nbind = certificate\nclient_certificate = {}\nclient_key = {}\n\
         validate_certificates = no\nunix_nss_info = yes\n",
        dir.path().join("cache").display(),
        directory.tls_port,
        directory.client.display(),
        directory.client_key.display(),
    );
    let settings = Settings::parse(&text).unwrap();
    on_loop::build(&settings, Secrets::default()).unwrap();
    let cache = Cache::open(&settings.cache.path).unwrap();
    let all = Page {
        limit: usize::MAX,
        ..Page::default()
    };
    let users = cache.users(&all).unwrap();
    let groups = cache.groups(&all).unwrap();
    assert_eq!(
        users.iter().map(|user| user.name.as_str()).collect::<Vec<_>>(),
        ["ldalice", "lddave", "ldexpired"]
    );
    assert_eq!(
        groups.iter().map(|group| group.name.as_str()).collect::<Vec<_>>(),
        ["ldops", "ldstaff"]
    );
}

fn users(client: &mut Client) {
    let alice = passwd("dsalice", 2970001, "Alice A.", "/bin/sh");
    let bob = passwd("dsbob", 2970002, "Bob B.", "/bin/bash");
    assert_eq!(client.getpwnam("dsalice").unwrap(), Some(alice.clone()));
    assert_eq!(
        client.getpwnam(&format!("dsalice@{DOMAIN}")).unwrap(),
        Some(alice.clone())
    );
    assert_eq!(client.getpwuid(2970001).unwrap(), Some(alice));
    assert_eq!(client.getpwuid(2970002).unwrap(), Some(bob.clone()));
    assert_eq!(client.getpwnam("dsbob").unwrap(), Some(bob));
}

fn groups(client: &mut Client) {
    let mut ops = client.getgrnam("dsops").unwrap().unwrap();
    ops.members.sort();
    assert_eq!(ops, group("dsops", 2970600, &["dsalice", "dsbob"]));
    let mut ops = client.getgrgid(2970600).unwrap().unwrap();
    ops.members.sort();
    assert_eq!(ops, group("dsops", 2970600, &["dsalice", "dsbob"]));
    assert_eq!(
        client.getgrgid(2970513).unwrap(),
        Some(group("dsstaff", 2970513, &[]))
    );
    assert_eq!(
        client.getgrnam("dsempty").unwrap(),
        Some(group("dsempty", 2970601, &[]))
    );
    assert_eq!(client.initgroups("dsalice").unwrap(), [2970600]);
    assert_eq!(client.initgroups("dsbob").unwrap(), [2970600]);
}

fn strangers(client: &mut Client) {
    assert_eq!(client.getpwnam("dsnosuchuser").unwrap(), None);
    assert_eq!(client.getpwuid(4_000_000_000).unwrap(), None);
    assert_eq!(client.getgrnam("dsnosuchgroup").unwrap(), None);
    assert_eq!(client.getgrgid(4_000_000_000).unwrap(), None);
    assert_eq!(client.initgroups("dsnosuchuser").unwrap(), Vec::<u32>::new());
    assert_eq!(client.user_attributes("dsnosuchuser").unwrap(), None);
    let err = client.getpwnam("").unwrap_err();
    assert!(matches!(err, Error::Status(Status::Errno(22))), "{err:?}");
    assert!(client.getpwnam("dsalice").unwrap().is_some());
}

fn without_sids(client: &mut Client) {
    let stranger: Sid = "S-1-5-21-1-2-3-1000".parse().unwrap();
    assert_eq!(client.name_by_sid(&stranger).unwrap(), None);
    assert_eq!(client.id_by_sid(&stranger).unwrap(), None);
    for refused in [
        client.sid_by_name("dsalice"),
        client.sid_by_user_name("dsalice"),
        client.sid_by_group_name("dsops"),
        client.sid_by_uid(2970001),
        client.sid_by_gid(2970600),
    ] {
        let err = refused.unwrap_err();
        assert!(matches!(err, Error::Status(Status::Errno(22))), "{err:?}");
    }
    assert_eq!(client.user_attributes("dsalice").unwrap(), Some(Vec::new()));
    assert_eq!(client.group_attributes("dsops").unwrap(), Some(Vec::new()));
}

fn walks(client: &mut Client) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let users = loop {
        let users: Vec<Passwd> = client
            .passwd_entries()
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        if users.iter().filter(|u| u.name.starts_with("ds")).count() == 2 {
            break users;
        }
        assert!(Instant::now() < deadline, "enumerated {users:?}");
        std::thread::sleep(Duration::from_millis(200));
    };
    for name in ["dsalice", "dsbob"] {
        let entry = users.iter().find(|u| u.name == name).unwrap();
        assert_eq!(client.getpwnam(name).unwrap().as_ref(), Some(entry));
    }

    let groups = client.group_entries().unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(suite_groups(groups), expected_groups());
}

fn suite_groups(mut groups: Vec<Group>) -> Vec<Group> {
    groups.retain(|g| g.name.starts_with("ds"));
    groups.sort_by_key(|g| g.gid);
    groups.iter_mut().for_each(|g| g.members.sort());
    groups
}

fn expected_groups() -> [Group; 3] {
    [
        group("dsstaff", 2970513, &[]),
        group("dsops", 2970600, &["dsalice", "dsbob"]),
        group("dsempty", 2970601, &[]),
    ]
}

fn accounts(pipes: &Path) {
    let mut pam = Pam::connect(pipes).unwrap();
    let account = |status, domain: Option<&str>| Account {
        status,
        domain: domain.map(str::to_owned),
    };
    assert_eq!(
        pam.account("dsalice", "sshd").unwrap(),
        account(PamStatus::Success, Some(DOMAIN))
    );
    assert_eq!(
        pam.account("dsbob", "sshd").unwrap(),
        account(PamStatus::PermissionDenied, Some(DOMAIN))
    );
    assert_eq!(
        pam.account(&format!("dsbob@{DOMAIN}"), "").unwrap(),
        account(PamStatus::PermissionDenied, Some(DOMAIN))
    );
    assert_eq!(
        pam.account("dsnosuchuser", "sshd").unwrap(),
        account(PamStatus::UnknownUser, None)
    );
    assert_eq!(
        pam.account("dsalice", "").unwrap(),
        account(PamStatus::Success, Some(DOMAIN))
    );
}

fn either(pipes: &Path) {
    let mut client = truenas_ds_client::Client::connect_at(Backend::Sss, pipes).unwrap();
    let alice = passwd("dsalice", 2970001, "Alice A.", "/bin/sh");
    assert_eq!(client.user_by_name("dsalice").unwrap(), Some(alice.clone()));
    assert_eq!(client.user_by_uid(2970001).unwrap(), Some(alice));
    let empty = group("dsempty", 2970601, &[]);
    assert_eq!(client.group_by_name("dsempty").unwrap(), Some(empty.clone()));
    assert_eq!(client.group_by_gid(2970601).unwrap(), Some(empty));

    let mut gids = client.groups_of("dsalice").unwrap().unwrap();
    gids.sort_unstable();
    assert_eq!(gids, [2970513, 2970600]);
    assert_eq!(client.groups_of("dsnosuchuser").unwrap(), None);

    let stranger: Sid = "S-1-5-21-1-2-3-1000".parse().unwrap();
    assert_eq!(client.sids_to_ids(&[stranger]).unwrap(), [None]);
    let ids = [
        UnixId::uid(2970001),
        UnixId::gid(2970600),
        UnixId::uid(4_000_000_000),
    ];
    assert_eq!(client.ids_to_sids(&ids).unwrap(), [None, None, None]);

    let found = client.users().unwrap().any(|u| u.unwrap().name == "dsbob");
    assert!(found);
    let groups = client.groups().unwrap().collect::<Result<_, _>>().unwrap();
    assert_eq!(suite_groups(groups), expected_groups());
    assert_eq!(client.domains().unwrap(), None);
    let denied = client.account("dsbob", "sshd").unwrap().unwrap();
    assert_eq!(denied.status, PamStatus::PermissionDenied);
}

fn with_sids(client: &mut Client, pipes: &Path) {
    let user: Sid = "S-1-5-21-11-22-33-1104".parse().unwrap();
    let ops: Sid = "S-1-5-21-11-22-33-1200".parse().unwrap();
    let stranger: Sid = "S-1-5-21-11-22-33-9999".parse().unwrap();
    let of_user = Some((user.clone(), IdKind::Uid));
    let of_group = Some((ops.clone(), IdKind::Gid));
    assert_eq!(client.sid_by_name("ldalice").unwrap(), of_user);
    assert_eq!(client.sid_by_user_name("ldalice").unwrap(), of_user);
    assert_eq!(client.sid_by_uid(2980001).unwrap(), of_user);
    assert_eq!(client.sid_by_name("ldops").unwrap(), of_group);
    assert_eq!(client.sid_by_group_name("ldops").unwrap(), of_group);
    assert_eq!(client.sid_by_gid(2980600).unwrap(), of_group);
    assert_eq!(client.sid_by_uid(4_000_000_000).unwrap(), None);

    assert_eq!(
        client.name_by_sid(&user).unwrap(),
        Some(("ldalice".into(), IdKind::Uid))
    );
    assert_eq!(
        client.name_by_sid(&ops).unwrap(),
        Some(("ldops".into(), IdKind::Gid))
    );
    assert_eq!(client.id_by_sid(&user).unwrap(), Some(UnixId::uid(2980001)));
    assert_eq!(client.id_by_sid(&ops).unwrap(), Some(UnixId::gid(2980600)));
    assert_eq!(client.id_by_sid(&stranger).unwrap(), None);

    let attributes = client.user_attributes("ldalice").unwrap().unwrap();
    let user_sid = user.to_string();
    for pair in [
        ("objectSIDString", user_sid.as_str()),
        ("originalDN", "uid=ldalice,dc=ds,dc=test"),
    ] {
        let held = attributes
            .iter()
            .any(|(name, value)| (name.as_str(), value.as_str()) == pair);
        assert!(held, "{pair:?} not in {attributes:?}");
    }
    let attributes = client.group_attributes("ldops").unwrap().unwrap();
    assert!(attributes.iter().any(|(_, value)| value == &ops.to_string()));

    let mut either = truenas_ds_client::Client::connect_at(Backend::Sss, pipes).unwrap();
    let ids = [UnixId::uid(2980001), UnixId::gid(2980600)];
    assert_eq!(
        either
            .sids_to_ids(&[user.clone(), ops.clone(), stranger])
            .unwrap(),
        [Some(ids[0]), Some(ids[1]), None]
    );
    assert_eq!(
        either
            .ids_to_sids(&[ids[0], ids[1], UnixId::uid(2970001)])
            .unwrap(),
        [Some(user), Some(ops), None]
    );
    let mut gids = either.groups_of("ldalice").unwrap().unwrap();
    gids.sort_unstable();
    assert_eq!(gids, [2980513, 2980600]);

    let mut pam = Pam::connect(pipes).unwrap();
    let account = |status| Account {
        status,
        domain: Some(DIRECTORY.to_owned()),
    };
    assert_eq!(
        pam.account("ldalice", "sshd").unwrap(),
        account(PamStatus::Success)
    );
    assert_eq!(
        pam.account("ldexpired", "sshd").unwrap(),
        account(PamStatus::AccountExpired)
    );
}

fn idle_connection(client: &mut Client, pipes: &Path) {
    let last = Instant::now();
    let mut witness = UnixStream::connect(pipes.join("nss")).unwrap();
    witness
        .set_read_timeout(Some(Duration::from_secs(2 * IDLE)))
        .unwrap();
    let read = loop {
        match witness.read(&mut [0; 1]) {
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            read => break read,
        }
    };
    assert!(matches!(read, Ok(0)), "the idle connection: {read:?}");
    let waited = last.elapsed();
    assert!(waited >= Duration::from_secs(IDLE), "closed after {waited:?}");

    let closed = Duration::from_secs(IDLE + IDLE / 2 + 2);
    std::thread::sleep(closed.saturating_sub(last.elapsed()));
    assert!(client.getpwuid(2970002).unwrap().is_some());
}
