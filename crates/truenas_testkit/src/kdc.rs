// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! A realm of MIT Kerberos of a test's own, with its database under a directory and its daemons on free ports
//! of 127.0.0.1.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The realm's name.
pub const REALM: &str = "EXAMPLE.TEST";

const READY: Duration = Duration::from_secs(30);

const POLL: Duration = Duration::from_millis(50);

const BEYOND: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

const REFUSAL: Duration = Duration::from_secs(2);

/// The programs of MIT Kerberos that a realm needs.
#[derive(Clone, Debug)]
pub struct Tools {
    /// `kdb5_util`, which creates the database.
    pub kdb5_util: PathBuf,
    /// `kadmin.local`, which adds principals and writes key tables.
    pub kadmin_local: PathBuf,
    /// `krb5kdc`, the KDC.
    pub krb5kdc: PathBuf,
    /// `kadmind`, which also serves password changes.
    pub kadmind: PathBuf,
}

impl Tools {
    /// The programs as `PATH`, `/usr/sbin` and `/sbin` give them, or `None` where one is missing.
    pub fn find() -> Option<Tools> {
        let locate = |name: &str| {
            let path = std::env::var_os("PATH").unwrap_or_default();
            std::env::split_paths(&path)
                .chain(["/usr/sbin".into(), "/sbin".into()])
                .map(|dir| dir.join(name))
                .find(|tool| tool.is_file())
        };
        Some(Tools {
            kdb5_util: locate("kdb5_util")?,
            kadmin_local: locate("kadmin.local")?,
            krb5kdc: locate("krb5kdc")?,
            kadmind: locate("kadmind")?,
        })
    }
}

/// A realm under a directory of its own. Its `krb5.conf` maps `.example.test` to the realm and names no host
/// to DNS, and `*/admin` principals administer it.
#[derive(Debug)]
pub struct Realm {
    /// The directory that holds its configuration, database and logs.
    pub dir: PathBuf,
    /// Its `krb5.conf`, for `KRB5_CONFIG`.
    pub krb5_conf: PathBuf,
    /// Its `kdc.conf`, for `KRB5_KDC_PROFILE`.
    pub kdc_conf: PathBuf,
    tools: Tools,
    port: u16,
    kpasswd_port: u16,
}

impl Realm {
    /// A realm with an empty database under `dir`. `enctypes` is the realm's `supported_enctypes` where it
    /// is given.
    pub fn build(tools: &Tools, dir: &Path, enctypes: Option<&str>) -> Realm {
        let held: [TcpListener; 3] =
            std::array::from_fn(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a free port"));
        let [port, kpasswd_port, kadmind_port] = held
            .each_ref()
            .map(|listener| listener.local_addr().expect("a free port").port());
        drop(held);
        let krb5_conf = dir.join("krb5.conf");
        std::fs::write(
            &krb5_conf,
            format!(
                "[libdefaults]\n\
                 \x20   default_realm = {REALM}\n\
                 \x20   dns_lookup_realm = false\n\
                 \x20   dns_lookup_kdc = false\n\
                 \x20   dns_canonicalize_hostname = false\n\
                 \x20   qualify_shortname = \"\"\n\
                 \x20   rdns = false\n\
                 \x20   udp_preference_limit = 1\n\
                 [realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       kdc = 127.0.0.1:{port}\n\
                 \x20       kpasswd_server = 127.0.0.1:{kpasswd_port}\n\
                 \x20       admin_server = 127.0.0.1:{kadmind_port}\n\
                 \x20   }}\n\
                 [domain_realm]\n\
                 \x20   .example.test = {REALM}\n"
            ),
        )
        .expect("the realm's krb5.conf");
        let enctypes = enctypes
            .map(|enctypes| format!("\x20       supported_enctypes = {enctypes}\n"))
            .unwrap_or_default();
        let kdc_conf = dir.join("kdc.conf");
        std::fs::write(
            &kdc_conf,
            format!(
                "[realms]\n\
                 \x20   {REALM} = {{\n\
                 \x20       database_name = {dir}/principal\n\
                 \x20       key_stash_file = {dir}/stash\n\
                 \x20       acl_file = {dir}/kadm5.acl\n\
                 \x20       kdc_listen = 127.0.0.1:{port}\n\
                 \x20       kdc_tcp_listen = 127.0.0.1:{port}\n\
                 \x20       kpasswd_listen = 127.0.0.1:{kpasswd_port}\n\
                 \x20       kadmind_listen = 127.0.0.1:{kadmind_port}\n\
                 \x20       max_renewable_life = 7d\n\
                 {enctypes}\
                 \x20   }}\n\
                 [logging]\n\
                 \x20   kdc = FILE:{dir}/kdc.log\n\
                 \x20   admin_server = FILE:{dir}/kadmind.log\n",
                dir = dir.display()
            ),
        )
        .expect("the realm's kdc.conf");
        std::fs::write(dir.join("kadm5.acl"), format!("*/admin@{REALM} *\n")).expect("the realm's ACL");
        let realm = Realm {
            dir: dir.to_path_buf(),
            krb5_conf,
            kdc_conf,
            tools: tools.clone(),
            port,
            kpasswd_port,
        };
        realm.run(
            &tools.kdb5_util,
            &["-r", REALM, "create", "-s", "-P", "master key password"],
        );
        realm
    }

    /// Run `tool` with `args` under the realm's configuration, which must succeed.
    pub fn run(&self, tool: &Path, args: &[&str]) {
        let output = Command::new(tool)
            .args(args)
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|err| panic!("{}: {err}", tool.display()));
        assert!(
            output.status.success(),
            "{} {args:?} failed:\n{}{}",
            tool.display(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// Run the `kadmin.local` query `query`, which must succeed.
    pub fn kadmin(&self, query: &str) {
        self.run(&self.tools.kadmin_local, &["-r", REALM, "-q", query]);
    }

    /// Start the KDC and wait until it takes connections at 127.0.0.1. It must refuse them at 127.0.0.2.
    pub fn start_kdc(&self) -> Daemon {
        self.start(&self.tools.krb5kdc, &["-r", REALM, "-n"], self.port, "kdc.log")
    }

    /// Start kadmind and wait until it takes password changes at 127.0.0.1. It must refuse them at 127.0.0.2.
    pub fn start_kadmind(&self) -> Daemon {
        self.start(
            &self.tools.kadmind,
            &["-r", REALM, "-nofork"],
            self.kpasswd_port,
            "kadmind.log",
        )
    }

    /// The address of the KDC, `127.0.0.1:<port>`.
    pub fn kdc(&self) -> String {
        format!("{}:{}", Ipv4Addr::LOCALHOST, self.port)
    }

    /// What the KDC has logged, or nothing where it has written no log.
    pub fn kdc_log(&self) -> String {
        std::fs::read_to_string(self.dir.join("kdc.log")).unwrap_or_default()
    }

    /// Run the test `test` of the calling binary again, alone in a child, under the realm's `krb5.conf`, a
    /// credential cache of the child's own and no `KRB5_KTNAME`, with `env` set over those. The variable
    /// `marker` holds the path of a file in the realm's directory for the child to write once its test has
    /// run, and that path is given back. The child must succeed, and what the KDC logged is shown where it
    /// does not.
    pub fn run_child(&self, test: &str, marker: &str, env: &[(&str, &OsStr)]) -> PathBuf {
        let done = self.dir.join(format!("{marker}.done"));
        let cache = self.dir.join(format!("{marker}.cc"));
        let status = Command::new(std::env::current_exe().expect("the test binary"))
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(marker, &done)
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5CCNAME", format!("FILE:{}", cache.display()))
            .env_remove("KRB5_KTNAME")
            .envs(env.iter().copied())
            .status()
            .unwrap_or_else(|err| panic!("the child of {marker}: {err}"));
        assert!(
            status.success(),
            "{test} failed in the child of {marker} ({status}), and the KDC logged:\n{}",
            self.kdc_log()
        );
        done
    }

    /// A copy of the realm's `krb5.conf` whose KDC is a port of 127.0.0.1 where nothing listens, given with
    /// that port's address. A request sent there is refused.
    pub fn silent_conf(&self) -> (PathBuf, SocketAddr) {
        let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let named = format!("kdc = {}", self.kdc());
        let conf = std::fs::read_to_string(&self.krb5_conf).expect("the realm's krb5.conf");
        assert!(conf.contains(&named), "{conf}");
        let path = self.dir.join("silent.conf");
        std::fs::write(&path, conf.replace(&named, &format!("kdc = {silent}")))
            .expect("the silent krb5.conf");
        (path, silent)
    }

    fn start(&self, tool: &Path, args: &[&str], port: u16, log: &str) -> Daemon {
        let child = Command::new(tool)
            .args(args)
            .env("KRB5_CONFIG", &self.krb5_conf)
            .env("KRB5_KDC_PROFILE", &self.kdc_conf)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| panic!("{}: {err}", tool.display()));
        let mut daemon = Daemon { child };
        let deadline = Instant::now() + READY;
        while TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err() {
            let gone = daemon.child.try_wait().expect("the daemon's status");
            assert!(
                gone.is_none() && Instant::now() < deadline,
                "{} did not serve ({gone:?}):\n{}",
                tool.display(),
                std::fs::read_to_string(self.dir.join(log)).unwrap_or_default()
            );
            std::thread::sleep(POLL);
        }
        assert!(
            TcpStream::connect((BEYOND, port)).is_err() && refused_over_udp(port),
            "{} listens beyond 127.0.0.1",
            tool.display()
        );
        daemon
    }
}

fn refused_over_udp(port: u16) -> bool {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a UDP socket");
    socket.connect((BEYOND, port)).expect("a UDP socket's peer");
    socket
        .set_read_timeout(Some(REFUSAL))
        .expect("a UDP socket's timeout");
    socket.send(&[0]).expect("a datagram");
    matches!(socket.recv(&mut [0]), Err(err) if err.kind() == ErrorKind::ConnectionRefused)
}

/// A daemon of a [`Realm`], which is killed when this is dropped.
#[derive(Debug)]
pub struct Daemon {
    child: Child,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
