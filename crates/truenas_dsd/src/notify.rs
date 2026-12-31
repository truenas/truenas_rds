// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::OsStr;
use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::Duration;

use truenas_ros::log;
use truenas_ros::log::{Level, Logger};

use crate::options;

const SOCKET: &str = "NOTIFY_SOCKET";
const WATCHDOG_USEC: &str = "WATCHDOG_USEC";
const WATCHDOG_PID: &str = "WATCHDOG_PID";

#[derive(Debug)]
struct Told {
    socket: UnixDatagram,
    at: SocketAddr,
    log: Logger,
}

impl Told {
    fn send(&self, state: &str) -> io::Result<()> {
        self.socket.send_to_addr(state.as_bytes(), &self.at).map(drop)
    }
}

#[derive(Debug, Default)]
pub struct Manager {
    told: Option<Told>,
    alive_every: Option<Duration>,
}

impl Manager {
    pub fn from_env(log: &Logger) -> Result<Manager, String> {
        let set = std::env::var_os;
        Manager::new(
            log,
            set(SOCKET).as_deref(),
            set(WATCHDOG_USEC).as_deref(),
            set(WATCHDOG_PID).as_deref(),
        )
    }

    fn new(
        log: &Logger,
        socket: Option<&OsStr>,
        usec: Option<&OsStr>,
        pid: Option<&OsStr>,
    ) -> Result<Manager, String> {
        let Some(socket) = socket else {
            return Ok(Manager::default());
        };
        let at = address(socket)?;
        let alive_every = watchdog(usec, pid, std::process::id())?;
        let socket = UnixDatagram::unbound()
            .and_then(|socket| socket.set_nonblocking(true).map(|()| socket))
            .map_err(|err| format!("the socket to the service manager: {err}"))?;
        let log = log.clone();
        Ok(Manager {
            told: Some(Told { socket, at, log }),
            alive_every,
        })
    }

    pub fn alive_every(&self) -> Option<Duration> {
        self.alive_every
    }

    pub fn ready(&self) {
        self.tell("READY=1");
    }

    pub fn stopping(&self) {
        self.tell("STOPPING=1");
    }

    pub fn alive(&self) {
        self.tell("WATCHDOG=1");
    }

    fn tell(&self, state: &str) {
        let Some(told) = &self.told else { return };
        if let Err(err) = told.send(state) {
            log!(
                told.log,
                Level::Warning,
                "the service manager is not told {state}: {err}"
            );
        }
    }
}

fn address(named: &OsStr) -> Result<SocketAddr, String> {
    let made = match named.as_bytes().split_first() {
        Some((b'/', _)) => SocketAddr::from_pathname(named),
        Some((b'@', name)) => SocketAddr::from_abstract_name(name),
        _ => {
            return Err(format!(
                "{SOCKET}: {} is neither a path nor an abstract name of a Unix socket",
                named.display()
            ));
        }
    };
    made.map_err(|err| format!("{SOCKET}: {}: {err}", named.display()))
}

fn watchdog(usec: Option<&OsStr>, pid: Option<&OsStr>, own: u32) -> Result<Option<Duration>, String> {
    let Some(usec) = usec else {
        return Ok(None);
    };
    let within = match number(WATCHDOG_USEC, usec)? {
        0 | u64::MAX => return Err(format!("{WATCHDOG_USEC}: {} is no time", usec.display())),
        within => Duration::from_micros(within),
    };
    let ours = match pid {
        Some(pid) => number(WATCHDOG_PID, pid)? == u64::from(own),
        None => true,
    };
    Ok(ours.then_some(within / 2))
}

fn number(name: &str, value: &OsStr) -> Result<u64, String> {
    options::number(value).ok_or_else(|| format!("{name}: {} is no number", value.display()))
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::time::Instant;

    use truenas_ros::log::capture::Capture;

    use super::*;

    const SENDS: usize = 1 << 20;
    const PROMPT: Duration = Duration::from_secs(60);

    fn manager(socket: &OsStr, usec: Option<&str>, pid: Option<&str>) -> Result<Manager, String> {
        let (usec, pid) = (usec.map(OsStr::new), pid.map(OsStr::new));
        Manager::new(&Logger::silent(), Some(socket), usec, pid)
    }

    fn refused(socket: &str) -> String {
        manager(OsStr::new(socket), None, None).map(drop).unwrap_err()
    }

    fn untold(capture: &Capture, state: &str) {
        let said = capture.take();
        let [record] = &said[..] else {
            panic!("{said:?}");
        };
        let untold = format!("the service manager is not told {state}: ");
        assert_eq!(record.level, Level::Warning);
        assert!(record.message.starts_with(&untold), "{record:?}");
    }

    fn heard(by: &UnixDatagram) -> String {
        let mut state = [0; 256];
        let length = by.recv(&mut state).unwrap();
        String::from_utf8(state[..length].to_vec()).unwrap()
    }

    /// `sd_notify(3)`: without `$NOTIFY_SOCKET` nothing listens, whatever else is set.
    #[test]
    fn nothing_is_told_where_no_manager_listens() {
        let none = OsStr::new("not a number");
        let manager = Manager::new(&Logger::silent(), None, Some(none), Some(none)).unwrap();
        assert_eq!(manager.alive_every(), None);
        manager.ready();
        manager.stopping();
        manager.alive();
    }

    /// `sd_notify(3)`: the state is one datagram of assignments. `READY=1` says that the start is finished,
    /// `STOPPING=1` that the shutdown begins, and `WATCHDOG=1` is the keep-alive.
    #[test]
    fn each_state_is_one_datagram() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let listening = UnixDatagram::bind(&path).unwrap();
        let manager = manager(path.as_os_str(), None, None).unwrap();
        manager.ready();
        assert_eq!(heard(&listening), "READY=1");
        manager.stopping();
        assert_eq!(heard(&listening), "STOPPING=1");
        manager.alive();
        assert_eq!(heard(&listening), "WATCHDOG=1");
    }

    /// `sd_notify(3)`, Notes: a value that begins with `@` names a socket of the abstract namespace, and one
    /// that begins with `/` names a path. The reference client refuses every other value.
    #[test]
    fn the_socket_is_a_path_or_an_abstract_name() {
        let name = format!("truenas_dsd/notify/{}", std::process::id());
        let listening = SocketAddr::from_abstract_name(&name).unwrap();
        let listening = UnixDatagram::bind_addr(&listening).unwrap();
        let manager = manager(OsStr::new(&format!("@{name}")), None, None).unwrap();
        manager.ready();
        assert_eq!(heard(&listening), "READY=1");

        let long = format!("/{}", "n".repeat(200));
        for socket in ["", "run/notify", "vsock:2:1234", "unix:/run/notify", &long] {
            let why = refused(socket);
            assert!(why.starts_with("NOTIFY_SOCKET: "), "{socket:?}: {why}");
        }
    }

    /// `sd_watchdog_enabled(3)`: the manager expects keep-alives of this process where `$WATCHDOG_USEC` is
    /// set and `$WATCHDOG_PID` is unset or names it. A daemon sends one every half of that time.
    #[test]
    fn when_the_manager_expects_keep_alives() {
        let own = 4711;
        let asked =
            |usec: Option<&str>, pid: Option<&str>| watchdog(usec.map(OsStr::new), pid.map(OsStr::new), own);
        assert_eq!(asked(None, None), Ok(None));
        assert_eq!(asked(None, Some("4711")), Ok(None));
        assert_eq!(asked(Some("30000000"), None), Ok(Some(Duration::from_secs(15))));
        assert_eq!(
            asked(Some("30000000"), Some("4711")),
            Ok(Some(Duration::from_secs(15)))
        );
        assert_eq!(asked(Some("30000000"), Some("4712")), Ok(None));
        assert_eq!(asked(Some("1"), None), Ok(Some(Duration::from_nanos(500))));
        for refused in [
            "",
            "0",
            "18446744073709551615",
            "18446744073709551616",
            "-1",
            "+1",
            " 1",
            "1s",
        ] {
            assert!(asked(Some(refused), None).is_err(), "{refused:?}");
        }
        for refused in ["", "-1", "init", "4711 "] {
            assert!(asked(Some("30000000"), Some(refused)).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn keep_alives_are_expected_only_where_a_manager_listens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let _listening = UnixDatagram::bind(&path).unwrap();
        let expected = manager(path.as_os_str(), Some("2000000"), None).unwrap();
        assert_eq!(expected.alive_every(), Some(Duration::from_secs(1)));
        assert!(manager(path.as_os_str(), Some("soon"), None).is_err());
    }

    #[test]
    fn a_manager_that_takes_nothing_holds_nothing_up() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let _listening = UnixDatagram::bind(&path).unwrap();
        let capture = Capture::new();
        let manager = Manager::new(&capture.logger(), Some(path.as_os_str()), None, None).unwrap();
        let told = manager.told.as_ref().unwrap();
        let began = Instant::now();
        let full = (0..SENDS).find_map(|_| told.send("WATCHDOG=1").err());
        assert_eq!(full.map(|err| err.kind()), Some(ErrorKind::WouldBlock));
        assert!(began.elapsed() < PROMPT, "{:?}", began.elapsed());

        manager.alive();
        untold(&capture, "WATCHDOG=1");
    }

    #[test]
    fn a_manager_that_has_gone_is_logged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        drop(UnixDatagram::bind(&path).unwrap());
        let capture = Capture::new();
        let manager = Manager::new(&capture.logger(), Some(path.as_os_str()), None, None).unwrap();
        manager.stopping();
        untold(&capture, "STOPPING=1");
    }
}
