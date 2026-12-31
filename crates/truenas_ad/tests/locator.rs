// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The locator on a loop against a scripted nameserver and scripted domain controllers.

#![allow(unsafe_code)]

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use truenas_ad::client::Locator;
use truenas_ad::locate::DomainController;
use truenas_ad::ping::{LOGON_SAM_LOGON_RESPONSE_EX, LOGON_SAM_PAUSE_RESPONSE_EX, LOGON_SAM_USER_UNKNOWN_EX};
use truenas_ad::{DcFlags, Error, Netlogon, Wanted};
use truenas_dns::client::Resolver;
use truenas_dns::message::{CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_SRV};
use truenas_ldap::client::Loop;
use truenas_rds_common::event_loop::{ClientConfig, Options, config};
use truenas_ros::net::client::UdpOpts;
use truenas_testkit::dns_name;
use truenas_testkit::event_loop::{new_loop, new_loop_configured, wait};

const DOMAIN: &str = "ad.test";
const NETBIOS_DOMAIN: &str = "ADTEST";

const HERE: &str = "Here";
const THERE: &str = "There";

const STAGGER: Duration = Duration::from_millis(200);
const TIMEOUT: Duration = Duration::from_secs(30);

const PROMPTLY: Duration = Duration::from_secs(15);

/// [MS-ADTS] 6.3.1.9.
const NT_VERSION: u32 = 0x0000_0005;
const TOKENS: [u8; 4] = [0xff; 4];

/// RFC 4511 §4.5.2 and X.690 §8.1.3.5.
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const ENUMERATED: u8 = 0x0a;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const SEARCH_RESULT_ENTRY: u8 = 0x64;
const SEARCH_RESULT_DONE: u8 = 0x65;
const ONE_BYTE_LENGTH: u8 = 0x81;

const ID_AT: usize = 6;

/// RFC 1035 §4.1.1 and §4.1.4.
const QR_RD_RA: u16 = 0x8180;
const HEADER_LEN: usize = 12;

/// RFC 6891 §6.1.2.
const OPT_LEN: usize = 11;
const TO_QUESTION: [u8; 2] = [0xc0, 0x0c];

const TTL: u32 = 60;

const LOCALHOST: &str = "localhost";
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

/// RFC 1035 §4.2.1.
const QUERY_LIMIT: usize = 512;

/// RFC 1035 §4.1.1.
const SERVFAIL: u8 = 2;
const PING_LIMIT: usize = 1500;

#[derive(Clone)]
struct Dc {
    opcode: u16,
    host: &'static str,
    flags: DcFlags,
    dc_site: &'static str,
    client_site: &'static str,
}

/// [MS-ADTS] 6.3.1.9.
fn netlogon(dc: &Dc) -> Vec<u8> {
    let mut bytes = dc.opcode.to_le_bytes().to_vec();
    // Sbz, the flags and the domain's GUID.
    bytes.extend_from_slice(&[0, 0]);
    bytes.extend_from_slice(&dc.flags.0.to_le_bytes());
    bytes.extend_from_slice(&[0; 16]);
    for text in [
        DOMAIN,
        DOMAIN,
        dc.host,
        NETBIOS_DOMAIN,
        dc.host.split('.').next().unwrap(),
        "",
        dc.dc_site,
        dc.client_site,
    ] {
        bytes.extend(dns_name(text));
    }
    bytes.extend_from_slice(&NT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&TOKENS);
    bytes
}

fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag, ONE_BYTE_LENGTH, content.len() as u8];
    bytes.extend_from_slice(content);
    bytes
}

fn message_id(ping: &[u8]) -> Vec<u8> {
    let [tag, size, ..] = ping[ID_AT..] else {
        panic!("a ping cut short");
    };
    assert_eq!(tag, INTEGER);
    ping[ID_AT..ID_AT + 2 + usize::from(size)].to_vec()
}

/// RFC 4511 §4.5.2.
fn reply(id: &[u8], value: &[u8]) -> Vec<u8> {
    let mut attribute = element(OCTET_STRING, b"netlogon");
    attribute.extend(element(SET, &element(OCTET_STRING, value)));
    let mut entry = element(OCTET_STRING, b"");
    entry.extend(element(SEQUENCE, &element(SEQUENCE, &attribute)));
    let mut found = id.to_vec();
    found.extend(element(SEARCH_RESULT_ENTRY, &entry));
    // The result code, an empty matched DN and no diagnostic message.
    let mut result = element(ENUMERATED, &[0]);
    result.extend(element(OCTET_STRING, b""));
    result.extend(element(OCTET_STRING, b""));
    let mut done = id.to_vec();
    done.extend(element(SEARCH_RESULT_DONE, &result));
    let mut bytes = element(SEQUENCE, &found);
    bytes.extend(element(SEQUENCE, &done));
    bytes
}

fn dc(script: Option<Dc>, pinged: Arc<Mutex<usize>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; PING_LIMIT];
        while let Ok((size, from)) = socket.recv_from(&mut buffer) {
            *pinged.lock().unwrap() += 1;
            let Some(dc) = &script else { continue };
            let id = message_id(&buffer[..size]);
            let _ = socket.send_to(&reply(&id, &netlogon(dc)), from);
        }
    });
    address
}

fn recording_dc(script: Dc, guid: [u8; 16], seen: Arc<Mutex<Vec<Vec<u8>>>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; PING_LIMIT];
        while let Ok((size, from)) = socket.recv_from(&mut buffer) {
            seen.lock().unwrap().push(buffer[..size].to_vec());
            let id = message_id(&buffer[..size]);
            let mut value = netlogon(&script);
            // The domain's GUID, after the opcode, Sbz and the flags.
            value[8..24].copy_from_slice(&guid);
            let _ = socket.send_to(&reply(&id, &value), from);
        }
    });
    address
}

fn carries(ping: &[u8], bytes: &[u8]) -> bool {
    ping.windows(bytes.len()).any(|window| window == bytes)
}

fn nameserver(records: HashMap<String, Vec<u16>>) -> SocketAddr {
    answering(records, Vec::new(), true)
}

/// RFC 1035 §4.1.1.
fn answering(records: HashMap<String, Vec<u16>>, failing: Vec<String>, glue: bool) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; QUERY_LIMIT];
        while let Ok((size, from)) = socket.recv_from(&mut buffer) {
            let query = &buffer[..size];
            let mut labels = Vec::new();
            let mut at = HEADER_LEN;
            while query[at] != 0 {
                let size = usize::from(query[at]);
                let label = &query[at + 1..at + 1 + size];
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + size;
            }
            let asked = labels.join(".");
            let qtype = u16::from_be_bytes([query[at + 1], query[at + 2]]);
            if asked == LOCALHOST {
                let answers = u16::from(qtype == TYPE_A);
                let mut reply = query[..size_of::<u16>()].to_vec();
                reply.extend_from_slice(&QR_RD_RA.to_be_bytes());
                for count in [1, answers, 0, 0] {
                    reply.extend_from_slice(&count.to_be_bytes());
                }
                reply.extend_from_slice(&query[HEADER_LEN..query.len() - OPT_LEN]);
                if qtype == TYPE_A {
                    reply.extend(record(&TO_QUESTION, TYPE_A, &LOOPBACK));
                }
                let _ = socket.send_to(&reply, from);
                continue;
            }
            let ports = records.get(&asked);
            let rcode = match ports {
                _ if failing.contains(&asked) => SERVFAIL,
                Some(_) => RCODE_NOERROR,
                None => RCODE_NXDOMAIN,
            };
            let ports = ports.cloned().unwrap_or_default();
            // The query's id, then the flags, and the counts.
            let mut reply = query[..size_of::<u16>()].to_vec();
            reply.extend_from_slice(&(QR_RD_RA | u16::from(rcode)).to_be_bytes());
            for count in [1, ports.len() as u16, 0, u16::from(glue)] {
                reply.extend_from_slice(&count.to_be_bytes());
            }
            // RFC 6891 §6.1.2.
            reply.extend_from_slice(&query[HEADER_LEN..query.len() - OPT_LEN]);
            let target = dns_name(LOCALHOST);
            for (priority, port) in ports.iter().enumerate() {
                // The priority, a weight, the port and the target, RFC 2782.
                let mut data = (priority as u16).to_be_bytes().to_vec();
                data.extend_from_slice(&0_u16.to_be_bytes());
                data.extend_from_slice(&port.to_be_bytes());
                data.extend_from_slice(&target);
                reply.extend(record(&TO_QUESTION, TYPE_SRV, &data));
            }
            if glue {
                reply.extend(record(&target, TYPE_A, &LOOPBACK));
            }
            let _ = socket.send_to(&reply, from);
        }
    });
    address
}

/// RFC 1035 §4.1.3.
fn record(owner: &[u8], rtype: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = owner.to_vec();
    bytes.extend_from_slice(&rtype.to_be_bytes());
    bytes.extend_from_slice(&CLASS_IN.to_be_bytes());
    bytes.extend_from_slice(&TTL.to_be_bytes());
    bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn writable(host: &'static str, dc_site: &'static str, client_site: &'static str) -> Dc {
    Dc {
        opcode: LOGON_SAM_LOGON_RESPONSE_EX,
        host,
        flags: DcFlags::LDAP | DcFlags::DS | DcFlags::KDC | DcFlags::WRITABLE,
        dc_site,
        client_site,
    }
}

fn locator(records: HashMap<String, Vec<u16>>) -> Locator {
    let mut locator = Locator::new(Resolver::new(vec![nameserver(records)]));
    locator.set_stagger(STAGGER);
    locator.set_timeout(TIMEOUT);
    locator
}

fn find(
    lp: &mut Loop,
    locator: &Locator,
    domain: &str,
    site: Option<&str>,
    needs: DcFlags,
) -> Result<DomainController, Error> {
    wait(lp, |lp, done| locator.find(lp, domain, site, needs, done))
}

fn ping(lp: &mut Loop, locator: &Locator, address: SocketAddr, domain: &str) -> Result<Netlogon, Error> {
    wait(lp, |lp, done| locator.ping(lp, address, domain, done))
}

fn small_loop() -> Option<Loop> {
    new_loop_configured(ClientConfig {
        udp_sockets: 2,
        ..config(&Options::default())
    })
}

/// [MS-ADTS] 6.3.6.1.
fn domain_dcs(ports: &[SocketAddr]) -> HashMap<String, Vec<u16>> {
    HashMap::from([(
        format!("_ldap._tcp.dc._msdcs.{DOMAIN}"),
        ports.iter().map(SocketAddr::port).collect(),
    )])
}

#[test]
fn the_first_dc_answers() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let first = dc(Some(writable("dc1.ad.test", HERE, HERE)), count.clone());
    let second = dc(Some(writable("dc2.ad.test", HERE, HERE)), count.clone());
    let locator = locator(domain_dcs(&[first, second]));
    let found = find(&mut lp, &locator, DOMAIN, None, DcFlags::DS | DcFlags::WRITABLE).unwrap();
    assert_eq!(found.address, first);
    assert_eq!(found.netlogon.host, "dc1.ad.test");
    assert_eq!(found.netlogon.netbios_host, "dc1");
    assert_eq!(found.netlogon.netbios_domain, NETBIOS_DOMAIN);
    assert_eq!(found.netlogon.dc_site, HERE);
    assert_eq!(*count.lock().unwrap(), 1);
}

/// [MS-NRPC] 3.5.4.3.1 and [MS-ADTS] 3.1.1.3.1.11: a GC is found through the GC's records of the forest,
/// whose port is its service's, and pinged at the LDAP ping's port that the locator is set to.
#[test]
fn a_gc_is_pinged_at_the_ping_port() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let mut catalog = writable("gc1.ad.test", HERE, HERE);
    catalog.flags = catalog.flags | DcFlags::GC;
    let gc = dc(Some(catalog), count.clone());
    let records = HashMap::from([("_ldap._tcp.gc._msdcs.ad.test".to_owned(), vec![3268])]);
    let mut locator = locator(records);
    locator.set_ping_port(gc.port());
    let found = find(&mut lp, &locator, DOMAIN, None, DcFlags::GC).unwrap();
    assert_eq!((found.address, found.netlogon.host.as_str()), (gc, "gc1.ad.test"));
    assert_eq!(*count.lock().unwrap(), 1);
}

#[test]
fn a_target_without_an_address_is_looked_up() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let only = dc(Some(writable("dc1.ad.test", HERE, HERE)), count.clone());
    let mut locator = Locator::new(Resolver::new(vec![answering(
        domain_dcs(&[only]),
        Vec::new(),
        false,
    )]));
    locator.set_stagger(STAGGER);
    locator.set_timeout(TIMEOUT);
    let found = find(&mut lp, &locator, DOMAIN, None, DcFlags::LDAP).unwrap();
    assert_eq!(found.address, only);
    assert_eq!(*count.lock().unwrap(), 1);
}

#[test]
fn a_dc_as_asked() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let read_only = Dc {
        flags: DcFlags::LDAP | DcFlags::DS | DcFlags::KDC | DcFlags::RODC,
        ..writable("rodc.ad.test", HERE, HERE)
    };
    let silent = dc(None, count.clone());
    let rodc = dc(Some(read_only), count.clone());
    let good = dc(Some(writable("dc3.ad.test", HERE, HERE)), count.clone());
    let locator = locator(domain_dcs(&[silent, rodc, good]));
    let start = Instant::now();
    let found = find(&mut lp, &locator, DOMAIN, None, DcFlags::WRITABLE).unwrap();
    assert_eq!(found.netlogon.host, "dc3.ad.test");
    assert!(start.elapsed() >= 2 * STAGGER);
    assert!(start.elapsed() < PROMPTLY);
}

/// [MS-ADTS] 6.3.6.1.
#[test]
fn the_clients_site() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let far = dc(Some(writable("far.ad.test", THERE, HERE)), count.clone());
    let near = Dc {
        flags: DcFlags::LDAP | DcFlags::DS | DcFlags::WRITABLE | DcFlags::CLOSEST,
        ..writable("near.ad.test", HERE, HERE)
    };
    let near = dc(Some(near), count.clone());
    let mut records = domain_dcs(&[far]);
    records.insert(
        format!("_ldap._tcp.{HERE}._sites.dc._msdcs.{DOMAIN}"),
        vec![near.port()],
    );
    let found = find(&mut lp, &locator(records), DOMAIN, None, DcFlags::LDAP).unwrap();
    assert_eq!(found.netlogon.host, "near.ad.test");
    assert!(found.netlogon.flags.contains(DcFlags::CLOSEST));
}

#[test]
fn none_as_asked() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let rodc = Dc {
        flags: DcFlags::LDAP | DcFlags::DS | DcFlags::RODC,
        ..writable("rodc.ad.test", HERE, HERE)
    };
    let rodc = dc(Some(rodc), count.clone());
    let locator = locator(domain_dcs(&[rodc]));
    assert!(matches!(
        find(&mut lp, &locator, DOMAIN, None, DcFlags::WRITABLE),
        Err(Error::NoDomainController)
    ));
    assert!(matches!(
        find(&mut lp, &locator, "missing.test", None, DcFlags::default()),
        Err(Error::NoDomainController)
    ));
    let reply = ping(&mut lp, &locator, rodc, DOMAIN).unwrap();
    assert!(reply.flags.contains(DcFlags::RODC));
}

fn handle_sigusr1() {
    extern "C" fn nothing(_: libc::c_int) {}
    // SAFETY: the action is zeroed and then filled, and its handler does nothing, which is async-signal-safe.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = nothing as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        assert_eq!(libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()), 0);
    }
}

fn interrupt_after(delay: Duration) -> std::thread::JoinHandle<()> {
    // SAFETY: pthread_self has no preconditions.
    let target = unsafe { libc::pthread_self() };
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        // SAFETY: the target thread joins this one before it returns, so it is alive here.
        assert_eq!(unsafe { libc::pthread_kill(target, libc::SIGUSR1) }, 0);
    })
}

#[test]
fn a_signal_during_the_ping_is_waited_through() {
    let Some(mut lp) = new_loop() else { return };
    handle_sigusr1();
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buffer = [0; PING_LIMIT];
        if let Ok((size, from)) = socket.recv_from(&mut buffer) {
            std::thread::sleep(Duration::from_millis(400));
            let id = message_id(&buffer[..size]);
            let dc = writable("dc1.ad.test", HERE, HERE);
            let _ = socket.send_to(&reply(&id, &netlogon(&dc)), from);
        }
    });
    let locator = locator(HashMap::new());
    let signal = interrupt_after(Duration::from_millis(150));
    let found = ping(&mut lp, &locator, address, DOMAIN);
    signal.join().unwrap();
    assert_eq!(found.unwrap().host, "dc1.ad.test");
}

#[test]
fn a_failing_site_gives_way_to_the_domain() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let found = dc(Some(writable("dc1.ad.test", HERE, HERE)), count.clone());
    let site = format!("_ldap._tcp.{HERE}._sites.dc._msdcs.{DOMAIN}");
    let mut locator = Locator::new(Resolver::new(vec![answering(
        domain_dcs(&[found]),
        vec![site],
        true,
    )]));
    locator.set_stagger(STAGGER);
    locator.set_timeout(TIMEOUT);
    let dc = find(&mut lp, &locator, DOMAIN, Some(HERE), DcFlags::default()).unwrap();
    assert_eq!(dc.address, found);
}

#[test]
fn a_dc_given_twice_is_pinged_once() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let read_only = Dc {
        flags: DcFlags::LDAP | DcFlags::DS | DcFlags::KDC | DcFlags::RODC,
        ..writable("rodc.ad.test", HERE, HERE)
    };
    let rodc = dc(Some(read_only), count.clone());
    let locator = locator(domain_dcs(&[rodc, rodc]));
    let start = Instant::now();
    let found = find(&mut lp, &locator, DOMAIN, None, DcFlags::WRITABLE);
    assert!(matches!(found, Err(Error::NoDomainController)), "{found:?}");
    assert!(start.elapsed() < PROMPTLY, "{:?}", start.elapsed());
    assert_eq!(*count.lock().unwrap(), 1);
}

/// [MS-ADTS] 6.3.1.9.
#[test]
fn a_ping_returns_a_paused_dcs_reply() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let paused = Dc {
        opcode: LOGON_SAM_PAUSE_RESPONSE_EX,
        ..writable("dc1.ad.test", HERE, HERE)
    };
    let address = dc(Some(paused), count);
    let reply = ping(&mut lp, &locator(HashMap::new()), address, DOMAIN).unwrap();
    assert_eq!(reply.opcode, LOGON_SAM_PAUSE_RESPONSE_EX);
    assert_eq!(reply.host, "dc1.ad.test");
}

#[test]
fn an_unreachable_dc_is_given_up_at_once() {
    let Some(mut lp) = new_loop() else { return };
    let closed = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let start = Instant::now();
    let reply = ping(&mut lp, &locator(HashMap::new()), closed, DOMAIN);
    assert!(matches!(reply, Err(Error::NoDomainController)), "{reply:?}");
    assert!(start.elapsed() < PROMPTLY, "{:?}", start.elapsed());
}

#[test]
fn rounds_give_back_their_sockets() {
    let Some(mut lp) = small_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let address = dc(Some(writable("dc1.ad.test", HERE, HERE)), count.clone());
    let locator = locator(HashMap::new());
    let rounds = lp.config().udp_sockets + 1;
    for _ in 0..rounds {
        assert_eq!(
            ping(&mut lp, &locator, address, DOMAIN).unwrap().host,
            "dc1.ad.test"
        );
    }
    assert_eq!(*count.lock().unwrap(), rounds as usize);
}

#[test]
fn a_ping_waits_for_a_socket() {
    let Some(mut lp) = small_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let address = dc(Some(writable("dc1.ad.test", HERE, HERE)), count.clone());
    let sockets: Vec<_> = (0..lp.config().udp_sockets)
        .map(|_| lp.open_udp(address, UdpOpts::default(), |_, _| {}).unwrap())
        .collect();
    lp.timer(Duration::from_millis(200), move |lp| {
        for sock in sockets {
            lp.close_udp(sock);
        }
    });
    let reply = ping(&mut lp, &locator(HashMap::new()), address, DOMAIN).unwrap();
    assert_eq!(reply.host, "dc1.ad.test");
    assert_eq!(*count.lock().unwrap(), 1);
}

#[cfg(feature = "cache")]
mod cached {
    use std::time::{SystemTime, UNIX_EPOCH};

    use tempfile::TempDir;
    use truenas_ad::cache::DcCache;
    use truenas_dns::cache::Cache;

    use super::*;

    const NEEDS: DcFlags = DcFlags::DS;

    fn open() -> (TempDir, DcCache) {
        let dir = tempfile::tempdir().unwrap();
        let dcs = DcCache::new(&Cache::open(dir.path()).unwrap()).unwrap();
        (dir, dcs)
    }

    fn caching(records: HashMap<String, Vec<u16>>, dcs: &DcCache) -> Locator {
        let mut locator = locator(records);
        locator.set_cache(Some(dcs.clone()));
        locator
    }

    #[test]
    fn a_remembered_dc_is_found_without_dns() {
        let Some(mut lp) = new_loop() else { return };
        let (dir, dcs) = open();
        let count = Arc::new(Mutex::new(0));
        let first = dc(Some(writable("dc1.ad.test", HERE, HERE)), count.clone());
        let locator = caching(domain_dcs(&[first]), &dcs);
        assert_eq!(
            find(&mut lp, &locator, DOMAIN, None, NEEDS).unwrap().address,
            first
        );
        let mut blind = Locator::new(Resolver::new(Vec::new()));
        blind.set_cache(Some(DcCache::new(&Cache::open(dir.path()).unwrap()).unwrap()));
        let found = find(&mut lp, &blind, DOMAIN, None, NEEDS).unwrap();
        assert_eq!(found.address, first);
        assert_eq!(found.netlogon.host, "dc1.ad.test");
        assert_eq!(*count.lock().unwrap(), 2);
    }

    #[test]
    fn a_remembered_dc_that_does_not_reply_is_forgotten() {
        let Some(mut lp) = new_loop() else { return };
        let (_dir, dcs) = open();
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let count = Arc::new(Mutex::new(0));
        let live = dc(Some(writable("dc2.ad.test", HERE, HERE)), count.clone());
        dcs.set_affinity(DOMAIN, closed, SystemTime::now()).unwrap();
        let locator = caching(domain_dcs(&[live]), &dcs);
        let start = Instant::now();
        assert_eq!(
            find(&mut lp, &locator, DOMAIN, None, NEEDS).unwrap().address,
            live
        );
        assert!(start.elapsed() < PROMPTLY, "{:?}", start.elapsed());
        assert_eq!(dcs.first(DOMAIN, SystemTime::now()).unwrap(), [live]);
    }

    #[test]
    fn a_dc_that_was_never_pinged_is_not_forgotten() {
        let Some(mut lp) = small_loop() else { return };
        let (_dir, dcs) = open();
        let live = dc(Some(writable("dc1.ad.test", HERE, HERE)), Arc::new(Mutex::new(0)));
        dcs.set_affinity(DOMAIN, live, SystemTime::now()).unwrap();
        let sockets: Vec<_> = (0..lp.config().udp_sockets)
            .map(|_| lp.open_udp(live, UdpOpts::default(), |_, _| {}).unwrap())
            .collect();
        let mut locator = Locator::new(Resolver::new(Vec::new()));
        locator.set_timeout(Duration::from_millis(300));
        locator.set_cache(Some(dcs.clone()));
        assert!(find(&mut lp, &locator, DOMAIN, None, NEEDS).is_err());
        assert_eq!(dcs.first(DOMAIN, SystemTime::now()).unwrap(), [live]);
        for sock in sockets {
            lp.close_udp(sock);
        }
    }

    #[test]
    fn a_rediscovery_passes_the_cache_by() {
        let Some(mut lp) = new_loop() else { return };
        let (_dir, dcs) = open();
        let remembered_count = Arc::new(Mutex::new(0));
        let remembered = dc(
            Some(writable("dc1.ad.test", HERE, HERE)),
            remembered_count.clone(),
        );
        let other = dc(Some(writable("dc2.ad.test", HERE, HERE)), Arc::new(Mutex::new(0)));
        dcs.set_affinity(DOMAIN, remembered, SystemTime::now()).unwrap();
        let locator = caching(domain_dcs(&[other]), &dcs);
        let found = wait(&mut lp, |lp, done| {
            locator.rediscover(lp, DOMAIN, None, NEEDS, done)
        })
        .unwrap();
        assert_eq!(found.address, other);
        assert_eq!(*remembered_count.lock().unwrap(), 0);
        assert_eq!(dcs.first(DOMAIN, SystemTime::now()).unwrap(), [remembered, other]);
    }

    #[test]
    fn a_dc_from_the_cache_is_kept_no_longer() {
        let Some(mut lp) = new_loop() else { return };
        let (_dir, dcs) = open();
        let first = dc(Some(writable("dc1.ad.test", HERE, HERE)), Arc::new(Mutex::new(0)));
        let locator = caching(domain_dcs(&[first]), &dcs);
        find(&mut lp, &locator, DOMAIN, None, NEEDS).unwrap();
        let stored = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        std::thread::sleep(Duration::from_millis(1100));
        find(&mut lp, &locator, DOMAIN, None, NEEDS).unwrap();
        let ran_out = UNIX_EPOCH + Duration::from_secs(stored + 15 * 60);
        assert_eq!(dcs.located(DOMAIN, ran_out).unwrap(), None);
    }
}

/// [MS-NRPC] 3.5.4.3.1, [MS-ADTS] 6.3.3 and the AttributeValueAssertion of RFC 4511 §4.1.7: the client's name
/// as `Host`, and NETLOGON_NT_VERSION_5EX, AVOID_NT4EMUL and WITH_CLOSEST_SITE as `NtVer`.
#[test]
fn what_a_ping_carries() {
    let Some(mut lp) = new_loop() else { return };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let only = recording_dc(writable("dc1.ad.test", HERE, HERE), [0; 16], seen.clone());
    let mut locator = locator(domain_dcs(&[only]));
    locator.set_host(Some("NAS1"));
    locator.set_next_closest(true);
    find(&mut lp, &locator, DOMAIN, None, DcFlags::DS).unwrap();
    let pings = seen.lock().unwrap().clone();
    assert!(!pings.is_empty());
    for ping in &pings {
        assert!(carries(ping, b"\x04\x04Host\x04\x04NAS1"), "{ping:02x?}");
        assert!(
            carries(ping, b"\x04\x05NtVer\x04\x04\x14\x00\x00\x01"),
            "{ping:02x?}"
        );
    }
}

/// [MS-NRPC] 3.5.4.3.1, the preferred flags: a good time server is taken over the DC before it, which only
/// runs the time service.
#[test]
fn a_preferred_dc_is_taken() {
    let Some(mut lp) = new_loop() else { return };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let timeserv = |host: &'static str, flags: DcFlags| Dc {
        flags: writable(host, HERE, HERE).flags | flags,
        ..writable(host, HERE, HERE)
    };
    let first = recording_dc(timeserv("dc1.ad.test", DcFlags::TIMESERV), [0; 16], seen.clone());
    let good = timeserv("dc2.ad.test", DcFlags::TIMESERV | DcFlags::GOOD_TIMESERV);
    let second = recording_dc(good, [0; 16], seen.clone());
    let locator = locator(domain_dcs(&[first, second]));
    let wanted = Wanted {
        needs: DcFlags::TIMESERV,
        prefers: DcFlags::GOOD_TIMESERV,
        account: None,
    };
    let found = wait(&mut lp, |lp, done| {
        locator.find_with(lp, DOMAIN, None, &wanted, done)
    })
    .unwrap();
    assert_eq!(found.address, second);
}

/// [MS-NRPC] 3.5.4.3.1: where a DC answers that it does not hold the account asked for and none holds it, the
/// search ends with the account unknown, and a DC that holds it is still taken after one that does not.
#[test]
fn an_account_that_no_dc_holds() {
    let Some(mut lp) = new_loop() else { return };
    let count = Arc::new(Mutex::new(0));
    let unknown = Dc {
        opcode: LOGON_SAM_USER_UNKNOWN_EX,
        ..writable("dc1.ad.test", HERE, HERE)
    };
    let without = dc(Some(unknown), count.clone());
    let holding = dc(Some(writable("dc2.ad.test", HERE, HERE)), count.clone());
    let wanted = Wanted {
        needs: DcFlags::DS,
        account: Some(("absent".into(), 0x10)),
        ..Wanted::default()
    };
    let alone = locator(domain_dcs(&[without]));
    let found = wait(&mut lp, |lp, done| {
        alone.find_with(lp, DOMAIN, None, &wanted, done)
    });
    assert!(matches!(found, Err(Error::UnknownAccount)), "{found:?}");
    let both = locator(domain_dcs(&[without, holding]));
    let found = wait(&mut lp, |lp, done| {
        both.find_with(lp, DOMAIN, None, &wanted, done)
    });
    assert_eq!(found.unwrap().address, holding);
}

/// [MS-ADTS] 6.3.2.3: the record of a domain's GUID in its forest, and the ping's `DomainGuid` in place of
/// its `DnsDomain`. A DC whose reply gives another GUID is passed over.
#[test]
fn a_domain_found_by_its_guid() {
    let Some(mut lp) = new_loop() else { return };
    let guid = [
        0x3b, 0xc4, 0xf6, 0x52, 0xec, 0x99, 0x40, 0x40, 0xa2, 0xb0, 0xe9, 0xeb, 0xf2, 0xec, 0x02, 0xb8,
    ];
    let seen = Arc::new(Mutex::new(Vec::new()));
    let other = recording_dc(writable("dc1.ad.test", HERE, HERE), [7; 16], seen.clone());
    let right = recording_dc(writable("dc2.ad.test", HERE, HERE), guid, seen.clone());
    let name = format!("_ldap._tcp.52f6c43b-99ec-4040-a2b0-e9ebf2ec02b8.domains._msdcs.{DOMAIN}");
    let locator = locator(HashMap::from([(name, vec![other.port(), right.port()])]));
    let wanted = Wanted {
        needs: DcFlags::DS,
        ..Wanted::default()
    };
    let found = wait(&mut lp, |lp, done| {
        locator.find_by_guid(lp, guid, DOMAIN, &wanted, done)
    })
    .unwrap();
    assert_eq!(found.address, right);
    let mut named = b"\x04\x0aDomainGuid\x04\x10".to_vec();
    named.extend(guid);
    let pings = seen.lock().unwrap().clone();
    assert!(!pings.is_empty());
    for ping in &pings {
        assert!(
            carries(ping, &named) && !carries(ping, b"DnsDomain"),
            "{ping:02x?}"
        );
    }
}
