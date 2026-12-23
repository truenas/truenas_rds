// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! The loop of `truenas_ros`'s io_uring client that the clients of the workspace run on.
//!
//! An application runs one [`Loop`] per reactor thread and passes it to each client that it drives. Each
//! connection of a loop brings its own [`Framer`], so one loop carries connections of more than one protocol.
//! [`new_loop`] makes a loop with the settings that every protocol of the workspace needs. Replies are not
//! paired with requests, buffers are burned once used, and a frame may be as long as [`MESSAGE_MAX`].

use std::fs;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::time::Duration;

pub use truenas_ros::net::ClientConfig;
use truenas_ros::net::client::ClientLoop;
pub use truenas_ros::net::client::LoopOptions;
use truenas_ros::net::{Framing, ServerAddr};

const URANDOM: &str = "/dev/urandom";
const RANDOM_CHUNK: usize = 4096;

/// The longest frame that a connection of a [`Loop`] takes, with its header.
pub const MESSAGE_MAX: usize = 256 << 20;

/// How one connection of a [`Loop`] delimits the frames that it reads.
pub type Framer = Box<dyn FnMut(&[u8]) -> Framing>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub type Frames = fn(&[u8], &mut Framer) -> Framing;

/// A loop of `truenas_ros`'s io_uring client whose connections each bring their own framer.
pub type Loop = ClientLoop<Framer, Frames>;

/// The framer of a [`Loop`]'s client, which asks the connection's own.
pub fn frames(buf: &[u8], framer: &mut Framer) -> Framing {
    framer(buf)
}

/// How [`new_loop`] makes a loop.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Options {
    /// The most connections open at once.
    pub connections: u32,
    /// The bound on a connect, and on its TLS handshake. `None` leaves both to the kernel and the server.
    pub connect_timeout: Option<Duration>,
    /// Close a connection that receives nothing for this long, even with a response awaited.
    pub idle_timeout: Option<Duration>,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            connections: 16,
            connect_timeout: Some(Duration::from_secs(30)),
            idle_timeout: None,
        }
    }
}

/// The configuration of the client under a loop as `options` says, for a host that makes the loop itself.
pub fn config(options: &Options) -> ClientConfig {
    ClientConfig {
        pool_size: options.connections,
        max_reply_bytes: MESSAGE_MAX,
        connect_timeout: options.connect_timeout,
        tls_handshake_timeout: options.connect_timeout,
        idle_timeout: options.idle_timeout,
        match_replies: false,
        scrub_buffers: true,
        ..ClientConfig::default()
    }
}

/// A loop as `options` says, with a ring and a pool of its own. Where io_uring is unavailable this fails with
/// an error whose raw OS error is `ENOSYS`, `EPERM` or `EACCES`, or `ENOMEM` where the ring cannot pin its
/// memory.
pub fn new_loop(options: &Options) -> io::Result<Loop> {
    new_loop_with(options, LoopOptions::default())
}

/// A loop as [`new_loop`] makes one, on the ring and with the pool that `loop_options` gives.
pub fn new_loop_with(options: &Options, loop_options: LoopOptions) -> io::Result<Loop> {
    Loop::with_options(config(options), frames as Frames, loop_options).map_err(io::Error::from)
}

/// Run `done` with `value` on a later turn of `lp`, so that a callback never runs before the call that
/// started it returns.
pub fn later<T: 'static>(lp: &mut Loop, done: impl FnOnce(&mut Loop, T) + 'static, value: T) {
    lp.timer(Duration::ZERO, move |lp| done(lp, value));
}

/// The address of a TCP connection to `addr`.
pub fn tcp(addr: SocketAddr) -> ServerAddr {
    match addr {
        SocketAddr::V4(v4) => ServerAddr::Tcp(v4),
        SocketAddr::V6(v6) => ServerAddr::Tcp6(v6),
    }
}

struct Entropy(Vec<u8>);

/// `N` bytes of `/dev/urandom`. The loop reads the device a chunk at a time and keeps the bytes that it has
/// not given out yet.
pub fn random<const N: usize>(lp: &mut Loop) -> io::Result<[u8; N]> {
    if lp.local::<Entropy>().is_none() {
        lp.insert_local(Entropy(Vec::new()));
    }
    let held = &mut lp
        .local_mut::<Entropy>()
        .expect("the loop's entropy was just inserted")
        .0;
    let mut bytes = [0; N];
    for byte in &mut bytes {
        if held.is_empty() {
            let mut chunk = vec![0; RANDOM_CHUNK];
            fs::File::open(URANDOM)?.read_exact(&mut chunk)?;
            *held = chunk;
        }
        *byte = held.pop().expect("a byte of the chunk");
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_settings_of_a_loop() {
        let options = Options {
            connections: 3,
            connect_timeout: Some(Duration::from_secs(7)),
            idle_timeout: Some(Duration::from_secs(11)),
        };
        let config = config(&options);
        assert_eq!(config.pool_size, 3);
        assert_eq!(config.max_reply_bytes, 268_435_456);
        assert_eq!(config.connect_timeout, Some(Duration::from_secs(7)));
        assert_eq!(config.tls_handshake_timeout, Some(Duration::from_secs(7)));
        assert_eq!(config.idle_timeout, Some(Duration::from_secs(11)));
        assert!(!config.match_replies);
        assert!(config.scrub_buffers);
    }
}
