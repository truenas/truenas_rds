// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
//! DNS lookups, and the SRV records that locate a service.
//!
//! [`message`] encodes a query and decodes a reply as RFC 1035 defines them, without I/O. It reads the
//! address records and the SRV records of RFC 2782 and keeps any other record as bytes. A query carries the
//! OPT record of RFC 6891, which offers a UDP payload of 1232 bytes.
//!
//! [`Walk`] is one name's walk over the nameservers, and [`Resolution`] is one lookup over the names that it
//! asks in turn, both without I/O. [`dnssec`] holds what a lookup asks of DNSSEC.
//!
//! Under the `client` feature, on by default, `client::Resolver` runs lookups on a loop of `truenas_ros`'s
//! io_uring client through callbacks. It gives the records of a name as an [`Answer`], the targets of a
//! service in the order of RFC 2782, and the addresses of a host as [`HostAnswers`], from the hosts file that
//! [`Hosts`] reads and then from DNS under the search list of [`ResolvConf`].
//!
//! Under the `cache` feature, `cache::Cache` keeps what lookups found in an LMDB environment that the
//! processes of a host share. A resolver that is given one reads the addresses of a host there before it asks
//! DNS, and keeps what DNS answers until its TTL or the cache's lifetime runs out.
//!
//! ```no_run
//! # #[cfg(feature = "client")] {
//! use truenas_dns::client::{self, Frames, Loop, Resolver};
//! use truenas_ros::net::ClientConfig;
//!
//! let config = ClientConfig {
//!     match_replies: false,
//!     ..ClientConfig::default()
//! };
//! let mut lp = Loop::new(config, client::frames as Frames)?;
//! let resolver = Resolver::system()?;
//! resolver.srv(&mut lp, "_ldap._tcp.dc._msdcs.example.test", |lp, targets| {
//!     for target in targets.expect("the targets of the service") {
//!         println!("{}:{}", target.srv.target, target.srv.port);
//!     }
//!     lp.stop();
//! });
//! lp.run()?;
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![forbid(unsafe_code)]

mod answer;
#[cfg(feature = "cache")]
pub mod cache;
#[cfg(feature = "client")]
pub mod client;
mod conf;
pub mod dnssec;
mod error;
pub mod hosts;
pub mod message;
pub mod resolution;
pub mod walk;

pub use answer::{Answer, HostAnswers, MAX_CHAIN, Target};
pub use conf::{RESOLV_CONF, ResolvConf, nameservers};
pub use dnssec::{Dnssec, Security};
pub use error::{Error, Failure, Result, ServerError};
pub use hosts::Hosts;
pub use message::{Data, PORT, Question, Record, Response, Srv};
pub use resolution::{Next, Resolution};
pub use walk::{Config, Reply, Step, Walk};
