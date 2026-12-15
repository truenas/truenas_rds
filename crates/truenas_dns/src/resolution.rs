// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

//! [`Resolution`]: the names that a lookup asks in turn, and what the reply to each means for the lookup,
//! without I/O.
//!
//! Each name is asked by a [`Walk`](crate::Walk) of its own. A name that does not exist gives way to the
//! next, and the lookup fails once none of them exists. A name that exists ends the lookup with the records
//! that its reply gives it after its aliases, or with [`Error::NoAnswer`] where there are none. A walk that
//! fails ends the lookup with its failure.

use std::collections::VecDeque;

use crate::answer::{Answer, answer};
use crate::dnssec::Dnssec;
use crate::error::{Error, Result};
use crate::message::RCODE_NXDOMAIN;
use crate::walk::Reply;

/// What a lookup asks of the I/O that runs it.
#[derive(Debug)]
pub enum Next {
    /// Walk the nameservers for this name.
    Ask(String),
    /// The lookup ends with this outcome.
    Done(Result<Answer>),
}

/// One lookup of the records of a type over the names that it asks in turn.
#[derive(Debug)]
pub struct Resolution {
    names: VecDeque<String>,
    asked: Vec<String>,
    rdtype: u16,
    dnssec: Dnssec,
}

impl Resolution {
    /// A lookup of the records of type `rdtype` that asks `names` in their order, and asks of DNSSEC what
    /// `dnssec` says.
    pub fn new(names: Vec<String>, rdtype: u16, dnssec: Dnssec) -> Resolution {
        Resolution {
            names: names.into(),
            asked: Vec::new(),
            rdtype,
            dnssec,
        }
    }

    /// The first name to ask.
    pub fn start(&mut self) -> Next {
        self.advance()
    }

    /// What follows from `outcome`, the outcome of the walk for the name last asked.
    pub fn next(&mut self, outcome: Result<Reply>) -> Next {
        let reply = match outcome {
            Ok(reply) => reply,
            Err(err) => return Next::Done(Err(err)),
        };
        if reply.response.rcode == RCODE_NXDOMAIN {
            return self.advance();
        }
        let qname = self.asked.last().cloned().unwrap_or_default();
        match answer(&qname, self.rdtype, reply, self.dnssec.trust_ad) {
            Ok(Some(answer)) => Next::Done(Ok(answer)),
            Ok(None) => Next::Done(Err(Error::NoAnswer { qname })),
            Err(err) => Next::Done(Err(err)),
        }
    }

    fn advance(&mut self) -> Next {
        match self.names.pop_front() {
            Some(name) => {
                self.asked.push(name.clone());
                Next::Ask(name)
            }
            None => Next::Done(Err(Error::NxDomain {
                qnames: std::mem::take(&mut self.asked),
            })),
        }
    }
}
