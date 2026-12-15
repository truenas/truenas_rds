// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT

use std::net::{IpAddr, SocketAddr};

use crate::error::{Error, Result};
use crate::message::{CLASS_IN, Data, RCODE_NXDOMAIN, ROOT, Record, Response, Srv, TYPE_CNAME, same_name};
use crate::walk::Reply;

/// Aliases that an answer may pass through. A chain that reaches this many is refused.
pub const MAX_CHAIN: usize = 16;

/// The records of the type asked for that a reply gives the name asked, after its aliases.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The name asked.
    pub qname: String,
    /// The type asked for.
    pub rdtype: u16,
    /// The name that the records belong to, at the end of the chain of aliases from `qname`.
    pub canonical_name: String,
    /// The records of type `rdtype` of `canonical_name`, of which there is always one at least.
    pub records: Vec<Record>,
    /// The lowest TTL of the records and of the aliases on the way to them.
    pub ttl: u32,
    /// Whether the nameserver says that it validated the answer, which the lookup believed because it trusts
    /// the AD bit, RFC 4035 §4.9.3.
    pub authenticated: bool,
    /// The nameserver that answered.
    pub nameserver: SocketAddr,
    /// The reply.
    pub response: Response,
}

/// A host that offers a service, from an SRV record, with the addresses that the reply gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The record.
    pub srv: Srv,
    /// The host's addresses from the reply's additional section, if it had any.
    pub addresses: Vec<IpAddr>,
}

/// The addresses of a host, in the order to try them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostAnswers {
    /// The name that the addresses belong to.
    pub canonical_name: String,
    /// The addresses, in the order to try them.
    pub addresses: Vec<IpAddr>,
    /// The AAAA answer, where DNS gave the host IPv6 addresses.
    pub v6: Option<Answer>,
    /// The A answer, where DNS gave the host IPv4 addresses.
    pub v4: Option<Answer>,
}

impl Answer {
    /// The SRV records of the answer in the order of RFC 2782, each with the addresses that the reply's
    /// additional section gives its target. A record whose target is `.` says that no host offers the
    /// service, so it is left out. `random(n)` is uniform below `n`.
    pub fn targets(&self, random: &mut impl FnMut(u32) -> Result<u32>) -> Result<Vec<Target>> {
        let records = self
            .records
            .iter()
            .filter_map(|record| match &record.data {
                Data::Srv(srv) if srv.target != ROOT => Some(srv.clone()),
                _ => None,
            })
            .collect();
        Ok(processing_order(records, random)?
            .into_iter()
            .map(|srv| Target {
                addresses: additional_addresses(&self.response, &srv.target),
                srv,
            })
            .collect())
    }
}

pub(crate) fn answer(qname: &str, rdtype: u16, reply: Reply, trust_ad: bool) -> Result<Option<Answer>> {
    let (canonical_name, records, ttl) = {
        let chain = chain(&reply.response, qname, rdtype).map_err(Error::Malformed)?;
        let records: Vec<Record> = chain
            .records
            .iter()
            .map(|at| reply.response.answers[*at].clone())
            .collect();
        (chain.canonical_name.to_owned(), records, chain.ttl)
    };
    if records.is_empty() {
        return Ok(None);
    }
    Ok(Some(Answer {
        qname: qname.to_owned(),
        rdtype,
        canonical_name,
        records,
        ttl,
        authenticated: trust_ad && reply.response.authentic_data,
        nameserver: reply.server,
        response: reply.response,
    }))
}

#[derive(Debug)]
pub(crate) struct Chain<'a> {
    pub(crate) canonical_name: &'a str,
    pub(crate) records: Vec<usize>,
    pub(crate) ttl: u32,
}

pub(crate) fn chain<'a>(
    response: &'a Response,
    qname: &'a str,
    rdtype: u16,
) -> std::result::Result<Chain<'a>, &'static str> {
    let mut name = qname;
    let mut ttl = u32::MAX;
    let mut aliases = 0;
    loop {
        let records: Vec<usize> = response
            .answers
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                record.class == CLASS_IN && record.data.rtype() == rdtype && same_name(&record.name, name)
            })
            .map(|(at, _)| at)
            .collect();
        if !records.is_empty() {
            if response.rcode == RCODE_NXDOMAIN {
                return Err("records for a name that does not exist");
            }
            let ttl = records
                .iter()
                .map(|at| response.answers[*at].ttl)
                .fold(ttl, u32::min);
            return Ok(Chain {
                canonical_name: name,
                records,
                ttl,
            });
        }
        let alias = response.answers.iter().find_map(|record| match &record.data {
            Data::Cname(target)
                if rdtype != TYPE_CNAME && record.class == CLASS_IN && same_name(&record.name, name) =>
            {
                Some((target, record.ttl))
            }
            _ => None,
        });
        let Some((target, alias_ttl)) = alias else {
            return Ok(Chain {
                canonical_name: name,
                records: Vec::new(),
                ttl,
            });
        };
        aliases += 1;
        if aliases >= MAX_CHAIN {
            return Err("a chain of too many aliases");
        }
        ttl = ttl.min(alias_ttl);
        name = target;
    }
}

pub(crate) fn processing_order(
    mut records: Vec<Srv>,
    random: &mut impl FnMut(u32) -> Result<u32>,
) -> Result<Vec<Srv>> {
    records.sort_by_key(|record| record.priority);
    let mut ordered = Vec::with_capacity(records.len());
    for group in records.chunk_by(|a, b| a.priority == b.priority) {
        let mut left = group.to_vec();
        left.sort_by_key(|record| record.weight != 0);
        while !left.is_empty() {
            let sum: u32 = left.iter().map(|record| u32::from(record.weight)).sum();
            let pick = random(sum + 1)?;
            let mut running = 0;
            let index = left
                .iter()
                .position(|record| {
                    running += u32::from(record.weight);
                    running >= pick
                })
                .unwrap_or(left.len() - 1);
            ordered.push(left.remove(index));
        }
    }
    Ok(ordered)
}

fn additional_addresses(response: &Response, host: &str) -> Vec<IpAddr> {
    response
        .additional
        .iter()
        .filter(|record| same_name(&record.name, host))
        .filter_map(|record| match record.data {
            Data::A(ip) => Some(IpAddr::V4(ip)),
            Data::Aaaa(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANY_PORT: u16 = 389;

    fn srv(priority: u16, weight: u16, target: &str) -> Srv {
        Srv {
            priority,
            weight,
            port: ANY_PORT,
            target: target.into(),
        }
    }

    /// RFC 2782.
    #[test]
    fn rfc2782_order() {
        let records = vec![
            srv(10, 0, "late"),
            srv(0, 60, "b"),
            srv(0, 0, "z"),
            srv(0, 40, "a"),
        ];
        let mut picks = vec![61, 0, 0, 0].into_iter();
        let mut seen = Vec::new();
        let ordered = processing_order(records, &mut |bound| {
            seen.push(bound);
            Ok(picks.next().unwrap())
        })
        .unwrap();
        let names: Vec<&str> = ordered.iter().map(|record| record.target.as_str()).collect();
        assert_eq!(names, ["a", "z", "b", "late"]);
        assert_eq!(seen, [101, 61, 61, 1]);
    }
}
