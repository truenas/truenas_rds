// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;

use truenas_ds_cache::Report;
use truenas_ds_cache::config::{Config, Secrets};
use truenas_ldap::client::{
    Attribute, Entry, Extended, Found, Ldap, Loop, Modification, Query, Resolver, Url,
};
use truenas_ldap::{Control, ModifyDnRequest, Protection, ResultCode};

thread_local! {
    static LOOP: RefCell<Loop> =
        RefCell::new(truenas_testkit::event_loop::new_loop().expect("a loop, which needs io_uring"));
}

pub fn build(config: &Config, secrets: Secrets) -> truenas_ds_cache::Result<Report> {
    let secrets = Rc::new(secrets);
    sync(|lp, done| truenas_ds_cache::build(lp, config, secrets, done))
}

pub fn dns_update(request: truenas_dns::updater::Update) -> truenas_dns::Result<()> {
    sync(|lp, done| truenas_dns::updater::update(lp, request, done))
}

pub fn dns_resolve(
    server: std::net::SocketAddr,
    name: &str,
    rtype: u16,
) -> truenas_dns::Result<truenas_dns::Answer> {
    let resolver = truenas_dns::client::Resolver::new(vec![server]);
    sync(|lp, done| resolver.resolve(lp, name, rtype, done))
}

pub fn netbios_host(server: &str, domain: &str) -> truenas_ad::Result<String> {
    use std::net::ToSocketAddrs;

    let address = (server, 389)
        .to_socket_addrs()
        .unwrap()
        .next()
        .expect("an address of the DC");
    let locator = truenas_ad::client::Locator::new(Resolver::system()?);
    sync(|lp, done| {
        locator.ping(lp, address, domain, move |lp, found| {
            done(lp, found.map(|found| found.netbios_host))
        })
    })
}

pub fn open_channel(
    dc: truenas_netlogon::client::Dc,
    machine: truenas_netlogon::client::Machine,
) -> truenas_netlogon::client::Result<truenas_netlogon::client::Channel> {
    let resolver = Resolver::system().map_err(truenas_netlogon::client::Error::Resolve)?;
    sync(|lp, done| truenas_netlogon::client::Channel::open(lp, &resolver, dc, machine, done))
}

pub fn verify_pac(
    channel: &truenas_netlogon::client::Channel,
    pac: &truenas_pac::Signed,
) -> truenas_netlogon::client::Result<bool> {
    sync(|lp, done| channel.verify_pac(lp, pac, done))
}

pub fn close_channel(channel: truenas_netlogon::client::Channel) {
    LOOP.with(|lp| channel.close(&mut lp.borrow_mut()));
}

pub fn refresh(config: &Config, secrets: Secrets) -> truenas_ds_cache::Result<Report> {
    let secrets = Rc::new(secrets);
    sync(|lp, done| truenas_ds_cache::refresh(lp, config, secrets, done))
}

fn sync<T: 'static>(start: impl FnOnce(&mut Loop, Box<dyn FnOnce(&mut Loop, T)>)) -> T {
    LOOP.with(|lp| truenas_testkit::event_loop::wait(&mut lp.borrow_mut(), start))
}

#[derive(Clone, Copy, Debug)]
pub struct Conn(pub Ldap);

impl Conn {
    pub fn open(uri: &str) -> truenas_ldap::Result<Conn> {
        let url: Url = uri.parse()?;
        let resolver = Resolver::system()?;
        sync(|lp, done| {
            Ldap::connect(lp, &resolver, &url, None, done);
        })
        .map(Conn)
    }

    pub fn bind_simple(&self, dn: &str, password: &[u8]) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.bind_simple(lp, dn, password, done))
    }

    /// RFC 4511 §4.9.
    pub fn rename(&self, dn: &str, new_rdn: &str) -> truenas_ldap::Result<ResultCode> {
        let request = ModifyDnRequest {
            dn: Cow::Owned(dn.to_owned()),
            new_rdn: Cow::Owned(new_rdn.to_owned()),
            delete_old_rdn: true,
            new_superior: None,
        };
        sync(|lp, done| {
            self.0.run(
                lp,
                move |conn| conn.modify_dn(&request, &[]),
                move |lp, answered| done(lp, answered.map(|answered| answered.response.result().code)),
            );
        })
    }

    pub fn bind_gssapi(&self) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.bind_gssapi(lp, None, done))
    }

    pub fn protection(&self) -> Protection {
        LOOP.with(|lp| self.0.protection(&lp.borrow()))
    }

    pub fn whoami(&self) -> truenas_ldap::Result<String> {
        sync(|lp, done| self.0.whoami(lp, done))
    }

    pub fn search(&self, query: &Query<'_>) -> truenas_ldap::Result<Found> {
        sync(|lp, done| self.0.search(lp, query, done))
    }

    pub fn pages(&self, query: &Query<'_>, size: u32, most: usize) -> truenas_ldap::Result<Vec<Vec<Entry>>> {
        let pages: Rc<RefCell<Vec<Vec<Entry>>>> = Rc::default();
        let seen = Rc::clone(&pages);
        sync(|lp, done| {
            self.0.pages(
                lp,
                query,
                size,
                move |lp, page, next| {
                    seen.borrow_mut().push(page.entries);
                    if seen.borrow().len() < most {
                        next.more(lp);
                    } else {
                        next.stop(lp);
                    }
                },
                done,
            );
        })?;
        Ok(pages.take())
    }

    pub fn add(&self, dn: &str, attributes: &[Attribute]) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.add(lp, dn, attributes, done))
    }

    pub fn modify(&self, dn: &str, changes: &[Modification]) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.modify(lp, dn, changes, done))
    }

    pub fn delete(&self, dn: &str) -> truenas_ldap::Result<()> {
        sync(|lp, done| self.0.delete(lp, dn, done))
    }

    pub fn delete_with(&self, dn: &str, controls: &[Control<'static>]) -> truenas_ldap::Result<()> {
        let (dn, controls) = (dn.to_owned(), controls.to_vec());
        sync(|lp, done| {
            self.0.run(
                lp,
                move |session| session.delete(&dn, &controls),
                move |lp, deleted| {
                    done(
                        lp,
                        deleted.and_then(|deleted| deleted.response.result().success()),
                    )
                },
            );
        })
    }

    pub fn extended(&self, oid: &str, value: Option<&[u8]>) -> truenas_ldap::Result<Extended> {
        sync(|lp, done| self.0.extended(lp, oid, value, done))
    }
}
