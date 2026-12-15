// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

#![allow(dead_code)]

use std::borrow::Cow;
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

use truenas_ds_cache::Report;
use truenas_ds_cache::config::{Config, Secrets};
use truenas_ldap::client::{
    self, Attribute, Entry, Extended, Found, Ldap, Loop, Modification, Options, Query, Resolver, Url,
};
use truenas_ldap::{ModifyDnRequest, Protection, ResultCode};

thread_local! {
    static LOOP: RefCell<Loop> = RefCell::new(client::new_loop(&Options::default()).expect("a loop, which needs io_uring"));
}

pub fn build(config: &Config, secrets: Secrets) -> truenas_ds_cache::Result<Report> {
    let secrets = Rc::new(secrets);
    sync(|lp, done| truenas_ds_cache::build(lp, config, secrets, done))
}

pub fn refresh(config: &Config, secrets: Secrets) -> truenas_ds_cache::Result<Report> {
    let secrets = Rc::new(secrets);
    sync(|lp, done| truenas_ds_cache::refresh(lp, config, secrets, done))
}

fn sync<T: 'static>(start: impl FnOnce(&mut Loop, Box<dyn FnOnce(&mut Loop, T)>)) -> T {
    LOOP.with(|lp| {
        let mut lp = lp.borrow_mut();
        let slot: Rc<RefCell<Option<T>>> = Rc::default();
        let put = Rc::clone(&slot);
        start(&mut lp, Box::new(move |_, value| *put.borrow_mut() = Some(value)));
        assert!(slot.borrow().is_none(), "a callback ran before its call returned");
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut wait = Duration::ZERO;
        while slot.borrow().is_none() {
            assert!(Instant::now() < deadline, "no answer within two minutes");
            lp.turn(Some(wait)).unwrap();
            wait = Duration::from_millis(100);
        }
        slot.take().unwrap()
    })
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
                    seen.borrow_mut().push(page);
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

    pub fn extended(&self, oid: &str, value: Option<&[u8]>) -> truenas_ldap::Result<Extended> {
        sync(|lp, done| self.0.extended(lp, oid, value, done))
    }
}
