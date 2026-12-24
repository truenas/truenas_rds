// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;

use std::borrow::Cow;
use truenas_ldap::client::{Loop, Query};

use truenas_ldap::dn::Dn;
use truenas_ldap::{Attribute, Control, Modification, Scope};
use truenas_rds_common::event_loop::later;
use truenas_ros::secrets::scrub_vec;

use super::directory::Directory;
use crate::computer::{self, COMPUTERS_CONTAINER, Computer, ComputerAccount, well_known};
use crate::directory::control;
use crate::error::{Error, Result};
use crate::schema;

const NO_ATTRIBUTES: &str = "1.1";

const TREE_DELETE: &str = "1.2.840.113556.1.4.805";

const PASSWORD_LEN: usize = 120;

const ALPHABET: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_{|}~";

/// A machine account's password of 120 characters drawn from OpenSSL's generator, which is burned when it is
/// dropped. It holds an upper-case letter, a lower-case letter, a digit and a symbol, so that it meets the
/// complexity that a domain may ask of a password.
pub struct MachinePassword(Vec<u8>);

impl MachinePassword {
    /// A new password.
    pub fn new() -> Result<MachinePassword> {
        let limit = 256 - 256 % ALPHABET.len();
        loop {
            let mut password = Vec::with_capacity(PASSWORD_LEN);
            let mut random = vec![0; 2 * PASSWORD_LEN];
            while password.len() < PASSWORD_LEN {
                openssl::rand::rand_bytes(&mut random)
                    .map_err(|err| Error::Io(std::io::Error::other(err)))?;
                for byte in random.iter().map(|byte| usize::from(*byte)) {
                    if byte < limit && password.len() < PASSWORD_LEN {
                        password.push(ALPHABET[byte % ALPHABET.len()]);
                    }
                }
            }
            scrub_vec(&mut random);
            let classes: [fn(&u8) -> bool; 4] = [
                u8::is_ascii_uppercase,
                u8::is_ascii_lowercase,
                u8::is_ascii_digit,
                u8::is_ascii_punctuation,
            ];
            if classes.iter().all(|class| password.iter().any(class)) {
                return Ok(MachinePassword(password));
            }
            scrub_vec(&mut password);
        }
    }

    /// The password.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("a password of ASCII")
    }
}

impl Drop for MachinePassword {
    fn drop(&mut self) {
        scrub_vec(&mut self.0);
    }
}

impl fmt::Debug for MachinePassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MachinePassword(<redacted>)")
    }
}

impl Directory {
    /// Run `done` with the DN of the domain's Computers container, which its well-known GUID names, [MS-ADTS]
    /// 6.1.1.4.
    pub fn computers_container(&self, lp: &mut Loop, done: impl FnOnce(&mut Loop, Result<String>) + 'static) {
        let dn = well_known(COMPUTERS_CONTAINER, self.base());
        self.read(lp, &dn, &[NO_ATTRIBUTES], move |lp, entry| {
            let container = entry.and_then(|entry| {
                entry
                    .map(|entry| entry.dn)
                    .ok_or(Error::Malformed("a domain without its Computers container"))
            });
            done(lp, container);
        });
    }

    /// Run `done` with the account of `computer` as the DC holds it, or `None` where the domain has no
    /// account of its name.
    pub fn computer(
        &self,
        lp: &mut Loop,
        computer: &Computer,
        done: impl FnOnce(&mut Loop, Result<Option<ComputerAccount>>) + 'static,
    ) {
        let filter = computer.filter();
        let query = Query {
            attributes: &[NO_ATTRIBUTES],
            ..Query::new(self.base(), Scope::Subtree, &filter)
        };
        let directory = self.clone();
        self.ldap().search(lp, &query, move |lp, found| match found {
            Err(err) => done(lp, Err(err.into())),
            Ok(found) => match &found.entries[..] {
                [] => done(lp, Ok(None)),
                [entry] => {
                    directory.computer_at(lp, &entry.dn, move |lp, account| done(lp, account.map(Some)))
                }
                _ => done(lp, Err(Error::Malformed("two accounts of one name"))),
            },
        });
    }

    /// Run `done` with the computer account at `dn` as the DC holds it, with the version of its keys that the
    /// DC works out as it answers.
    pub fn computer_at(
        &self,
        lp: &mut Loop,
        dn: &str,
        done: impl FnOnce(&mut Loop, Result<ComputerAccount>) + 'static,
    ) {
        self.read(lp, dn, ComputerAccount::ATTRIBUTES, move |lp, entry| {
            let account = entry.and_then(|entry| {
                ComputerAccount::from_entry(&entry.ok_or(Error::Malformed("an account that is gone"))?)
            });
            done(lp, account);
        });
    }

    /// Create the account of `computer` with `password`, and run `done` with the account as the DC holds it
    /// after. The add carries only what [MS-ADTS] 3.1.1.5.2.2 lets a requester give that creates the account
    /// through its quota of machine accounts, and a modify then sets [`Computer::settings`] where there are
    /// any. Where the DC refuses the modify, `done` runs with its error and the account stays without those
    /// settings, for the caller to keep or remove. The account's enctypes are left to
    /// [`Directory::set_enctypes`], which runs bound as the machine. The DC takes the password only over a
    /// connection that is sealed or under TLS, [MS-ADTS] 3.1.1.3.1.5.1.
    pub fn join(
        &self,
        lp: &mut Loop,
        computer: &Computer,
        password: &str,
        done: impl FnOnce(&mut Loop, Result<ComputerAccount>) + 'static,
    ) {
        let dn = computer.dn();
        let mut entry = computer.entry(password);
        let settings = computer.settings();
        let directory = self.clone();
        let at = dn.clone();
        self.ldap().add(lp, &dn, &entry, move |lp, added| match added {
            Ok(()) if settings.is_empty() => directory.computer_at(lp, &at, done),
            Ok(()) => {
                let reader = directory.clone();
                let read_at = at.clone();
                directory.change(lp, &at, settings, move |lp, set| match set {
                    Ok(()) => reader.computer_at(lp, &read_at, done),
                    Err(err) => done(lp, Err(err)),
                });
            }
            Err(err) => done(lp, Err(err.into())),
        });
        burn(&mut entry);
    }

    /// Make `account` the account of `computer`, with `password` set as an administrator sets it, and run
    /// `done` with the account as the DC holds it after. A modify first sets the user principal name and the
    /// operating system where they are given, and a second then sets [`Computer::changes`], the password
    /// among them. Where the DC refuses either, `done` runs with its error and the account keeps its old
    /// password. A caller that rejoins as a principal that may not write the user principal name or the
    /// operating system leaves them out, as for a join. The account's enctypes are left to
    /// [`Directory::set_enctypes`], which runs bound as the machine. The account must have been made by the
    /// caller or by a principal that the caller trusts, because its creator keeps the rights to change it.
    pub fn rejoin(
        &self,
        lp: &mut Loop,
        account: &ComputerAccount,
        computer: &Computer,
        password: &str,
        done: impl FnOnce(&mut Loop, Result<ComputerAccount>) + 'static,
    ) {
        let changes = Changes(computer.changes(account, password));
        let settings = computer.named();
        let at = account.dn.clone();
        if settings.is_empty() {
            return self.rejoined(lp, at, changes, done);
        }
        let directory = self.clone();
        self.change(lp, &account.dn, settings, move |lp, set| match set {
            Ok(()) => directory.rejoined(lp, at, changes, done),
            Err(err) => done(lp, Err(err)),
        });
    }

    fn rejoined(
        &self,
        lp: &mut Loop,
        dn: String,
        mut changes: Changes,
        done: impl FnOnce(&mut Loop, Result<ComputerAccount>) + 'static,
    ) {
        let reader = self.clone();
        let at = dn.clone();
        self.change(
            lp,
            &dn,
            std::mem::take(&mut changes.0),
            move |lp, changed| match changed {
                Ok(()) => reader.computer_at(lp, &at, done),
                Err(err) => done(lp, Err(err)),
            },
        );
    }

    /// Move the account at `dn` into `container` with a ModifyDN of RFC 4511 §4.9 that keeps its RDN, as a
    /// join moves an account that is not in the organizational unit that it was asked for, and run `done`
    /// with the account's DN after. An account in `container` already stays where it is, and the DNs are
    /// compared as Active Directory compares them, whatever the case of their types and values.
    pub fn move_computer(
        &self,
        lp: &mut Loop,
        dn: &str,
        container: &str,
        done: impl FnOnce(&mut Loop, Result<String>) + 'static,
    ) {
        let (rdn, parent) = match split_rdn(dn) {
            Ok(parts) => parts,
            Err(error) => return later(lp, done, Err(error)),
        };
        match same_dn(parent, container) {
            Ok(true) => return later(lp, done, Ok(dn.to_owned())),
            Ok(false) => {}
            Err(error) => return later(lp, done, Err(error)),
        }
        let moved = format!("{rdn},{container}");
        self.ldap()
            .modify_dn(lp, dn, rdn, true, Some(container), move |lp, result| {
                done(lp, result.map(|()| moved).map_err(Error::from));
            });
    }

    /// Set the enctypes of the account at `dn` to those of `computer`, as the account itself does it on a
    /// connection bound as the machine once the machine holds its keys. A DC lets an account made through a
    /// quota of machine accounts write them itself and refuses its creator, [MS-KILE] 2.2.7. After a join,
    /// the connection must be to the DC that the join wrote to, and the bind's ticket for that DC's `ldap`
    /// service must come from the same DC as the KDC, since a DC that the new account has not yet reached
    /// refuses it.
    pub fn set_enctypes(
        &self,
        lp: &mut Loop,
        dn: &str,
        computer: &Computer,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        self.change(lp, dn, computer.enctypes_change(), done);
    }

    /// Add `spns` to the service principal names of the account at `dn`.
    pub fn add_spns(
        &self,
        lp: &mut Loop,
        dn: &str,
        spns: &[String],
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        self.change(lp, dn, computer::spns_added(spns), done);
    }

    /// Remove `spns` from the service principal names of the account at `dn`.
    pub fn remove_spns(
        &self,
        lp: &mut Loop,
        dn: &str,
        spns: &[String],
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        self.change(lp, dn, computer::spns_removed(spns), done);
    }

    /// Set the password of the account at `dn` to `password` as an administrator sets it, [MS-ADTS]
    /// 3.1.1.3.1.5.1.
    pub fn reset_password(
        &self,
        lp: &mut Loop,
        dn: &str,
        password: &str,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        self.change(lp, dn, computer::password_reset(password), done);
    }

    /// Change the password of the account at `dn` from `old` to `new`, as the account itself changes it over
    /// a connection bound as the account, [MS-ADTS] 3.1.1.3.1.5.1.
    pub fn change_password(
        &self,
        lp: &mut Loop,
        dn: &str,
        old: &str,
        new: &str,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        self.change(lp, dn, computer::password_change(old, new), done);
    }

    /// Disable `account`, so that it may not authenticate.
    pub fn disable(
        &self,
        lp: &mut Loop,
        account: &ComputerAccount,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let control = account.control | control::ACCOUNT_DISABLE;
        let change = Modification::Replace(Attribute {
            name: schema::USER_ACCOUNT_CONTROL.name().into(),
            values: vec![control.to_string().into_bytes()],
        });
        self.change(lp, &account.dn, vec![change], done);
    }

    /// Delete the account at `dn` with what the DC holds below it, which is how a computer leaves the domain.
    /// The delete carries the tree delete control, since a DC refuses to delete an entry that holds others,
    /// [MS-ADTS] 3.1.1.3.4.1.15.
    pub fn leave(&self, lp: &mut Loop, dn: &str, done: impl FnOnce(&mut Loop, Result<()>) + 'static) {
        let dn = dn.to_owned();
        let tree_delete = Control {
            oid: Cow::Borrowed(TREE_DELETE),
            critical: true,
            value: None,
        };
        self.ldap().run(
            lp,
            move |session| session.delete(&dn, &[tree_delete]),
            move |lp, deleted| {
                let deleted = deleted.and_then(|deleted| deleted.response.result().success());
                done(lp, deleted.map_err(Error::from));
            },
        );
    }

    fn change(
        &self,
        lp: &mut Loop,
        dn: &str,
        changes: Vec<Modification>,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let changes = Changes(changes);
        self.ldap().modify(lp, dn, &changes.0, move |lp, changed| {
            done(lp, changed.map_err(Error::from))
        });
    }
}

struct Changes(Vec<Modification>);

impl Drop for Changes {
    fn drop(&mut self) {
        for change in &mut self.0 {
            let (Modification::Add(attribute)
            | Modification::Delete(attribute)
            | Modification::Replace(attribute)) = change;
            burn(std::slice::from_mut(attribute));
        }
    }
}

fn burn(attributes: &mut [Attribute]) {
    for attribute in attributes {
        if attribute.name.eq_ignore_ascii_case(schema::UNICODE_PWD.name()) {
            attribute.values.iter_mut().for_each(scrub_vec);
        }
    }
}

fn split_rdn(dn: &str) -> Result<(&str, &str)> {
    Dn::parse_received(dn).map_err(|_| Error::Invalid("an account's DN that does not parse"))?;
    let mut escaped = false;
    for (at, character) in dn.char_indices() {
        match character {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ',' => return Ok((&dn[..at], &dn[at + 1..])),
            _ => {}
        }
    }
    Err(Error::Invalid("an account's DN with no parent"))
}

fn same_dn(one: &str, other: &str) -> Result<bool> {
    let parse =
        |dn| Dn::parse_received(dn).map_err(|_| Error::Invalid("a container's DN that does not parse"));
    let (one, other) = (parse(one)?, parse(other)?);
    let folded = |value: &[u8]| String::from_utf8_lossy(value).to_lowercase();
    Ok(one.rdns.len() == other.rdns.len()
        && one.rdns.iter().zip(&other.rdns).all(|(a, b)| {
            a.values.len() == b.values.len()
                && a.values.iter().zip(&b.values).all(|(a, b)| {
                    a.attribute.eq_ignore_ascii_case(&b.attribute)
                        && a.ber == b.ber
                        && folded(&a.value) == folded(&b.value)
                })
        }))
}
