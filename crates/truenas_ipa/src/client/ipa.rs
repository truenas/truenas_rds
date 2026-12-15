// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::rc::Rc;
use std::time::Duration;

use truenas_krb5::EncType;
use truenas_ldap::client::{Entry, Extended, Ldap, Loop, Query};
use truenas_ldap::{ResultCode, Scope};
use truenas_ros::secrets::scrub_vec;

use crate::domain::{
    CERTIFICATE_ATTRIBUTES, Domain, Host, Keys, Service, SmbDomain, ca_certificates, key_removal,
    nt_hash_regeneration,
};
use crate::error::{Error, Result};
use crate::getkeytab::{self, Request};
use crate::{names, schema};

const ANY_ENTRY: &str = "(objectClass=*)";

type Callback<T> = Box<dyn FnOnce(&mut Loop, Result<T>)>;

/// A FreeIPA domain reached through one LDAP connection on a loop to one of its servers.
///
/// The domain's access control decides what the bound identity may do. An administrator may join a host. A
/// host may add, key and delete its own services and key itself.
///
/// Each request runs its callback on the loop once it ends, and never before the call that started it
/// returns. A request of several operations runs them one after another, and the first failure ends it.
#[derive(Clone, Debug)]
pub struct Ipa {
    ldap: Ldap,
    domain: Rc<Domain>,
}

impl Ipa {
    /// The domain of the Kerberos realm `realm`, whose directory is rooted at `base`, reached through the
    /// bound connection `ldap`. IPA's `default.conf` names both values.
    ///
    /// The server sends keys only over a connection with a security layer, so [`new_keys`](Self::new_keys)
    /// and [`current_keys`](Self::current_keys) need a Kerberos bind or TLS.
    pub fn new(ldap: Ldap, realm: &str, base: &str) -> Result<Ipa> {
        Ok(Ipa {
            ldap,
            domain: Rc::new(Domain::new(realm, base)?),
        })
    }

    /// The connection, for operations that this type does not offer.
    pub fn ldap(&self) -> Ldap {
        self.ldap
    }

    /// The domain, whose entries this type writes and reads.
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    /// The domain's realm.
    pub fn realm(&self) -> &str {
        self.domain.realm()
    }

    /// The DN the domain's directory is rooted at.
    pub fn base(&self) -> &str {
        self.domain.base()
    }

    /// Run `done` with the domain's CA certificates in DER. They are the certificates in
    /// `cn=certificates,cn=ipa,cn=etc` that the domain has not marked distrusted, or the one in `cn=CAcert`
    /// if that store does not exist. The list is empty if there are none.
    ///
    /// A certificate can be trusted only as far as the connection it came over, so read it over a Kerberos
    /// bind, whose server the KDC vouches for.
    pub fn ca_certificates(
        &self,
        lp: &mut Loop,
        done: impl FnOnce(&mut Loop, Result<Vec<Vec<u8>>>) + 'static,
    ) {
        let (store, filter) = self.domain.certificate_store();
        let query = Query {
            attributes: CERTIFICATE_ATTRIBUTES,
            ..Query::new(&store, Scope::Subtree, filter)
        };
        let ipa = self.clone();
        self.ldap.search(lp, &query, move |lp, found| match found {
            Ok(found) => done(lp, ca_certificates(&found.entries)),
            Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => {
                let dn = ipa.domain.certificate_entry();
                ipa.entry(lp, &dn, &[schema::CA_CERTIFICATE.name()], move |lp, entry| {
                    let certificates = entry.and_then(|entry| match entry {
                        Some(entry) => ca_certificates(&[entry]),
                        None => Ok(Vec::new()),
                    });
                    done(lp, certificates);
                });
            }
            Err(err) => done(lp, Err(err.into())),
        });
    }

    /// Run `done` with the entry of the host `fqdn`, if it exists and the connection may see it.
    pub fn host(
        &self,
        lp: &mut Loop,
        fqdn: &str,
        done: impl FnOnce(&mut Loop, Result<Option<Host>>) + 'static,
    ) {
        let done: Callback<Option<Host>> = Box::new(done);
        let fqdn = match names::host(fqdn) {
            Ok(fqdn) => fqdn,
            Err(error) => return later(lp, done, Err(error)),
        };
        let dn = self.domain.host_dn(&fqdn);
        self.entry(lp, &dn, Host::ATTRIBUTES, move |lp, entry| {
            done(
                lp,
                entry.and_then(|entry| entry.map(|entry| Host::from_entry(entry, &fqdn)).transpose()),
            );
        });
    }

    /// Join the host `fqdn` to the domain as IPA's `join` command does, and run `done` with its entry. The
    /// host's entry is created if it is missing. The principal is added if the entry lacks one.
    ///
    /// A new principal has no keys until [`new_keys`](Self::new_keys) makes them. An existing entry keeps its
    /// keys until then.
    pub fn join(&self, lp: &mut Loop, fqdn: &str, done: impl FnOnce(&mut Loop, Result<Host>) + 'static) {
        let done: Callback<Host> = Box::new(done);
        let fqdn = match names::host(fqdn) {
            Ok(fqdn) => fqdn,
            Err(error) => return later(lp, done, Err(error)),
        };
        let ipa = self.clone();
        let host_fqdn = fqdn.clone();
        self.host(
            lp,
            &host_fqdn,
            then(done, move |lp, host: Option<Host>, done| match host {
                Some(host) if host.principal.is_some() => done(lp, Ok(host)),
                Some(host) => {
                    let joiner = ipa.clone();
                    let dn = host.dn.clone();
                    ipa.entry(
                        lp,
                        &dn,
                        &["objectClass"],
                        then(done, move |lp, entry: Option<Entry>, done| {
                            let classes = entry
                                .and_then(|entry| entry.get("objectClass").cloned())
                                .map(|attribute| attribute.values)
                                .unwrap_or_default();
                            let changes = joiner.domain.principal_changes(&fqdn, &classes);
                            let reread = joiner.clone();
                            joiner.ldap.modify(
                                lp,
                                &host.dn,
                                &changes,
                                ldap_then(done, move |lp, (), done| reread.joined(lp, &fqdn, done)),
                            );
                        }),
                    );
                }
                None => {
                    let dn = ipa.domain.host_dn(&fqdn);
                    let entry = ipa.domain.host_entry(&fqdn);
                    let reread = ipa.clone();
                    ipa.ldap.add(
                        lp,
                        &dn,
                        &entry,
                        ldap_then(done, move |lp, (), done| reread.joined(lp, &fqdn, done)),
                    );
                }
            }),
        );
    }

    fn joined(&self, lp: &mut Loop, fqdn: &str, done: Callback<Host>) {
        let fqdn = fqdn.to_owned();
        self.host(
            lp,
            &fqdn.clone(),
            then(done, move |lp, host: Option<Host>, done| {
                done(
                    lp,
                    host.ok_or_else(|| Error::NotFound(format!("the host {fqdn}, once joined"))),
                );
            }),
        );
    }

    /// Remove the keys of the host `fqdn` and of each of its services, as IPA's `host_disable` does when a
    /// host leaves the domain, and run `done` once they are gone. The entries stay. Certificates are left to
    /// the CA.
    ///
    /// One of the domain's IPA servers is [`Error::IpaServer`], as with `host_disable`, since the domain runs
    /// on its keys. A server is known by its entry under `cn=masters,cn=ipa,cn=etc`.
    pub fn disable_host(
        &self,
        lp: &mut Loop,
        fqdn: &str,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let done: Callback<()> = Box::new(done);
        let fqdn = match names::host(fqdn) {
            Ok(fqdn) => fqdn,
            Err(error) => return later(lp, done, Err(error)),
        };
        let ipa = self.clone();
        let server = self.domain.server_dn(&fqdn);
        self.entry(
            lp,
            &server,
            &["objectClass"],
            then(done, move |lp, server: Option<Entry>, done| {
                if server.is_some() {
                    return done(lp, Err(Error::IpaServer(fqdn)));
                }
                let disabler = ipa.clone();
                ipa.host(
                    lp,
                    &fqdn.clone(),
                    then(done, move |lp, host: Option<Host>, done| {
                        let Some(host) = host else {
                            return done(lp, Err(Error::NotFound(format!("the host {fqdn}"))));
                        };
                        let (services, filter) = disabler.domain.services_of(&fqdn);
                        let query = Query {
                            attributes: &[schema::KRB_CANONICAL_NAME.name()],
                            ..Query::new(&services, Scope::Subtree, &filter)
                        };
                        let remover = disabler.clone();
                        disabler.ldap.search(
                            lp,
                            &query,
                            ldap_then(done, move |lp, found: truenas_ldap::client::Found, done| {
                                let mut dns: Vec<String> =
                                    found.entries.into_iter().map(|entry| entry.dn).collect();
                                dns.push(host.dn);
                                remover.remove_keys(lp, dns, done);
                            }),
                        );
                    }),
                );
            }),
        );
    }

    fn remove_keys(&self, lp: &mut Loop, mut dns: Vec<String>, done: Callback<()>) {
        if dns.is_empty() {
            return done(lp, Ok(()));
        }
        let dn = dns.remove(0);
        let ipa = self.clone();
        self.ldap.modify(
            lp,
            &dn,
            &key_removal(),
            ldap_then(done, move |lp, (), done| ipa.remove_keys(lp, dns, done)),
        );
    }

    /// Run `done` with the entry of the service `principal`, if it exists and the connection may see it. The
    /// realm may be left off.
    pub fn service(
        &self,
        lp: &mut Loop,
        principal: &str,
        done: impl FnOnce(&mut Loop, Result<Option<Service>>) + 'static,
    ) {
        let done: Callback<Option<Service>> = Box::new(done);
        let principal = match names::principal(principal, self.domain.realm()) {
            Ok(principal) => principal,
            Err(error) => return later(lp, done, Err(error)),
        };
        let dn = self.domain.service_dn(&principal);
        self.entry(lp, &dn, Service::ATTRIBUTES, move |lp, entry| {
            done(
                lp,
                entry.and_then(|entry| {
                    entry
                        .map(|entry| Service::from_entry(entry, &principal))
                        .transpose()
                }),
            );
        });
    }

    /// Add the service `kind` of the host `fqdn`, such as `nfs` for `nfs/<fqdn>@<realm>`, as IPA's
    /// `service_add` does, and run `done` with its entry. The host manages the service and must have an
    /// entry.
    pub fn add_service(
        &self,
        lp: &mut Loop,
        kind: &str,
        fqdn: &str,
        done: impl FnOnce(&mut Loop, Result<Service>) + 'static,
    ) {
        let done: Callback<Service> = Box::new(done);
        let checked = names::new_service(kind).and_then(|()| names::host(fqdn));
        let fqdn = match checked {
            Ok(fqdn) => fqdn,
            Err(error) => return later(lp, done, Err(error)),
        };
        let principal = self.domain.principal_of(kind, &fqdn);
        self.add_service_of(lp, &fqdn, principal, None, done);
    }

    /// Add the SMB service `cifs/<fqdn>@<realm>` of the host `fqdn` as IPA's `service_add_smb` does, and run
    /// `done` with its entry. The service is a POSIX account that the domain gives ids and a SID. Its second
    /// principal is the account `<netbios_name>$@<realm>`. The host must have an entry.
    ///
    /// SMB needs an RC4 key and the NT hash besides the other keys. Make the keys from a password with RC4
    /// among the enctypes and then call [`regenerate_nt_hash`](Self::regenerate_nt_hash).
    pub fn add_smb_service(
        &self,
        lp: &mut Loop,
        fqdn: &str,
        netbios_name: &str,
        done: impl FnOnce(&mut Loop, Result<Service>) + 'static,
    ) {
        let done: Callback<Service> = Box::new(done);
        let checked = names::host(fqdn).and_then(|fqdn| Ok((fqdn, names::netbios(netbios_name)?)));
        let (fqdn, netbios_name) = match checked {
            Ok(checked) => checked,
            Err(error) => return later(lp, done, Err(error)),
        };
        let principal = self.domain.principal_of("cifs", &fqdn);
        self.add_service_of(lp, &fqdn, principal, Some(netbios_name), done);
    }

    fn add_service_of(
        &self,
        lp: &mut Loop,
        fqdn: &str,
        principal: String,
        netbios_name: Option<String>,
        done: Callback<Service>,
    ) {
        let ipa = self.clone();
        let fqdn = fqdn.to_owned();
        self.host(
            lp,
            &fqdn.clone(),
            then(done, move |lp, host: Option<Host>, done| {
                let Some(host) = host else {
                    return done(lp, Err(Error::NotFound(format!("the host {fqdn}"))));
                };
                let dn = ipa.domain.service_dn(&principal);
                let entry = match &netbios_name {
                    Some(netbios_name) => ipa.domain.smb_service_entry(&fqdn, netbios_name, &host.dn),
                    None => ipa.domain.service_entry(&principal, &host.dn),
                };
                let reread = ipa.clone();
                ipa.ldap.add(
                    lp,
                    &dn,
                    &entry,
                    ldap_then(done, move |lp, (), done| {
                        let added = principal.clone();
                        reread.service(
                            lp,
                            &added,
                            then(done, move |lp, service: Option<Service>, done| {
                                let found = service.ok_or_else(|| {
                                    Error::NotFound(format!("the service {principal}, once added"))
                                });
                                done(lp, found);
                            }),
                        );
                    }),
                );
            }),
        );
    }

    /// Delete the entry of the service `principal`, and run `done` once it is gone. An entry the connection
    /// cannot see is [`Error::NotFound`], as with IPA's `service_del`. The entry is looked up first because
    /// the directory answers the deletion of a hidden entry with `LDAP_INSUFFICIENT_ACCESS`.
    pub fn delete_service(
        &self,
        lp: &mut Loop,
        principal: &str,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let ipa = self.clone();
        let named = principal.to_owned();
        self.service(
            lp,
            principal,
            then(Box::new(done), move |lp, service: Option<Service>, done| {
                let Some(service) = service else {
                    return done(lp, Err(Error::NotFound(format!("the service {named}"))));
                };
                ipa.ldap.delete(lp, &service.dn, move |lp, deleted| {
                    done(lp, deleted.map_err(Error::from))
                });
            }),
        );
    }

    /// Make the domain derive the NT hash of the SMB service `principal` from its RC4 key, as
    /// `ipa-client-samba` does after making the keys, and run `done` once it has.
    pub fn regenerate_nt_hash(
        &self,
        lp: &mut Loop,
        principal: &str,
        done: impl FnOnce(&mut Loop, Result<()>) + 'static,
    ) {
        let done: Callback<()> = Box::new(done);
        let principal = match names::principal(principal, self.domain.realm()) {
            Ok(principal) => principal,
            Err(error) => return later(lp, done, Err(error)),
        };
        let dn = self.domain.service_dn(&principal);
        self.ldap
            .modify(lp, &dn, &nt_hash_regeneration(), move |lp, changed| {
                done(lp, changed.map_err(Error::from));
            });
    }

    /// Make new keys for the host or service `principal` at the next key version, and run `done` with every
    /// key of the principal. The keys are random or derived from `password`. Empty `enctypes` lets the domain
    /// choose. The domain gives RC4 only to SMB services.
    ///
    /// The KDC forgets the principal's earlier keys, so every key table that holds them stops working.
    pub fn new_keys(
        &self,
        lp: &mut Loop,
        principal: &str,
        enctypes: &[EncType],
        password: Option<&str>,
        done: impl FnOnce(&mut Loop, Result<Keys>) + 'static,
    ) {
        let done: Callback<Keys> = Box::new(done);
        let principal = match names::principal(principal, self.domain.realm()) {
            Ok(principal) => principal,
            Err(error) => return later(lp, done, Err(error)),
        };
        let enctypes: Vec<i32> = enctypes.iter().map(|enctype| enctype.raw()).collect();
        let request = Request::NewKeys {
            principal: &principal,
            enctypes: &enctypes,
            password,
        };
        self.keys(lp, &principal, request, done);
    }

    /// Run `done` with the keys that `principal` has, if the domain lets the connection read them.
    pub fn current_keys(
        &self,
        lp: &mut Loop,
        principal: &str,
        done: impl FnOnce(&mut Loop, Result<Keys>) + 'static,
    ) {
        let done: Callback<Keys> = Box::new(done);
        let principal = match names::principal(principal, self.domain.realm()) {
            Ok(principal) => principal,
            Err(error) => return later(lp, done, Err(error)),
        };
        let request = Request::CurrentKeys {
            principal: &principal,
        };
        self.keys(lp, &principal, request, done);
    }

    /// Run `done` with the SMB domain from the trust configuration and the domain's own range of ids, or with
    /// `None` if `ipa-adtrust-install` has not run.
    pub fn smb_domain(
        &self,
        lp: &mut Loop,
        done: impl FnOnce(&mut Loop, Result<Option<SmbDomain>>) + 'static,
    ) {
        let (container, filter) = self.domain.trust_configuration();
        let query = Query {
            attributes: SmbDomain::ATTRIBUTES,
            ..Query::new(&container, Scope::OneLevel, filter)
        };
        let ipa = self.clone();
        self.ldap.search(lp, &query, move |lp, found| {
            let found = match found {
                Ok(found) => found,
                Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => return done(lp, Ok(None)),
                Err(err) => return done(lp, Err(err.into())),
            };
            let Some(domain) = found.entries.into_iter().next() else {
                return done(lp, Ok(None));
            };
            let dn = ipa.domain.id_range_dn();
            ipa.entry(lp, &dn.clone(), SmbDomain::RANGE_ATTRIBUTES, move |lp, range| {
                let smb = range.and_then(|range| {
                    let range = range.ok_or_else(|| Error::NotFound(format!("the range {dn}")))?;
                    SmbDomain::from_entries(&domain, &range).map(Some)
                });
                done(lp, smb);
            });
        });
    }

    fn keys(&self, lp: &mut Loop, principal: &str, request: Request<'_>, done: Callback<Keys>) {
        let principal = principal.to_owned();
        let mut value = request.encode();
        self.ldap
            .extended(lp, getkeytab::OID, Some(&value), move |lp, answer| {
                let keys = answer.map_err(Error::from).and_then(|mut answer: Extended| {
                    let keys = Keys::from_response(&principal, &answer);
                    for control in &mut answer.controls {
                        if let Some(value) = &mut control.value {
                            scrub_vec(value.to_mut());
                        }
                    }
                    keys
                });
                done(lp, keys);
            });
        scrub_vec(&mut value);
    }

    fn entry(
        &self,
        lp: &mut Loop,
        dn: &str,
        attributes: &[&str],
        done: impl FnOnce(&mut Loop, Result<Option<Entry>>) + 'static,
    ) {
        let query = Query {
            attributes,
            ..Query::new(dn, Scope::Base, ANY_ENTRY)
        };
        self.ldap.search(lp, &query, move |lp, found| {
            let entry = match found {
                Ok(mut found) => Ok(found.entries.pop()),
                Err(err) if err.code() == Some(ResultCode::NO_SUCH_OBJECT) => Ok(None),
                Err(err) => Err(err.into()),
            };
            done(lp, entry);
        });
    }
}

fn then<T: 'static, U: 'static>(
    done: Callback<U>,
    next: impl FnOnce(&mut Loop, T, Callback<U>) + 'static,
) -> impl FnOnce(&mut Loop, Result<T>) + 'static {
    move |lp, outcome| match outcome {
        Ok(value) => next(lp, value, done),
        Err(error) => done(lp, Err(error)),
    }
}

fn ldap_then<T: 'static, U: 'static>(
    done: Callback<U>,
    next: impl FnOnce(&mut Loop, T, Callback<U>) + 'static,
) -> impl FnOnce(&mut Loop, truenas_ldap::Result<T>) + 'static {
    move |lp, outcome| match outcome {
        Ok(value) => next(lp, value, done),
        Err(error) => done(lp, Err(error.into())),
    }
}

fn later<T: 'static>(lp: &mut Loop, done: Callback<T>, outcome: Result<T>) {
    lp.timer(Duration::ZERO, move |lp| done(lp, outcome));
}
