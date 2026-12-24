// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashMap;
use std::time::{Duration, Instant};

use truenas_krb5::{Ccache, ErrCode};

use crate::config::{Config, Domain, Kind};
use crate::error::{Error, Result};
use crate::model::User;
use crate::read::kinit;

/// Whether the KDC issues tickets in a user's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirmed {
    /// The KDC issued one.
    Usable,
    /// The KDC refused, for the account.
    Refused,
}

/// The KDC's answers about the users of a configuration's Active Directory and FreeIPA domains.
#[derive(Debug)]
pub struct Confirm {
    domains: Vec<Domain>,
    others: Vec<String>,
    lifetime: Duration,
    answers: HashMap<(String, String), (Instant, Confirmed)>,
}

impl Confirm {
    /// A check of the users of `config`'s Active Directory and FreeIPA domains, and of the domains that its
    /// Active Directory domains trust, which keeps each answer for `config`'s `refresh` seconds.
    pub fn new(config: &Config) -> Confirm {
        Confirm {
            domains: config
                .domains
                .iter()
                .filter(|domain| !matches!(domain.kind, Kind::Ldap(_)))
                .cloned()
                .collect(),
            others: config
                .domains
                .iter()
                .filter(|domain| matches!(domain.kind, Kind::Ldap(_)))
                .map(|domain| domain.name.clone())
                .collect(),
            lifetime: Duration::from_secs(u64::from(config.cache.refresh)),
            answers: HashMap::new(),
        }
    }

    /// Whether the KDC of `user`'s domain issues tickets in the user's name, from the answer kept or by
    /// asking it. The KDC is asked about [`User::principal`] where the user has one, and otherwise about the
    /// account name at the domain's realm. This blocks while the KDC is asked. A user of a domain that is
    /// neither one of the configuration's Active Directory or FreeIPA domains nor trusted by one of its
    /// Active Directory domains is [`Error::Unsupported`].
    pub fn check(&mut self, user: &User) -> Result<Confirmed> {
        let key = (user.domain.clone(), user.name.clone());
        if let Some((at, answer)) = self.answers.get(&key)
            && at.elapsed() < self.lifetime
        {
            return Ok(*answer);
        }
        let (domain, realm) = self.realm_of(&user.domain)?;
        let principal = match &user.principal {
            Some(principal) => principal.clone(),
            None => {
                let account = user
                    .name
                    .rsplit_once('\\')
                    .map_or(user.name.as_str(), |(_, account)| account);
                format!("{account}@{realm}")
            }
        };
        let ticket = kinit(domain)?;
        let asked = match ticket.as_ref().and_then(|ticket| ticket.cache()) {
            Some(cache) => cache.s4u2self(&principal),
            None => Ccache::system_default()?.s4u2self(&principal),
        };
        let answer = match asked {
            Ok(_) => Confirmed::Usable,
            Err(error) if refused(error.kind()) => Confirmed::Refused,
            Err(error) => return Err(Error::Kerberos(error)),
        };
        self.answers.retain(|_, (at, _)| at.elapsed() < self.lifetime);
        self.answers.insert(key, (Instant::now(), answer));
        Ok(answer)
    }

    fn realm_of(&self, name: &str) -> Result<(&Domain, String)> {
        if let Some(domain) = self.domains.iter().find(|domain| domain.name == name) {
            let realm = match &domain.kind {
                Kind::Ad(ad) => &ad.realm,
                Kind::Ipa(ipa) => &ipa.realm,
                Kind::Ldap(_) => unreachable!("no LDAP domain is kept"),
            };
            return Ok((domain, realm.clone()));
        }
        if self.others.iter().any(|other| other == name) {
            return Err(Error::Unsupported(format!(
                "a user of {name}, which is no AD or FreeIPA domain"
            )));
        }
        let joined = self
            .domains
            .iter()
            .find(|domain| matches!(&domain.kind, Kind::Ad(ad) if ad.trusted_domains))
            .ok_or_else(|| Error::Unsupported(format!("a user of {name}, which is no AD domain here")))?;
        Ok((joined, name.to_ascii_uppercase()))
    }
}

fn refused(code: Option<ErrCode>) -> bool {
    matches!(
        code,
        Some(
            ErrCode::KRB5KDC_ERR_CLIENT_REVOKED
                | ErrCode::KRB5KDC_ERR_POLICY
                | ErrCode::KRB5KDC_ERR_NAME_EXP
                | ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn which_answers_refuse_the_account() {
        for code in [
            ErrCode::KRB5KDC_ERR_CLIENT_REVOKED,
            ErrCode::KRB5KDC_ERR_POLICY,
            ErrCode::KRB5KDC_ERR_NAME_EXP,
            ErrCode::KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN,
        ] {
            assert!(refused(Some(code)), "{code:?}");
        }
        for code in [
            ErrCode::KRB5_KDC_UNREACH,
            ErrCode::KRB5KDC_ERR_S_PRINCIPAL_UNKNOWN,
            ErrCode::KRB5KDC_ERR_KEY_EXP,
        ] {
            assert!(!refused(Some(code)), "{code:?}");
        }
        assert!(!refused(None));
    }

    #[test]
    fn which_realm_a_user_is_asked_about_in() {
        let config = Config::parse(
            "[cache]\npath = /c\n\
             [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 100-199\n\
             trusted_domains = yes\n\
             [domain ipa.example]\nkind = ipa\nrealm = IPA.TEST\n\
             [domain ldap.example]\nkind = ldap\nuris = ldap://ldap.example\nbase = dc=ldap,dc=example\n",
        )
        .unwrap();
        let confirm = Confirm::new(&config);
        let (domain, realm) = confirm.realm_of("ad.example").unwrap();
        assert_eq!(
            (domain.name.as_str(), realm.as_str()),
            ("ad.example", "AD.EXAMPLE")
        );
        let (domain, realm) = confirm.realm_of("brook.example").unwrap();
        assert_eq!(
            (domain.name.as_str(), realm.as_str()),
            ("ad.example", "BROOK.EXAMPLE")
        );
        let (domain, realm) = confirm.realm_of("ipa.example").unwrap();
        assert_eq!(
            (domain.name.as_str(), realm.as_str()),
            ("ipa.example", "IPA.TEST")
        );
        let alone = Config::parse(
            "[cache]\npath = /c\n\
             [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 100-199\n",
        )
        .unwrap();
        assert!(matches!(
            Confirm::new(&alone).realm_of("brook.example"),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            Confirm::new(&config).realm_of("ldap.example"),
            Err(Error::Unsupported(_))
        ));
    }
}
