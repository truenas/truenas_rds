// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! Every setting of the configuration file for each kind of domain, its defaults, and the files it refuses.

use std::path::PathBuf;

use truenas_ds_cache::Error;
use truenas_ds_cache::config::{
    AdSchema, AttributeMap, Bind, Cache, Config, Credentials, IdRange, Idmap, Kind, LdapSchema, Secrets,
    Trusted,
};

fn refusal(text: &str) -> (Option<String>, Option<String>) {
    match Config::parse(text).unwrap_err() {
        Error::Config { section, option, .. } => (section, option),
        other => panic!("not a configuration error: {other}"),
    }
}

#[test]
fn every_option_of_every_kind() {
    let text = "[cache]\n\
                path = /var/db/system/directory_cache\n\
                verify = 5\n\
                resolve_cache = /var/lib/truenas_resolve\n\
                refresh = 600\n\
                presence = 7200\n\
                rebuild = 43200\n\
                \n\
                [domain AD.Example]\n\
                kind = ad\n\
                enumerate = yes\n\
                certificates = yes\n\
                timeout = 30\n\
                realm = AD.EXAMPLE\n\
                netbios_name = ad\n\
                servers = dc1.ad.example dc2.ad.example\n\
                site = Default-First-Site-Name\n\
                keytab = /etc/krb5.keytab\n\
                principal = TRUENAS$\n\
                default_domain = no\n\
                idmap = ad\n\
                range = 100000000-199999999\n\
                schema_mode = sfu\n\
                unix_primary_group = yes\n\
                unix_nss_info = true\n\
                homedir = /mnt/tank/homes/%D/%U\n\
                shell = /usr/bin/zsh\n\
                \n\
                [domain ipa.example]\n\
                kind = ipa\n\
                realm = IPA.EXAMPLE\n\
                servers = server1.ipa.example, server2.ipa.example\n\
                base = dc=ipa,dc=example\n\
                homedir = /mnt/tank/homes/%d/%u\n\
                shell = /bin/bash\n\
                unix_nss_info = yes\n\
                \n\
                [domain ldap.example]\n\
                kind = ldap\n\
                enumerate = no\n\
                certificates = yes\n\
                uris = ldaps://ldap1.example ldap://ldap2.example\n\
                base = dc=example,dc=com\n\
                user_base = ou=people,dc=example,dc=com\n\
                group_base = ou=groups,dc=example,dc=com\n\
                schema = rfc2307bis\n\
                user_object_class = inetOrgPerson\n\
                user_name = userid\n\
                user_uid = idNumber\n\
                user_gid = primaryNumber\n\
                user_gecos = displayName\n\
                user_home_directory = unixHome\n\
                user_shell = shell\n\
                group_object_class = groupOfNames\n\
                group_gid = 1.3.6.1.1.1.1.1\n\
                group_member = uniqueMember\n\
                bind = certificate\n\
                client_certificate = /etc/certificates/ldap.crt\n\
                client_key = /etc/certificates/ldap.key\n\
                start_tls = on\n\
                validate_certificates = no\n\
                min_id = 2000\n\
                homedir = /mnt/tank/people/%d/%u\n\
                shell = /bin/sh\n\
                unix_nss_info = on\n\
                \n";
    let config = Config::parse(text).unwrap();
    assert_eq!(
        config.cache,
        Cache {
            path: PathBuf::from("/var/db/system/directory_cache"),
            verify: 5,
            resolve_cache: Some(PathBuf::from("/var/lib/truenas_resolve")),
            refresh: 600,
            presence: 7200,
            rebuild: 43200,
        }
    );
    assert_eq!(config.domains.len(), 3);

    let ad = &config.domains[0];
    assert_eq!(ad.name, "ad.example");
    assert!(ad.enumerate);
    assert!(ad.certificates);
    assert_eq!(ad.timeout, 30);
    assert_eq!(config.domains[1].timeout, 60);
    assert_eq!(
        ad.credentials,
        Credentials {
            keytab: Some(PathBuf::from("/etc/krb5.keytab")),
            principal: Some("TRUENAS$".to_owned()),
        }
    );
    let Kind::Ad(settings) = &ad.kind else {
        panic!("{:?}", ad.kind)
    };
    assert_eq!(settings.realm, "AD.EXAMPLE");
    assert_eq!(settings.netbios_name, "AD");
    assert_eq!(settings.servers, ["dc1.ad.example", "dc2.ad.example"]);
    assert_eq!(settings.site.as_deref(), Some("Default-First-Site-Name"));
    assert_eq!(settings.base, "dc=ad,dc=example");
    assert!(!settings.default_domain);
    assert_eq!(
        settings.idmap,
        Idmap::Ad {
            range: IdRange {
                low: 100_000_000,
                high: 199_999_999
            },
            schema: AdSchema::Sfu,
            unix_primary_group: true,
            unix_nss_info: true,
        }
    );
    assert_eq!(settings.homedir, "/mnt/tank/homes/%D/%U");
    assert_eq!(settings.shell, "/usr/bin/zsh");

    let ipa = &config.domains[1];
    assert_eq!(ipa.credentials, Credentials::default());
    let Kind::Ipa(settings) = &ipa.kind else {
        panic!("{:?}", ipa.kind)
    };
    assert_eq!(settings.realm, "IPA.EXAMPLE");
    assert_eq!(settings.servers, ["server1.ipa.example", "server2.ipa.example"]);
    assert_eq!(settings.base, "dc=ipa,dc=example");
    assert_eq!(
        (
            settings.homedir.as_str(),
            settings.shell.as_str(),
            settings.unix_nss_info
        ),
        ("/mnt/tank/homes/%d/%u", "/bin/bash", true)
    );

    let ldap = &config.domains[2];
    assert!(!ldap.enumerate);
    assert!(ldap.certificates);
    let Kind::Ldap(settings) = &ldap.kind else {
        panic!("{:?}", ldap.kind)
    };
    assert_eq!(settings.uris, ["ldaps://ldap1.example", "ldap://ldap2.example"]);
    assert_eq!(settings.base, "dc=example,dc=com");
    assert_eq!(settings.user_base, "ou=people,dc=example,dc=com");
    assert_eq!(settings.group_base, "ou=groups,dc=example,dc=com");
    assert_eq!(settings.schema, LdapSchema::Rfc2307bis);
    assert_eq!(
        settings.map,
        AttributeMap {
            user_object_class: "inetOrgPerson".to_owned(),
            user_name: "userid".to_owned(),
            user_uid: "idNumber".to_owned(),
            user_gid: "primaryNumber".to_owned(),
            user_gecos: "displayName".to_owned(),
            user_home_directory: "unixHome".to_owned(),
            user_shell: "shell".to_owned(),
            group_object_class: "groupOfNames".to_owned(),
            group_gid: "1.3.6.1.1.1.1.1".to_owned(),
            group_member: "uniqueMember".to_owned(),
        }
    );
    assert_eq!(
        settings.bind,
        Bind::Certificate {
            certificate: PathBuf::from("/etc/certificates/ldap.crt"),
            key: PathBuf::from("/etc/certificates/ldap.key"),
        }
    );
    assert!(settings.start_tls);
    assert!(!settings.validate_certificates);
    assert_eq!(settings.min_id, 2000);
    assert_eq!(
        (
            settings.homedir.as_str(),
            settings.shell.as_str(),
            settings.unix_nss_info
        ),
        ("/mnt/tank/people/%d/%u", "/bin/sh", true)
    );
}

#[test]
fn the_defaults() {
    let text = "[cache]\npath = /c\n\
                [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 10000-19999\n\
                [domain ipa.example]\nkind = ipa\n\
                [domain ldap.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\n\
                [domain bis.example]\nkind = ldap\nuris = ldap://127.0.0.1:389\nschema = rfc2307bis\n\
                bind = simple\nbind_dn = cn=reader,dc=bis,dc=example\n";
    let config = Config::parse(text).unwrap();
    assert_eq!(config.cache.verify, 3);
    let Kind::Ad(ad) = &config.domains[0].kind else {
        panic!()
    };
    assert!(config.domains[0].enumerate);
    assert!(!config.domains[0].certificates);
    assert_eq!(config.domains[0].timeout, 60);
    assert_eq!(ad.realm, "AD.EXAMPLE");
    assert_eq!(ad.base, "dc=ad,dc=example");
    assert!(ad.servers.is_empty());
    assert_eq!(ad.site, None);
    assert!(!ad.default_domain);
    assert_eq!(
        ad.idmap,
        Idmap::Rid {
            range: IdRange {
                low: 10000,
                high: 19999
            }
        }
    );
    assert_eq!(ad.homedir, "/var/empty");
    assert_eq!(ad.shell, "/usr/sbin/nologin");
    let Kind::Ipa(ipa) = &config.domains[1].kind else {
        panic!()
    };
    assert_eq!(ipa.realm, "IPA.EXAMPLE");
    assert!(ipa.servers.is_empty());
    assert_eq!(ipa.base, "dc=ipa,dc=example");
    assert_eq!(
        (ipa.homedir.as_str(), ipa.shell.as_str(), ipa.unix_nss_info),
        ("/var/empty", "/usr/sbin/nologin", false)
    );
    let Kind::Ldap(ldap) = &config.domains[2].kind else {
        panic!()
    };
    assert_eq!(ldap.base, "dc=ldap,dc=example");
    assert_eq!(ldap.user_base, ldap.base);
    assert_eq!(ldap.group_base, ldap.base);
    assert_eq!(ldap.schema, LdapSchema::Rfc2307);
    assert_eq!(
        ldap.map,
        AttributeMap {
            user_object_class: "posixAccount".to_owned(),
            user_name: "uid".to_owned(),
            user_uid: "uidNumber".to_owned(),
            user_gid: "gidNumber".to_owned(),
            user_gecos: "gecos".to_owned(),
            user_home_directory: "homeDirectory".to_owned(),
            user_shell: "loginShell".to_owned(),
            group_object_class: "posixGroup".to_owned(),
            group_gid: "gidNumber".to_owned(),
            group_member: "memberUid".to_owned(),
        }
    );
    assert_eq!(ldap.bind, Bind::Anonymous);
    assert!(!ldap.start_tls);
    assert!(ldap.validate_certificates);
    assert_eq!(ldap.min_id, 1000);
    assert_eq!(
        (ldap.homedir.as_str(), ldap.shell.as_str(), ldap.unix_nss_info),
        ("/var/empty", "/usr/sbin/nologin", false)
    );
    let Kind::Ldap(bis) = &config.domains[3].kind else {
        panic!()
    };
    assert_eq!(bis.map.group_member, "member");
    assert_eq!(
        bis.bind,
        Bind::Simple {
            dn: "cn=reader,dc=bis,dc=example".to_owned()
        }
    );
}

#[test]
fn the_other_backends() {
    for (backend, expected) in [
        (
            "rfc2307",
            Idmap::Rfc2307 {
                range: IdRange { low: 5, high: 9 },
            },
        ),
        (
            "ldap",
            Idmap::Ldap {
                range: IdRange { low: 5, high: 9 },
            },
        ),
    ] {
        let text = format!(
            "[cache]\npath = /c\n[domain ad.example]\nkind = ad\nnetbios_name = AD\n\
             idmap = {backend}\nrange = 5-9\n"
        );
        let config = Config::parse(&text).unwrap();
        let Kind::Ad(ad) = &config.domains[0].kind else {
            panic!()
        };
        assert_eq!(ad.idmap, expected);
    }
}

#[test]
fn mistakes_are_refused() {
    let domain = "[cache]\npath = /c\n[domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\n";
    let at = |section: &str, option: Option<&str>| (Some(section.to_owned()), option.map(str::to_owned));
    let ad = "domain ad.example";
    let ldap = "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldap://x\n";
    let ipa = "[cache]\npath = /c\n[domain i.example]\nkind = ipa\n";
    for (text, expected) in [
        (
            "[domain ad.example]\nkind = ipa\n".to_owned(),
            (Some("cache".to_owned()), None),
        ),
        ("[cache]\n".to_owned(), at("cache", Some("path"))),
        (
            "[cache]\npath = /c\ninterval = 60\n".to_owned(),
            at("cache", Some("interval")),
        ),
        (
            "[cache]\npath = /c\nverify = -1\n".to_owned(),
            at("cache", Some("verify")),
        ),
        (
            "[cache]\npath = /c\nverify = many\n".to_owned(),
            at("cache", Some("verify")),
        ),
        (
            "[DEFAULT]\nkind = ad\n[cache]\npath = /c\n".to_owned(),
            at("DEFAULT", Some("kind")),
        ),
        (
            "[cache]\npath = /c\n[users]\n".to_owned(),
            (Some("users".to_owned()), None),
        ),
        (
            "[cache]\npath = /c\n[domain -ad.example]\nkind = ad\n".to_owned(),
            (Some("domain -ad.example".to_owned()), None),
        ),
        (
            "[cache]\npath = /c\n[domain ad..example]\nkind = ad\n".to_owned(),
            (Some("domain ad..example".to_owned()), None),
        ),
        (
            "[cache]\npath = /c\n[domain ad.example]\n".to_owned(),
            at(ad, Some("kind")),
        ),
        (
            "[cache]\npath = /c\n[domain ad.example]\nkind = nis\n".to_owned(),
            at(ad, Some("kind")),
        ),
        (domain.to_owned(), at(ad, Some("range"))),
        (format!("{domain}range = 0-9\n"), at(ad, Some("range"))),
        (format!("{domain}range = 9-5\n"), at(ad, Some("range"))),
        (format!("{domain}range = 5\n"), at(ad, Some("range"))),
        (format!("{domain}range = 5-4294967296\n"), at(ad, Some("range"))),
        (
            format!("{domain}range = 10000-19999\ntimeout = 0\n"),
            at(ad, Some("timeout")),
        ),
        (
            format!("{domain}range = 10000-19999\ntimeout = soon\n"),
            at(ad, Some("timeout")),
        ),
        (
            "[cache]\npath = /c\n[domain ad.example]\nkind = ad\nnetbios_name = AD\n\
             idmap = autorid\nrange = 5-9\n"
                .to_owned(),
            at(ad, Some("idmap")),
        ),
        (
            "[cache]\npath = /c\n[domain ad.example]\nkind = ad\nnetbios_name = AD\n\
             idmap = sss\nrange = 5-9\n"
                .to_owned(),
            at(ad, Some("idmap")),
        ),
        (
            format!("{domain}range = 5-9\nunix_nss_info = yes\n"),
            at(ad, Some("unix_nss_info")),
        ),
        (
            format!("{domain}range = 5-9\nschema_mode = posix\n"),
            at(ad, Some("schema_mode")),
        ),
        (
            format!("{domain}range = 5-9\nhomedir = /home/%G/%U\n"),
            at(ad, Some("homedir")),
        ),
        (
            format!("{domain}range = 5-9\nhomedir = /home/%%/%U\n"),
            at(ad, Some("homedir")),
        ),
        (
            format!("{domain}range = 5-9\nhomedir = /home/%D/%u\n"),
            at(ad, Some("homedir")),
        ),
        (
            format!("{domain}range = 5-9\nhomedir = /home\n"),
            at(ad, Some("homedir")),
        ),
        (
            format!("{domain}range = 5-9\nhomedir = homes/%D/%U\n"),
            at(ad, Some("homedir")),
        ),
        (
            format!("{domain}range = 5-9\nhomedir = /mnt/%U/%D/%U\n"),
            at(ad, Some("homedir")),
        ),
        (
            format!("{domain}range = 5-9\nseparator = +\n"),
            at(ad, Some("separator")),
        ),
        (
            format!("{domain}range = 5-9\nexpand_groups = 1\n"),
            at(ad, Some("expand_groups")),
        ),
        (
            format!("{domain}range = 5-9\nshell = bin/sh\n"),
            at(ad, Some("shell")),
        ),
        (
            format!("{domain}range = 5-9\nshell = /bin/%s\n"),
            at(ad, Some("shell")),
        ),
        (
            format!("{domain}range = 5-9\nshell = /bin/a shell\n"),
            at(ad, Some("shell")),
        ),
        (
            format!("{ipa}homedir = /home/%D/%U\n"),
            at("domain i.example", Some("homedir")),
        ),
        (
            format!("{ipa}homedir = /home/%u\n"),
            at("domain i.example", Some("homedir")),
        ),
        (
            format!("{ipa}homedir = /home/%d/%u/files\n"),
            at("domain i.example", Some("homedir")),
        ),
        (
            format!("{ipa}shell = sh\n"),
            at("domain i.example", Some("shell")),
        ),
        (
            format!("{ipa}unix_nss_info = perhaps\n"),
            at("domain i.example", Some("unix_nss_info")),
        ),
        (
            format!("{ldap}homedir = home/%d/%u\n"),
            at("domain l.example", Some("homedir")),
        ),
        (
            format!("{ldap}homedir = /home/%%d/%d/%u\n"),
            at("domain l.example", Some("homedir")),
        ),
        (
            format!("{ldap}shell = /bin/%u\n"),
            at("domain l.example", Some("shell")),
        ),
        (
            format!("{domain}range = 5-9\nbase = dc=ad,dc=example\n"),
            at(ad, Some("base")),
        ),
        (
            format!("{domain}range = 5-9\ndefault_domain = perhaps\n"),
            at(ad, Some("default_domain")),
        ),
        (
            format!("{domain}range = 5-9\nkeytab = /etc/krb5.keytab\n"),
            at(ad, Some("keytab")),
        ),
        (
            format!("{domain}range = 5-9\nusername = x\n"),
            at(ad, Some("username")),
        ),
        (
            "[cache]\npath = /c\n[domain ad.example]\nkind = ad\nidmap = rid\nrange = 5-9\n".to_owned(),
            at(ad, Some("netbios_name")),
        ),
        (
            "[cache]\npath = /c\n[domain ad.example]\nkind = ad\nnetbios_name = ABCDEFGHIJKLMNOP\n\
             idmap = rid\nrange = 5-9\n"
                .to_owned(),
            at(ad, Some("netbios_name")),
        ),
        (
            format!(
                "{domain}range = 5-9\n[domain other.example]\nkind = ad\nnetbios_name = OTHER\n\
                 idmap = rid\nrange = 9-20\n"
            ),
            at("domain other.example", Some("range")),
        ),
        (
            format!("{domain}range = 5-9\n[domain AD.EXAMPLE]\nkind = ipa\n"),
            (Some("domain AD.EXAMPLE".to_owned()), None),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nbind = certificate\n\
             client_certificate = /c.crt\nclient_key = /c.key\n"
                .to_owned(),
            at("domain l.example", Some("client_certificate")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = http://x\n".to_owned(),
            at("domain l.example", Some("uris")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldap://x\n\
             bind = simple\n"
                .to_owned(),
            at("domain l.example", Some("bind_dn")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldap://x\n\
             bind_dn = cn=x\n"
                .to_owned(),
            at("domain l.example", Some("bind_dn")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldap://x\nschema = nis\n".to_owned(),
            at("domain l.example", Some("schema")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldap://x\n\
             name_format = %1$s\n"
                .to_owned(),
            at("domain l.example", Some("name_format")),
        ),
        (
            "[cache]\npath = /c\n[domain i.example]\nkind = ipa\nfully_qualified = yes\n".to_owned(),
            at("domain i.example", Some("fully_qualified")),
        ),
        (
            format!("{ldap}bind = external\n"),
            at("domain l.example", Some("bind")),
        ),
        (
            format!("{ldap}bind = certificate\n"),
            at("domain l.example", Some("client_certificate")),
        ),
        (
            format!("{ldap}bind = certificate\nclient_certificate = /c.crt\nclient_key = /c.key\n"),
            at("domain l.example", Some("client_certificate")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldaps://x ldap://y\n\
             bind = certificate\nclient_certificate = /c.crt\nclient_key = /c.key\n"
                .to_owned(),
            at("domain l.example", Some("client_certificate")),
        ),
        (
            "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldapi:///\n".to_owned(),
            at("domain l.example", Some("uris")),
        ),
        (
            format!("{ldap}client_key = /c.key\n"),
            at("domain l.example", Some("client_key")),
        ),
        (
            format!("{ldap}user_object_class = posixAccount)(uid=*\n"),
            at("domain l.example", Some("user_object_class")),
        ),
        (
            format!("{ldap}group_member = 1.2..3\n"),
            at("domain l.example", Some("group_member")),
        ),
        (
            format!("{ldap}user_shell = -shell\n"),
            at("domain l.example", Some("user_shell")),
        ),
        (
            format!("{ldap}min_id = 0\n"),
            at("domain l.example", Some("min_id")),
        ),
        (
            format!("{ldap}max_id = 60000\n"),
            at("domain l.example", Some("max_id")),
        ),
        (
            format!("{ldap}ca_file = /etc/ssl/certs/ldap.pem\n"),
            at("domain l.example", Some("ca_file")),
        ),
        (
            format!("{ldap}sid_attribute = sambaSID\n"),
            at("domain l.example", Some("sid_attribute")),
        ),
        (
            format!("{ldap}user_filter = (objectClass=person)\n"),
            at("domain l.example", Some("user_filter")),
        ),
        (
            format!("{ldap}validate_certificates = sometimes\n"),
            at("domain l.example", Some("validate_certificates")),
        ),
    ] {
        assert_eq!(refusal(&text), expected, "{text}");
    }
}

/// `Domain::credentials`, which a generic LDAP domain takes only with a Kerberos bind.
#[test]
fn a_key_table_belongs_to_a_kerberos_bind() {
    let ldap = "[cache]\npath = /c\n[domain l.example]\nkind = ldap\nuris = ldap://x\n";
    let at = |option: &str| (Some("domain l.example".to_owned()), Some(option.to_owned()));
    assert_eq!(
        refusal(&format!("{ldap}keytab = /k\nprincipal = p\n")),
        at("keytab")
    );
    assert_eq!(
        refusal(&format!("{ldap}bind = simple\nbind_dn = cn=x\nprincipal = p\n")),
        at("principal")
    );
    let config = Config::parse(&format!("{ldap}bind = gssapi\nkeytab = /k\nprincipal = p\n")).unwrap();
    assert_eq!(
        config.domains[0].credentials,
        Credentials {
            keytab: Some(PathBuf::from("/k")),
            principal: Some("p".to_owned()),
        }
    );
}

#[test]
fn an_option_set_twice_is_refused() {
    let text = "[cache]\npath = /c\npath = /d\n";
    assert!(matches!(Config::parse(text), Err(Error::File(_))));
}

#[test]
fn secrets() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets");
    std::fs::write(&path, "[domain LDAP.example]\nbind_password = p%ss w0rd\n").unwrap();
    let secrets = Secrets::read(&path).unwrap();
    assert_eq!(secrets.password("ldap.example"), Some("p%ss w0rd"));
    assert_eq!(secrets.password("other.example"), None);
    assert!(!format!("{secrets:?}").contains("w0rd"));

    std::fs::write(
        &path,
        "[domain ldap.example]\nbind_password = x\nbind_dn = cn=x\n",
    )
    .unwrap();
    assert!(matches!(Secrets::read(&path), Err(Error::Config { .. })));
    std::fs::write(&path, "[cache]\npath = /c\n").unwrap();
    assert!(matches!(Secrets::read(&path), Err(Error::Config { .. })));
    let refused_at = |text: &str| {
        std::fs::write(&path, text).unwrap();
        match Secrets::read(&path) {
            Err(Error::Config { section, option, .. }) => (section, option),
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        refused_at("[DEFAULT]\nbind_password = x\n[domain ldap.example]\n"),
        (Some("DEFAULT".to_owned()), Some("bind_password".to_owned()))
    );
    assert_eq!(
        refused_at("[domain ldap.example]\nbind_password = x\n[domain LDAP.example]\nbind_password = y\n"),
        (Some("domain LDAP.example".to_owned()), None)
    );
}

#[test]
fn a_symbolic_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real.conf");
    std::fs::write(&real, "[cache]\npath = /c\n").unwrap();
    assert!(Config::read(&real).is_ok());
    let link = dir.path().join("link.conf");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(Config::read(&link), Err(Error::File(_))));
}

#[test]
fn no_cache_of_lookups_unless_one_is_named() {
    for text in ["[cache]\npath = /c\n", "[cache]\npath = /c\nresolve_cache =\n"] {
        assert_eq!(Config::parse(text).unwrap().cache.resolve_cache, None, "{text}");
    }
}

#[test]
fn the_intervals_of_a_refresh() {
    let cache = Config::parse("[cache]\npath = /c\n").unwrap().cache;
    assert_eq!(
        (cache.refresh, cache.presence, cache.rebuild),
        (300, 3600, 86_400)
    );
    let cache = Config::parse("[cache]\npath = /c\npresence = 0\nrebuild = 0\n")
        .unwrap()
        .cache;
    assert_eq!((cache.presence, cache.rebuild), (0, 0));
    assert!(matches!(
        Config::parse("[cache]\npath = /c\nrefresh = 0\n"),
        Err(Error::Config { .. })
    ));
}

#[test]
fn trusted_domains() {
    let text = "[cache]\npath = /c\n\
                [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 100-199\n\
                trusted_domains = yes\n\
                [trusted brook]\nidmap = rid\nrange = 200-299\n\
                [trusted DARVO]\nidmap = ad\nrange = 300-399\nschema_mode = sfu\nenumerate = no\n\
                homedir = /mnt/tank/darvo/%D/%U\nshell = /bin/sh\n";
    let config = Config::parse(text).unwrap();
    let Kind::Ad(ad) = &config.domains[0].kind else {
        panic!()
    };
    assert!(ad.trusted_domains);
    assert_eq!(
        config.trusted,
        [
            Trusted {
                netbios_name: "BROOK".to_owned(),
                enumerate: true,
                idmap: Idmap::Rid {
                    range: IdRange { low: 200, high: 299 },
                },
                homedir: None,
                shell: None,
            },
            Trusted {
                netbios_name: "DARVO".to_owned(),
                enumerate: false,
                idmap: Idmap::Ad {
                    range: IdRange { low: 300, high: 399 },
                    schema: AdSchema::Sfu,
                    unix_primary_group: false,
                    unix_nss_info: false,
                },
                homedir: Some("/mnt/tank/darvo/%D/%U".to_owned()),
                shell: Some("/bin/sh".to_owned()),
            },
        ]
    );
}

#[test]
fn trusted_domain_mistakes_are_refused() {
    let joined = "[cache]\npath = /c\n\
                  [domain ad.example]\nkind = ad\nnetbios_name = AD\nidmap = rid\nrange = 100-199\n";
    let with_trusts = format!("{joined}trusted_domains = yes\n");
    let at = |section: &str, option: Option<&str>| (Some(section.to_owned()), option.map(str::to_owned));
    for (text, expected) in [
        (
            format!("{joined}[trusted BROOK]\nidmap = rid\nrange = 200-299\n"),
            at("trusted BROOK", None),
        ),
        (
            format!(
                "{with_trusts}[domain b.example]\nkind = ad\nnetbios_name = B\nidmap = rid\nrange = 300-399\n\
                 trusted_domains = yes\n"
            ),
            at("domain b.example", Some("trusted_domains")),
        ),
        (
            format!("{with_trusts}[trusted ad]\nidmap = rid\nrange = 200-299\n"),
            at("trusted AD", None),
        ),
        (
            format!(
                "{with_trusts}[trusted BROOK]\nidmap = rid\nrange = 200-299\n[trusted brook]\nidmap = rid\n\
                 range = 300-399\n"
            ),
            at("trusted brook", None),
        ),
        (
            format!("{with_trusts}[trusted ABCDEFGHIJKLMNOP]\nidmap = rid\nrange = 200-299\n"),
            at("trusted ABCDEFGHIJKLMNOP", None),
        ),
        (
            format!("{with_trusts}[trusted BROOK]\nidmap = rid\nrange = 150-299\n"),
            at("trusted BROOK", Some("range")),
        ),
        (
            format!("{with_trusts}[trusted BROOK]\nidmap = rid\nrange = 200-299\nschema_mode = sfu\n"),
            at("trusted BROOK", Some("schema_mode")),
        ),
        (
            format!("{with_trusts}[trusted BROOK]\nidmap = rid\nrange = 200-299\nhomedir = /home/%d/%u\n"),
            at("trusted BROOK", Some("homedir")),
        ),
        (
            format!("{with_trusts}[trusted BROOK]\nidmap = rid\nrange = 200-299\nshell = sh\n"),
            at("trusted BROOK", Some("shell")),
        ),
    ] {
        assert_eq!(refusal(&text), expected, "{text}");
    }
}

/// RFC 2782: a generic LDAP domain that names no servers finds them through DNS over `ldap://`, so a client
/// certificate then needs StartTLS.
#[test]
fn a_generic_domain_that_names_no_servers() {
    let text = "[cache]\npath = /c\n[domain l.example]\nkind = ldap\n";
    let config = Config::parse(text).unwrap();
    let Kind::Ldap(settings) = &config.domains[0].kind else {
        panic!("not a generic domain");
    };
    assert!(settings.uris.is_empty());
    let tls = format!(
        "{text}bind = certificate\nclient_certificate = /c.crt\nclient_key = /c.key\nstart_tls = yes\n"
    );
    let config = Config::parse(&tls).unwrap();
    let Kind::Ldap(settings) = &config.domains[0].kind else {
        panic!("not a generic domain");
    };
    assert!(settings.uris.is_empty() && settings.start_tls);
}
