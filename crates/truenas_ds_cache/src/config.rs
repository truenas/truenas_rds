// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! The configuration: where the store lives, and one section for each domain.
//!
//! The file is INI as Python's `configparser` writes it. It is read without interpolation, because the
//! templates of winbindd and sssd use `%` themselves. `[cache]` holds the cache's own settings,
//! `[domain NAME]` holds the settings of the domain whose DNS name is `NAME`, and `[trusted NETBIOS]` holds
//! those of a domain that the joined Active Directory domain trusts, whose NetBIOS name is `NETBIOS`. An
//! option that the cache does not know is an error, so a misspelt option cannot pass for its default. The
//! file sets no defaults. A simple bind's password is kept in a separate file that [`Secrets`] reads.
//!
//! The options are the settings that the host gives winbindd and sssd, and no others. A setting that no
//! option gives has the daemon's default, apart from a user's home and shell. Those are the domain's
//! `homedir` and `shell`, `/var/empty` and `/usr/sbin/nologin` unless set, so that a directory's user has no
//! home and no shell on the host unless the file gives one. `unix_nss_info` has a user take the directory's
//! own where the directory holds them.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use truenas_ros::configfile::ConfigFile;
use truenas_ros::errno::Errno;
use truenas_ros::secrets::{SecretMem, scrub_vec};

use crate::error::{Error, Result};
use truenas_rds_common::sid::Sid;

const CACHE: &str = "cache";
const DOMAIN: &str = "domain ";
const TRUSTED: &str = "trusted ";
const DEFAULT: &str = "DEFAULT";

/// The cache's settings and its domains, in the order of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The cache's own settings.
    pub cache: Cache,
    /// The domains of the `[domain NAME]` sections, in the order of the file.
    pub domains: Vec<Domain>,
    /// The domains that the joined Active Directory domain trusts, which the file names by their NetBIOS
    /// names. A build learns their DNS names from the joined domain's trusts.
    pub trusted: Vec<Trusted>,
}

/// A domain that the joined Active Directory domain trusts, from its `[trusted NETBIOS]` section, with the
/// idmap that winbindd takes for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trusted {
    /// The domain's NetBIOS name, in upper case.
    pub netbios_name: String,
    /// Whether a build reads the whole domain.
    pub enumerate: bool,
    /// The idmap backend and its range, from `idmap` and `range`.
    pub idmap: Idmap,
    /// The home of the domain's users, from `homedir`, the joined domain's unless set.
    pub homedir: Option<String>,
    /// The shell of the domain's users, from `shell`, the joined domain's unless set.
    pub shell: Option<String>,
}

/// The cache's own settings, from `[cache]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cache {
    /// The directory of the LMDB environment that holds the cache.
    pub path: PathBuf,
    /// How many users of each domain a build checks against the domain's daemon before it is kept.
    pub verify: u32,
    /// The directory of the cache of lookups that a build shares with the host's other processes, which keeps
    /// the addresses of hosts and the domain controllers that were found and used. Without it, nothing that a
    /// build looks up is kept.
    pub resolve_cache: Option<PathBuf>,
    /// How many seconds apart the cache's owner calls [`refresh`](crate::refresh), 300 unless set. It is at
    /// least 1.
    pub refresh: u32,
    /// How many seconds apart a refresh checks a domain for entries that the directory no longer holds, 3600
    /// unless set. A refresh checks at every call where it is 0.
    pub presence: u32,
    /// How many seconds apart a refresh reads a domain whole, 86400 unless set. A refresh reads it whole at
    /// every call where it is 0.
    pub rebuild: u32,
}

/// One domain, from its `[domain NAME]` section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    /// The domain's DNS name, in lower case.
    pub name: String,
    /// Whether a build reads the whole domain. A domain that the bind's credentials cannot read must set
    /// `enumerate = no`.
    pub enumerate: bool,
    /// Whether a build reads the users' certificates and the CAs that the directory trusts for logon, so that
    /// a client certificate maps to its user, and in FreeIPA the certificate mapping rules and what they
    /// compare. Off unless set.
    pub certificates: bool,
    /// The key table and principal to bind with, which a generic LDAP domain takes only with `bind = gssapi`.
    /// Without them a bind uses the credential cache the process already has.
    pub credentials: Credentials,
    /// How many seconds an LDAP operation of the domain's reads may take before its connection is taken as
    /// lost, 60 unless set and at least 1.
    pub timeout: u32,
    /// What kind of directory the domain is, with the settings of that kind.
    pub kind: Kind,
}

/// The key table and principal that a Kerberos bind gets its ticket from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credentials {
    /// The key table, from `keytab`.
    pub keytab: Option<PathBuf>,
    /// The principal, from `principal`.
    pub principal: Option<String>,
}

/// The kind of directory, from `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Active Directory, whose accounts winbindd serves.
    Ad(Ad),
    /// FreeIPA, whose accounts sssd serves.
    Ipa(Ipa),
    /// A generic LDAP directory, whose accounts sssd serves.
    Ldap(Box<Ldap>),
}

/// The settings of an Active Directory domain, mirroring winbindd's for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ad {
    /// The Kerberos realm, from `realm`, the domain's name in upper case unless set.
    pub realm: String,
    /// The domain's NetBIOS name, from `netbios_name`.
    pub netbios_name: String,
    /// The DCs to ask, from `servers`. Empty, DCs are found through DNS.
    pub servers: Vec<String>,
    /// The site whose DCs are tried first, from `site`.
    pub site: Option<String>,
    /// The domain's naming context, the `dc=` components of its name.
    pub base: String,
    /// `winbind use default domain`, from `default_domain`.
    pub default_domain: bool,
    /// `allow trusted domains`, from `trusted_domains`, which marks the domain as the joined one whose trusts
    /// the `[trusted NETBIOS]` sections name.
    pub trusted_domains: bool,
    /// The idmap backend and its range, from `idmap` and `range`.
    pub idmap: Idmap,
    /// `template homedir`, from `homedir`. It is `/var/empty`, the default, or a share's path followed by
    /// `/%D/%U`, and any other is refused.
    pub homedir: String,
    /// `template shell`, from `shell`, `/usr/sbin/nologin` unless set. It is an absolute path of visible
    /// characters without `%`.
    pub shell: String,
    /// The SID that the domain's naming context must have, which a trusted domain takes from the joined
    /// domain's record of its trust. A domain that the file configures has none.
    pub sid: Option<Sid>,
    /// The domains whose accounts the SIDs of an entry's `sIDHistory` may name, for a domain that the joined
    /// domain reaches through a trust from outside its forest. They are the trusted domain, or the domains
    /// whose SIDs a forest trust routes, since [MS-PAC] 4.1.2.2 lets no other SID cross the trust. A domain
    /// that the file configures and a domain of the joined forest have none, and their entries' histories may
    /// name an account of any domain.
    pub history_from: Option<Vec<Sid>>,
}

/// An AD domain's idmap backend, as `idmap config DOMAIN : backend`, with its range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Idmap {
    /// `idmap_rid`: the range's first id plus the RID.
    Rid {
        /// The ids that the backend gives, from `range`. An entry whose id would fall outside it has none.
        range: IdRange,
    },
    /// `idmap_ad`: the ids that the directory holds.
    Ad {
        /// The ids that the backend gives, from `range`. An entry whose id falls outside it has none.
        range: IdRange,
        /// The attributes the ids are read from, from `schema_mode`.
        schema: AdSchema,
        /// Whether a user's primary group is its own `gidNumber`, from `unix_primary_group`.
        unix_primary_group: bool,
        /// Whether a user's home and shell come from the directory where it sets them, from `unix_nss_info`.
        unix_nss_info: bool,
    },
    /// `idmap_rfc2307`.
    Rfc2307 {
        /// The ids that the backend gives, from `range`.
        range: IdRange,
    },
    /// `idmap_ldap`.
    Ldap {
        /// The ids that the backend gives, from `range`.
        range: IdRange,
    },
}

impl Idmap {
    /// The backend's range.
    pub fn range(&self) -> IdRange {
        match self {
            Idmap::Rid { range }
            | Idmap::Ad { range, .. }
            | Idmap::Rfc2307 { range }
            | Idmap::Ldap { range } => *range,
        }
    }
}

/// The schema whose attributes `idmap_ad` reads, as its `schema_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdSchema {
    /// RFC 2307's.
    Rfc2307,
    /// Those of Services for UNIX 3.0.
    Sfu,
    /// Those of Services for UNIX 2.0.
    Sfu20,
}

/// A range of ids, both ends included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdRange {
    /// The first id.
    pub low: u32,
    /// The last id.
    pub high: u32,
}

impl IdRange {
    /// Whether `id` is in the range.
    pub fn contains(&self, id: u32) -> bool {
        (self.low..=self.high).contains(&id)
    }
}

/// The settings of a FreeIPA domain, mirroring sssd's IPA provider for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipa {
    /// The Kerberos realm, from `realm`, the domain's name in upper case unless set.
    pub realm: String,
    /// The servers to ask, from `servers`. Empty, they are the targets that DNS gives `_ldap._tcp.<domain>`,
    /// and the one that the domain's mark was taken from is tried first among the targets of its priority.
    pub servers: Vec<String>,
    /// The domain's base, from `base`, the domain's `dc=` components unless set.
    pub base: String,
    /// The home of every user, from `homedir`. It is `/var/empty`, the default, or a share's path followed
    /// by `/%d/%u`, and any other is refused.
    pub homedir: String,
    /// The shell of every user, from `shell`, `/usr/sbin/nologin` unless set. It is an absolute path of
    /// visible characters without `%`.
    pub shell: String,
    /// Whether a user's home and shell come from the directory where it sets them, from `unix_nss_info`.
    pub unix_nss_info: bool,
}

/// The settings of a generic LDAP domain, mirroring sssd's LDAP provider for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ldap {
    /// The servers, as LDAP URIs, from `uris`. Empty, the servers are the hosts that DNS gives
    /// `_ldap._tcp.<domain>` (RFC 2782) that are the domain or are in it, each at the port of its record over
    /// `ldap://`, since an answer of DNS is not authenticated. The host that the domain's mark was taken from
    /// is tried first among the hosts of its priority.
    pub uris: Vec<String>,
    /// The search base, from `base`, the domain's `dc=` components unless set.
    pub base: String,
    /// Where users are searched for, from `user_base`, the base unless set.
    pub user_base: String,
    /// Where groups are searched for, from `group_base`, the base unless set.
    pub group_base: String,
    /// How groups name their members, from `schema`.
    pub schema: LdapSchema,
    /// The object classes and attributes of users and groups.
    pub map: AttributeMap,
    /// How the cache binds, from `bind` and the options of that bind.
    pub bind: Bind,
    /// Whether `ldap://` connections start TLS, from `start_tls`.
    pub start_tls: bool,
    /// Whether a server's certificate is checked against the system's authorities, from
    /// `validate_certificates`, yes unless set.
    pub validate_certificates: bool,
    /// The lowest uid or gid sssd serves, from `min_id`, 1000 unless set.
    pub min_id: u32,
    /// The home of every user, from `homedir`. It is `/var/empty`, the default, or a share's path followed
    /// by `/%d/%u`, and any other is refused.
    pub homedir: String,
    /// The shell of every user, from `shell`, `/usr/sbin/nologin` unless set. It is an absolute path of
    /// visible characters without `%`.
    pub shell: String,
    /// Whether a user's home and shell come from the directory where it sets them, from `unix_nss_info`.
    pub unix_nss_info: bool,
}

/// The object classes and attributes of a generic LDAP domain's users and groups, each from the option of
/// its own name, sssd's defaults unless set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeMap {
    /// The object class of users, `posixAccount`.
    pub user_object_class: String,
    /// A user's name, `uid`.
    pub user_name: String,
    /// A user's uid, `uidNumber`.
    pub user_uid: String,
    /// A user's primary gid, `gidNumber`.
    pub user_gid: String,
    /// A user's GECOS, `gecos`. A user without it has its `cn`.
    pub user_gecos: String,
    /// A user's home directory, `homeDirectory`.
    pub user_home_directory: String,
    /// A user's shell, `loginShell`.
    pub user_shell: String,
    /// The object class of groups, `posixGroup`.
    pub group_object_class: String,
    /// A group's gid, `gidNumber`.
    pub group_gid: String,
    /// A group's members, `memberUid` under RFC 2307 and `member` under RFC 2307bis.
    pub group_member: String,
}

/// How a group names its members, as sssd's `ldap_schema`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdapSchema {
    /// RFC 2307: `memberUid` holds user names.
    Rfc2307,
    /// RFC 2307bis: `member` holds the DNs of users and groups.
    Rfc2307bis,
}

/// How the cache binds to a generic LDAP directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    /// No bind.
    Anonymous,
    /// A simple bind as the DN, with the password from the secrets file.
    Simple {
        /// The DN, from `bind_dn`.
        dn: String,
    },
    /// A SASL `EXTERNAL` bind as the client certificate that TLS presents.
    Certificate {
        /// The certificate, from `client_certificate`.
        certificate: PathBuf,
        /// Its private key, from `client_key`.
        key: PathBuf,
    },
    /// SASL `GSSAPI`.
    Gssapi,
}

impl Config {
    /// Read the configuration file at `path`. A symbolic link anywhere in the path is refused.
    pub fn read(path: &Path) -> Result<Config> {
        let mut file = ConfigFile::raw();
        file.read_path(path)?;
        Config::from_file(&file)
    }

    /// Parse a configuration from its text.
    pub fn parse(text: &str) -> Result<Config> {
        let mut file = ConfigFile::raw();
        file.read_str(text)?;
        Config::from_file(&file)
    }

    fn from_file(file: &ConfigFile) -> Result<Config> {
        no_defaults(file)?;
        let mut cache = None;
        let mut domains: Vec<Domain> = Vec::new();
        let mut trusted: Vec<Trusted> = Vec::new();
        for name in file.sections() {
            let section = Section::new(file, name);
            if name == CACHE {
                let refresh = section.number("refresh", 300)?;
                if refresh == 0 {
                    return Err(section.error("refresh", "a refresh is at least one second apart"));
                }
                cache = Some(Cache {
                    path: PathBuf::from(section.required("path")?),
                    verify: section.number("verify", 3)?,
                    resolve_cache: section.text("resolve_cache")?.map(PathBuf::from),
                    refresh,
                    presence: section.number("presence", 3600)?,
                    rebuild: section.number("rebuild", 86_400)?,
                });
            } else if let Some(domain) = name.strip_prefix(DOMAIN) {
                let domain = domain_name(name, domain)?;
                if domains.iter().any(|known| known.name == domain) {
                    return Err(Error::config(Some(name), None, "the domain is configured twice"));
                }
                domains.push(parse_domain(&section, domain)?);
            } else if let Some(netbios_name) = name.strip_prefix(TRUSTED) {
                if !netbios(netbios_name) {
                    return Err(Error::config(
                        Some(name),
                        None,
                        "a NetBIOS name is 1 to 15 letters, digits, `-`, `_` and `.`",
                    ));
                }
                if trusted
                    .iter()
                    .any(|known| known.netbios_name.eq_ignore_ascii_case(netbios_name))
                {
                    return Err(Error::config(
                        Some(name),
                        None,
                        "the trusted domain is configured twice",
                    ));
                }
                trusted.push(Trusted {
                    netbios_name: netbios_name.to_ascii_uppercase(),
                    enumerate: section.flag("enumerate", true)?,
                    idmap: parse_idmap(&section)?,
                    homedir: parse_homedir(&section, AD_HOMES)?,
                    shell: parse_shell(&section)?,
                });
            } else {
                return Err(Error::config(
                    Some(name),
                    None,
                    "a section is [cache], [domain NAME] or [trusted NETBIOS]",
                ));
            }
            section.finish()?;
        }
        let cache = cache.ok_or_else(|| Error::config(Some(CACHE), None, "the section is missing"))?;
        check_trusts(&domains, &trusted)?;
        check_ranges(&domains, &trusted)?;
        Ok(Config {
            cache,
            domains,
            trusted,
        })
    }
}

fn parse_domain(section: &Section<'_>, name: String) -> Result<Domain> {
    let kind = section.required("kind")?;
    let kind = match kind.as_str() {
        "ad" => Kind::Ad(parse_ad(section, &name)?),
        "ipa" => Kind::Ipa(parse_ipa(section, &name)?),
        "ldap" => Kind::Ldap(Box::new(parse_ldap(section, &name)?)),
        _ => return Err(section.error("kind", "the kind is ad, ipa or ldap")),
    };
    if let Kind::Ldap(ldap) = &kind
        && ldap.bind != Bind::Gssapi
    {
        for option in ["keytab", "principal"] {
            if section.has(option) {
                return Err(section.error(option, "the option belongs to bind = gssapi"));
            }
        }
    }
    let credentials = Credentials {
        keytab: section.text("keytab")?.map(PathBuf::from),
        principal: section.text("principal")?,
    };
    if credentials.keytab.is_some() != credentials.principal.is_some() {
        return Err(section.error("keytab", "a key table and a principal go together"));
    }
    let timeout = section.number("timeout", 60)?;
    if timeout == 0 {
        return Err(section.error("timeout", "a timeout is at least one second"));
    }
    Ok(Domain {
        name,
        enumerate: section.flag("enumerate", true)?,
        certificates: section.flag("certificates", false)?,
        credentials,
        timeout,
        kind,
    })
}

fn netbios(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn parse_ad(section: &Section<'_>, name: &str) -> Result<Ad> {
    let netbios_name = section.required("netbios_name")?;
    if !netbios(&netbios_name) {
        return Err(section.error(
            "netbios_name",
            "a NetBIOS name is 1 to 15 letters, digits, `-`, `_` and `.`",
        ));
    }
    let idmap = parse_idmap(section)?;
    let homedir = parse_homedir(section, AD_HOMES)?.unwrap_or_else(|| NO_HOME.to_owned());
    let shell = parse_shell(section)?.unwrap_or_else(|| NO_SHELL.to_owned());
    Ok(Ad {
        realm: section
            .text("realm")?
            .unwrap_or_else(|| name.to_ascii_uppercase()),
        netbios_name: netbios_name.to_ascii_uppercase(),
        servers: section.list("servers")?,
        site: section.text("site")?,
        base: naming_context(name),
        default_domain: section.flag("default_domain", false)?,
        trusted_domains: section.flag("trusted_domains", false)?,
        idmap,
        homedir,
        shell,
        sid: None,
        history_from: None,
    })
}

const NO_HOME: &str = "/var/empty";
const NO_SHELL: &str = "/usr/sbin/nologin";
const AD_HOMES: (&str, &str) = (
    "/%D/%U",
    "the home is /var/empty or a share's path followed by /%D/%U",
);
const SSS_HOMES: (&str, &str) = (
    "/%d/%u",
    "the home is /var/empty or a share's path followed by /%d/%u",
);

fn parse_homedir(section: &Section<'_>, (letters, reason): (&str, &'static str)) -> Result<Option<String>> {
    let Some(homedir) = section.text("homedir")? else {
        return Ok(None);
    };
    let share = homedir
        .strip_suffix(letters)
        .is_some_and(|path| path.starts_with('/') && !path.contains('%'));
    if homedir != NO_HOME && !share {
        return Err(section.error("homedir", reason));
    }
    Ok(Some(homedir))
}

fn parse_shell(section: &Section<'_>) -> Result<Option<String>> {
    let Some(shell) = section.text("shell")? else {
        return Ok(None);
    };
    if !shell.starts_with('/') || !shell.bytes().all(|b| b.is_ascii_graphic() && b != b'%') {
        return Err(section.error(
            "shell",
            "the shell is an absolute path of visible characters without %",
        ));
    }
    Ok(Some(shell))
}

fn parse_idmap(section: &Section<'_>) -> Result<Idmap> {
    let range = section.range()?;
    let idmap = match section.required("idmap")?.as_str() {
        "rid" => Idmap::Rid { range },
        "ad" => Idmap::Ad {
            range,
            schema: match section.text("schema_mode")?.as_deref() {
                None | Some("rfc2307") => AdSchema::Rfc2307,
                Some("sfu") => AdSchema::Sfu,
                Some("sfu20") => AdSchema::Sfu20,
                Some(_) => {
                    return Err(section.error("schema_mode", "the schema mode is rfc2307, sfu or sfu20"));
                }
            },
            unix_primary_group: section.flag("unix_primary_group", false)?,
            unix_nss_info: section.flag("unix_nss_info", false)?,
        },
        "rfc2307" => Idmap::Rfc2307 { range },
        "ldap" => Idmap::Ldap { range },
        _ => return Err(section.error("idmap", "the backend is rid, ad, rfc2307 or ldap")),
    };
    if !matches!(idmap, Idmap::Ad { .. }) {
        for option in ["schema_mode", "unix_primary_group", "unix_nss_info"] {
            if section.has(option) {
                return Err(section.error(option, "the option belongs to idmap = ad"));
            }
        }
    }
    Ok(idmap)
}

fn parse_ipa(section: &Section<'_>, name: &str) -> Result<Ipa> {
    Ok(Ipa {
        realm: section
            .text("realm")?
            .unwrap_or_else(|| name.to_ascii_uppercase()),
        servers: section.list("servers")?,
        base: section.text("base")?.unwrap_or_else(|| naming_context(name)),
        homedir: parse_homedir(section, SSS_HOMES)?.unwrap_or_else(|| NO_HOME.to_owned()),
        shell: parse_shell(section)?.unwrap_or_else(|| NO_SHELL.to_owned()),
        unix_nss_info: section.flag("unix_nss_info", false)?,
    })
}

fn parse_ldap(section: &Section<'_>, name: &str) -> Result<Ldap> {
    let uris = section.list("uris")?;
    for uri in &uris {
        if !(uri.starts_with("ldap://") || uri.starts_with("ldaps://")) {
            return Err(section.error("uris", "a server is an ldap:// or ldaps:// URI"));
        }
    }
    let base = section.text("base")?.unwrap_or_else(|| naming_context(name));
    let schema = match section.text("schema")?.as_deref() {
        None | Some("rfc2307") => LdapSchema::Rfc2307,
        Some("rfc2307bis") => LdapSchema::Rfc2307bis,
        Some(_) => return Err(section.error("schema", "the schema is rfc2307 or rfc2307bis")),
    };
    let bind = match section.text("bind")?.as_deref() {
        None | Some("anonymous") => Bind::Anonymous,
        Some("simple") => Bind::Simple {
            dn: section.required("bind_dn")?,
        },
        Some("certificate") => Bind::Certificate {
            certificate: PathBuf::from(section.required("client_certificate")?),
            key: PathBuf::from(section.required("client_key")?),
        },
        Some("gssapi") => Bind::Gssapi,
        Some(_) => {
            return Err(section.error("bind", "the bind is anonymous, simple, certificate or gssapi"));
        }
    };
    if !matches!(bind, Bind::Simple { .. }) && section.has("bind_dn") {
        return Err(section.error("bind_dn", "the option belongs to bind = simple"));
    }
    for option in ["client_certificate", "client_key"] {
        if !matches!(bind, Bind::Certificate { .. }) && section.has(option) {
            return Err(section.error(option, "the option belongs to bind = certificate"));
        }
    }
    let start_tls = section.flag("start_tls", false)?;
    let secured = |uri: &String| start_tls || uri.starts_with("ldaps://");
    if matches!(bind, Bind::Certificate { .. })
        && !((start_tls || !uris.is_empty()) && uris.iter().all(secured))
    {
        return Err(section.error(
            "client_certificate",
            "a client certificate needs TLS to every server",
        ));
    }
    let attribute = |option: &str, default: &str| -> Result<String> {
        Ok(section.text(option)?.unwrap_or_else(|| default.to_owned()))
    };
    let map = AttributeMap {
        user_object_class: attribute("user_object_class", "posixAccount")?,
        user_name: attribute("user_name", "uid")?,
        user_uid: attribute("user_uid", "uidNumber")?,
        user_gid: attribute("user_gid", "gidNumber")?,
        user_gecos: attribute("user_gecos", "gecos")?,
        user_home_directory: attribute("user_home_directory", "homeDirectory")?,
        user_shell: attribute("user_shell", "loginShell")?,
        group_object_class: attribute("group_object_class", "posixGroup")?,
        group_gid: attribute("group_gid", "gidNumber")?,
        group_member: attribute(
            "group_member",
            match schema {
                LdapSchema::Rfc2307 => "memberUid",
                LdapSchema::Rfc2307bis => "member",
            },
        )?,
    };
    for (option, name) in [
        ("user_object_class", &map.user_object_class),
        ("user_name", &map.user_name),
        ("user_uid", &map.user_uid),
        ("user_gid", &map.user_gid),
        ("user_gecos", &map.user_gecos),
        ("user_home_directory", &map.user_home_directory),
        ("user_shell", &map.user_shell),
        ("group_object_class", &map.group_object_class),
        ("group_gid", &map.group_gid),
        ("group_member", &map.group_member),
    ] {
        let keystring = name.starts_with(|c: char| c.is_ascii_alphabetic())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        let oid = name
            .split('.')
            .all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()));
        if !keystring && !oid {
            return Err(section.error(option, "an object class or attribute is a name or an OID"));
        }
    }
    let min_id = section.number("min_id", 1000)?;
    if min_id == 0 {
        return Err(section.error("min_id", "the lowest id is 1 or more"));
    }
    Ok(Ldap {
        uris,
        user_base: section.text("user_base")?.unwrap_or_else(|| base.clone()),
        group_base: section.text("group_base")?.unwrap_or_else(|| base.clone()),
        base,
        schema,
        map,
        bind,
        start_tls,
        validate_certificates: section.flag("validate_certificates", true)?,
        min_id,
        homedir: parse_homedir(section, SSS_HOMES)?.unwrap_or_else(|| NO_HOME.to_owned()),
        shell: parse_shell(section)?.unwrap_or_else(|| NO_SHELL.to_owned()),
        unix_nss_info: section.flag("unix_nss_info", false)?,
    })
}

fn domain_name(section: &str, name: &str) -> Result<String> {
    let valid = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        });
    if !valid {
        return Err(Error::config(
            Some(section),
            None,
            "a domain is named by its DNS name",
        ));
    }
    Ok(name.to_ascii_lowercase())
}

pub(crate) fn naming_context(name: &str) -> String {
    name.split('.')
        .map(|label| format!("dc={label}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn check_trusts(domains: &[Domain], trusted: &[Trusted]) -> Result<()> {
    let mut joined = domains.iter().filter_map(|domain| match &domain.kind {
        Kind::Ad(ad) if ad.trusted_domains => Some((domain, ad)),
        _ => None,
    });
    let first = joined.next();
    if let Some((second, _)) = joined.next() {
        let section = format!("{DOMAIN}{}", second.name);
        return Err(Error::config(
            Some(&section),
            Some("trusted_domains"),
            "only the joined domain sets trusted_domains",
        ));
    }
    let Some(lone) = trusted.first() else {
        return Ok(());
    };
    let Some((_, ad)) = first else {
        let section = format!("{TRUSTED}{}", lone.netbios_name);
        return Err(Error::config(
            Some(&section),
            None,
            "a trusted domain needs the joined domain to set trusted_domains",
        ));
    };
    if let Some(itself) = trusted
        .iter()
        .find(|trusted| trusted.netbios_name == ad.netbios_name)
    {
        let section = format!("{TRUSTED}{}", itself.netbios_name);
        return Err(Error::config(
            Some(&section),
            None,
            "the joined domain is not its own trusted domain",
        ));
    }
    Ok(())
}

fn check_ranges(domains: &[Domain], trusted: &[Trusted]) -> Result<()> {
    let ranges: Vec<(String, IdRange)> = domains
        .iter()
        .filter_map(|domain| match &domain.kind {
            Kind::Ad(ad) => Some((format!("{DOMAIN}{}", domain.name), ad.idmap.range())),
            _ => None,
        })
        .chain(trusted.iter().map(|trusted| {
            (
                format!("{TRUSTED}{}", trusted.netbios_name),
                trusted.idmap.range(),
            )
        }))
        .collect();
    for (at, (section, range)) in ranges.iter().enumerate() {
        for (other, theirs) in &ranges[at + 1..] {
            if range.low <= theirs.high && theirs.low <= range.high {
                return Err(Error::config(
                    Some(other),
                    Some("range"),
                    format!("the range overlaps that of [{section}]"),
                ));
            }
        }
    }
    Ok(())
}

struct Section<'f> {
    file: &'f ConfigFile,
    name: &'f str,
    read: RefCell<BTreeSet<String>>,
}

impl<'f> Section<'f> {
    fn new(file: &'f ConfigFile, name: &'f str) -> Section<'f> {
        Section {
            file,
            name,
            read: RefCell::new(BTreeSet::new()),
        }
    }

    fn error(&self, option: &str, reason: &str) -> Error {
        Error::config(Some(self.name), Some(option), reason)
    }

    fn has(&self, option: &str) -> bool {
        self.read.borrow_mut().insert(option.to_owned());
        self.file.has_option(self.name, option)
    }

    fn text(&self, option: &str) -> Result<Option<String>> {
        self.read.borrow_mut().insert(option.to_owned());
        Ok(self
            .file
            .get(self.name, option)?
            .filter(|value| !value.is_empty()))
    }

    fn required(&self, option: &str) -> Result<String> {
        self.text(option)?
            .ok_or_else(|| self.error(option, "the option is required"))
    }

    fn flag(&self, option: &str, default: bool) -> Result<bool> {
        self.read.borrow_mut().insert(option.to_owned());
        match self.file.get_bool(self.name, option) {
            Ok(value) => Ok(value.unwrap_or(default)),
            Err(_) => Err(self.error(option, "the value is yes or no")),
        }
    }

    fn number(&self, option: &str, default: u32) -> Result<u32> {
        self.read.borrow_mut().insert(option.to_owned());
        match self.file.get_int(self.name, option) {
            Ok(None) => Ok(default),
            Ok(Some(value)) => {
                u32::try_from(value).map_err(|_| self.error(option, "the value is out of range"))
            }
            Err(_) => Err(self.error(option, "the value is a whole number")),
        }
    }

    fn list(&self, option: &str) -> Result<Vec<String>> {
        Ok(self
            .text(option)?
            .map(|value| {
                value
                    .split(|c: char| c.is_whitespace() || c == ',')
                    .filter(|word| !word.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default())
    }

    fn range(&self) -> Result<IdRange> {
        let text = self.required("range")?;
        let parsed = text.split_once('-').and_then(|(low, high)| {
            let number = |text: &str| text.trim().parse::<u32>().ok();
            Some(IdRange {
                low: number(low)?,
                high: number(high)?,
            })
        });
        match parsed {
            Some(range) if range.low > 0 && range.low <= range.high => Ok(range),
            _ => Err(self.error("range", "a range is low-high, with 0 < low <= high")),
        }
    }

    fn finish(&self) -> Result<()> {
        let read = self.read.borrow();
        for option in self.file.options(self.name).unwrap_or_default() {
            if !read.contains(&option) {
                return Err(self.error(&option, "the cache does not know this option"));
            }
        }
        Ok(())
    }
}

fn no_defaults(file: &ConfigFile) -> Result<()> {
    let mut first = None;
    for (option, value) in file.items(DEFAULT)?.unwrap_or_default() {
        drop(Password(value.into_bytes()));
        first.get_or_insert(option);
    }
    match first {
        Some(option) => Err(Error::config(
            Some(DEFAULT),
            Some(&option),
            "the file sets no defaults",
        )),
        None => Ok(()),
    }
}

/// The passwords of simple binds, from the secrets file. Each `[domain NAME]` section of that file holds
/// `bind_password`. The file sets no defaults and names each domain once.
///
/// The passwords are kept together in one region of `memfd_secret` memory, which the kernel keeps out of its
/// direct map, out of swap, out of core dumps and out of forked children. Where no region can be had, they
/// are kept on the heap and burned when they are dropped, and [`Secrets::protected`] says which. Every other
/// copy that reading the file makes is burned as it is released.
#[derive(Default)]
pub struct Secrets {
    domains: Vec<(String, Range<usize>)>,
    store: Store,
    reader: u32,
}

#[derive(Default)]
enum Store {
    #[default]
    Empty,
    Protected(SecretMem),
    Burned(Password),
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let domains: Vec<&str> = self.domains.iter().map(|(domain, _)| domain.as_str()).collect();
        f.debug_struct("Secrets")
            .field("domains", &domains)
            .field("protected", &self.protected())
            .finish()
    }
}

impl Secrets {
    /// Read the secrets file at `path`. A symbolic link anywhere in the path is refused.
    pub fn read(path: &Path) -> Result<Secrets> {
        let mut file = ConfigFile::raw().scrubbed(true);
        file.read_path(path)?;
        no_defaults(&file)?;
        let mut passwords: Vec<(String, Password)> = Vec::new();
        let mut seen = BTreeSet::new();
        for name in file.sections() {
            let section = Section::new(&file, name);
            let Some(domain) = name.strip_prefix(DOMAIN) else {
                return Err(Error::config(
                    Some(name),
                    None,
                    "a section of the secrets file is [domain NAME]",
                ));
            };
            let domain = domain_name(name, domain)?;
            if !seen.insert(domain.clone()) {
                return Err(Error::config(Some(name), None, "the domain is configured twice"));
            }
            let password = Password(section.required("bind_password")?.into_bytes());
            section.finish()?;
            passwords.push((domain, password));
        }
        let length = passwords.iter().map(|(_, password)| password.0.len()).sum();
        Ok(Secrets::keep(passwords, SecretMem::with_capacity(length)))
    }

    fn keep(passwords: Vec<(String, Password)>, region: std::result::Result<SecretMem, Errno>) -> Secrets {
        if passwords.is_empty() {
            return Secrets::default();
        }
        let mut domains = Vec::with_capacity(passwords.len());
        let mut at = 0;
        for (domain, password) in &passwords {
            domains.push((domain.clone(), at..at + password.0.len()));
            at += password.0.len();
        }
        let fill = |store: &mut [u8]| {
            for ((_, range), (_, password)) in domains.iter().zip(&passwords) {
                store[range.clone()].copy_from_slice(&password.0);
            }
        };
        let store = match region {
            Ok(mut region) => {
                fill(region.as_mut_slice());
                Store::Protected(region)
            }
            Err(_) => {
                let mut heap = Password(vec![0; at]);
                fill(&mut heap.0);
                Store::Burned(heap)
            }
        };
        Secrets {
            domains,
            store,
            reader: std::process::id(),
        }
    }

    /// The bind password of the domain `domain`, in the process that read the file. A forked child reads
    /// none, since the kernel maps no `memfd_secret` memory into it. A child that needs one reads the file
    /// again.
    pub fn password(&self, domain: &str) -> Option<&str> {
        if std::process::id() != self.reader {
            return None;
        }
        let (_, range) = self.domains.iter().find(|(name, _)| name == domain)?;
        let store = match &self.store {
            Store::Empty => &[][..],
            Store::Protected(region) => region.as_slice(),
            Store::Burned(heap) => &heap.0,
        };
        std::str::from_utf8(store.get(range.clone())?).ok()
    }

    /// Whether no password is kept on the heap, which holds where they are in `memfd_secret` memory and where
    /// there are none.
    pub fn protected(&self) -> bool {
        !matches!(self.store, Store::Burned(_))
    }
}

struct Password(Vec<u8>);

impl Drop for Password {
    fn drop(&mut self) {
        scrub_vec(&mut self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passwords() -> Vec<(String, Password)> {
        vec![
            ("a.example".into(), Password(b"first".to_vec())),
            ("b.example".into(), Password(b"second one".to_vec())),
        ]
    }

    #[test]
    fn passwords_by_domain() {
        for region in [SecretMem::with_capacity(15), Err(Errno::ENOSYS)] {
            let protected = region.is_ok();
            let secrets = Secrets::keep(passwords(), region);
            assert_eq!(secrets.password("a.example"), Some("first"));
            assert_eq!(secrets.password("b.example"), Some("second one"));
            assert_eq!(secrets.password("c.example"), None);
            assert_eq!(secrets.protected(), protected);
        }
        let none = Secrets::keep(Vec::new(), Err(Errno::ENOSYS));
        assert!(none.protected());
        assert_eq!(none.password("a.example"), None);
    }
}
