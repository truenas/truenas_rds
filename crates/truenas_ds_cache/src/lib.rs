// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A cache of the users and groups of Active Directory, FreeIPA and generic LDAP domains.
//!
//! A build reads each domain's directory over LDAP and computes every name and id the way the domain's daemon
//! does, from the settings that the [configuration](config) gives for the domain. winbindd serves Active
//! Directory and sssd serves the others. The build asks neither daemon for its entries, so neither carries
//! the load of a large domain. A user's home and shell are `/var/empty` and `/usr/sbin/nologin` unless the
//! configuration gives the user's domain others or has it take the directory's own. A [`build`] puts the
//! pages of each search into the [store](Cache)'s mirror of each directory in batches as they come, so it
//! never holds a directory whole. It derives the cache from the mirror a batch at a time, checks a few users
//! of each domain against the daemon, and then makes the cache the one that readers see in one LMDB
//! transaction. A [`refresh`] reads only what changed in each directory since the last read, checks for
//! removed entries at an interval, and derives the cache again where anything changed. Both run on the
//! caller's loop of `truenas_rds_common` and answer through a callback, and their blocking steps run on the
//! loop's pool.
//!
//! Beside what NSS gives, each entry keeps the identifiers its kind of directory gives it, as an
//! [`Identity`]: its SID, and the identifier that a rename keeps. The [`Cache`] finds an entry by either, and
//! by the latter as a [`Uuid`], which an Active Directory GUID is too.
//!
//! A domain that reads certificates lets a TLS server find the user of a client certificate, by
//! [`Cache::user_by_certificate`]. The server checks the certificate's chain against the [trusted
//! CAs](Cache::trusted_cas) of the domain of the user that it maps to, and not against the CAs of every
//! domain. A FreeIPA domain's certificate mapping rules map a certificate there as sss-certmap(5) defines
//! them. [`Confirm`] then asks the KDC of an Active Directory or FreeIPA domain whether the user may still
//! log on.
//!
//! # The store
//!
//! Users and groups are kept by name, and indexed by id, by SID and by UUID. An id is a key in big-endian
//! byte order, so that keys sort as numbers. A SID is a key in the binary form of [MS-DTYP] 2.4.2.2. A UUID
//! is a key in the byte order of RFC 4122 §4.1.2, so an Active Directory GUID is kept as its string reads.
//! The SIDs of an Active Directory entry's `sIDHistory` are keys of indexes of their own, which a lookup by
//! SID asks after the entries' own SIDs, as a DC resolves a SID of an account's history to the account,
//! [MS-LSAT] 3.1.1.1.7. It asks them only for a SID that no object that the build read holds as its own,
//! served or not and user or group, and `unserved_sids` keeps the SIDs of the objects that it does not serve.
//!
//! The environment holds two generations of the databases, each under its name with `.0` or `.1` after
//! it, and `meta` names the one that readers use. A build fills the other, a transaction at a time. Then,
//! before another build can begin, one transaction names it in `meta`, clears the last, and in the mirror
//! keeps what the derivation counted in each `domain_state` and clears `pending`. A reader looks the
//! generation up in the snapshot of each read, so it sees the last build whole until the next one commits.
//!
//! | Database | Key | Value |
//! |---|---|---|
//! | `users` | the name's key | its `user_record` |
//! | `uids` | the uid | the name's key |
//! | `user_sids` | the SID | the name's key |
//! | `user_uuids` | the UUID, in the byte order of RFC 4122 §4.1.2 | the name's key |
//! | `groups` | the name's key | its `group_record` |
//! | `gids` | the gid | the name's key |
//! | `group_sids` | the SID | the name's key |
//! | `group_uuids` | the UUID, likewise | the name's key |
//! | `users_folded` | the folded key of a name or an alias | the user's `ds_kind`, then the name's key |
//! | `groups_folded` | the folded key of a name or an alias | the group's `ds_kind`, then the name's key |
//! | `certificates` | the SHA-256 of a mapping's key, then of a user's name's key | the name's key |
//! | `user_history` | a SID of the user's history | the name's key |
//! | `group_history` | a SID of the group's history | the name's key |
//! | `unserved_sids` | the SID of an object that the build read and does not serve | empty |
//! | `memberships` | a member's name's key | the number of the set of its gids, an `unsigned int` |
//! | `gid_sets` | the number of a set | its gids in rising order, an `unsigned int gids<>` |
//! | `meta` | `version` | the version of the layout and of the fold's Unicode, a `store_version` |
//! | `meta` | `generation` | the generation that readers use, 0 or 1, an `unsigned int` |
//! | `meta` | `domains` | how each domain read names its entries, a `domain_record domains<>` |
//! | `meta` | `cas`, a NUL, and a domain's DNS name | the CAs of a domain that reads them, `opaque cas<>` |
//! | `meta` | `certmap`, a NUL, and a domain's DNS name | a FreeIPA domain's rules, a `certmap_rules` |
//!
//! A build also keeps databases of its own under `stage.`, which no reader reads and which the next build
//! clears. Each batch of records goes there as one run of each database that it fills, sorted by key. Once
//! every domain is read, the runs of each database are merged in the order of their keys into the generation,
//! which is so written once and in order however the directory gave its entries. A domain's users and groups
//! are also staged by DN, so that a group's members can be found by DN, its users by the RID of the group
//! that lists them for being their primary group, and its groups as nodes with their own members, so that
//! each kept group can be given every member at any depth. The aliases go into runs of their own, which are
//! merged last beside the runs of the folded names, so that an alias that is a name or that two entries share
//! is known before any alias is kept.
//!
//! Once the groups are merged, the build indexes their members. It reads the generation's groups in the order
//! of their names and keeps the number of a set of gids for each member. A group moves each member that it
//! lists from the member's set to the set that the group's gid makes of it, so the members that the same
//! groups list have one set between them. While the sets grow they are chains of links in `stage.links`. A
//! link holds the number of the set that it extends, or 0 where it begins one, and the gid that it adds. The
//! number of a set is the place of its last link, counted from 1. The build then writes each set that a
//! member ends with into `gid_sets`, and each member with the number of its set into `memberships`. Both hold
//! what the generation's groups list and nothing else, and [`Cache::gids_of`] reads a member's gids there
//! without reading a group. The build holds about 32 MiB of members at a time. Where the groups list more, it
//! reads the groups once for each range of names that fits, and the members of two ranges have no set between
//! them.
//!
//! A name's key is the name where it is no longer than 506 bytes, which a build can sort under the five bytes
//! of a run within the 511 bytes that LMDB takes in a key. A longer name's key is its first 473 bytes, then
//! the byte 0xFF, which UTF-8 never holds, then the SHA-256 of the name. Keys keep the order of the names as
//! far as their first 473 bytes, and the record holds the whole name. A user's name staged under the RID of
//! its primary group is cut in the same way at 502 bytes, which leaves room for the RID. A name is folded a
//! character at a time by the case pairs of the Unicode version that the standard library follows. A capital
//! lowers to the small letter that `UnicodeData.txt` gives as its lowercase, where the small letter's
//! uppercase is the capital again and `SpecialCasing.txt` maps neither to more than one character. Every
//! other character stays as it is, among them İ, ẞ and the Kelvin, Ohm and Angstrom signs. The fold lowers
//! every capital that winbindd and smbd lower, and in the same way, so a name that smbd lowered finds its
//! entry. Served names and homes are folded too. A name's folded key is the SHA-256 of the name folded, then
//! the SHA-256 of the name, so the names that differ in case alone share the start of their folded keys. The
//! values of a FreeIPA or generic LDAP entry's name other than the one that names it are its aliases. Each is
//! a folded key of its own that leads to the entry's name. An alias that is another entry's name, that two
//! entries share or that holds a NUL is not kept, and the build says so in its [`Report`]. sssd serves no
//! user and no group named `root`, so a FreeIPA or generic LDAP entry of that name is not kept, and neither
//! is an alias or a member of that name. A lookup by name finds an entry of exactly that name or alias first.
//! Then, where its [`Case`] allows, it finds the entries whose names or aliases fold to the same name.
//! [`Cache::user_by_name_matched`] and [`Cache::group_by_name_matched`] also say how the name matched, as a
//! [`NameMatch`]. A listing gives each entry once, under its name.
//!
//! A lookup by name also takes the other forms of a name that the domain's daemon takes, which `meta`
//! records for each domain read. winbindd takes `DOMAIN\name`, where `DOMAIN` is an Active Directory
//! domain's NetBIOS or DNS name, and for a user `name@domain` too, where `domain` is the domain's DNS name
//! or realm. sssd takes `name@domain`, where `domain` is the domain's name, and in a FreeIPA domain
//! `domain\name` too. The domain is matched whatever its case, and the name as [`Case`] says. A form finds
//! only an entry of the domain that it names.
//!
//! The records and the values of `meta` are XDR, RFC 4506. An entry's identifiers are a union on the
//! kind of its directory:
//!
//! ```text
//! typedef string text<>;
//! typedef opaque sid<68>;             /* [MS-DTYP] 2.4.2.2 */
//! typedef opaque guid[16];
//!
//! enum ds_kind {
//!     DS_AD = 1,
//!     DS_IPA = 2,
//!     DS_LDAP = 3
//! };
//!
//! struct ad_identity {
//!     sid object_sid;
//!     guid object_guid;               /* [MS-DTYP] 2.3.4, as the DC gives it */
//!     sid sid_history<>;              /* sIDHistory */
//! };
//!
//! struct ipa_identity {
//!     text *unique_id;                /* ipaUniqueID */
//!     sid *nt_sid;                    /* ipaNTSecurityIdentifier */
//! };
//!
//! struct ldap_identity {
//!     guid *entry_uuid;               /* RFC 4530, in RFC 4122's byte order */
//! };
//!
//! union identity switch (ds_kind kind) {
//! case DS_AD:
//!     ad_identity ad;
//! case DS_IPA:
//!     ipa_identity ipa;
//! case DS_LDAP:
//!     ldap_identity ldap;
//! };
//!
//! struct user_record {
//!     text domain;
//!     text name;
//!     unsigned int uid;
//!     unsigned int gid;
//!     text gecos;
//!     text home;
//!     text shell;
//!     text *display_name;
//!     text *principal;                /* krbCanonicalName, krbPrincipalName or sAMAccountName@REALM */
//!     identity id;
//! };
//!
//! struct group_record {
//!     text domain;
//!     text name;
//!     unsigned int gid;
//!     text members<>;
//!     identity id;
//! };
//!
//! struct ad_naming {
//!     text netbios;                   /* the NetBIOS name, as the domain's names spell it */
//!     text realm;
//!     bool bare;                      /* winbind use default domain */
//! };
//!
//! union naming switch (ds_kind kind) {
//! case DS_AD:
//!     ad_naming ad;
//! case DS_IPA:
//! case DS_LDAP:
//!     void;
//! };
//!
//! struct domain_record {
//!     text domain;                    /* the DNS name */
//!     naming naming;
//! };
//!
//! struct store_version {
//!     unsigned int layout;
//!     unsigned int unicode[3];        /* the standard library's major, minor and update */
//! };
//!
//! struct certmap_rule {
//!     text name;                      /* cn */
//!     unsigned int priority;          /* ipaCertMapPriority, 4294967295 where it is absent */
//!     text *matching;                 /* ipaCertMapMatchRule */
//!     text *mapping;                  /* ipaCertMapMapRule */
//!     text domains<>;                 /* associatedDomain */
//! };
//!
//! struct certmap_rules {
//!     bool unreadable;                /* a rule's name or priority did not read */
//!     certmap_rule rules<>;
//! };
//! ```
//!
//! A record is read strictly, with zero padding and no NUL in a text. A build passes over an entry with a NUL
//! in a text, in its DN or in an attribute's name and says so in its [`Report`], so every record written can
//! be read. A cache holds the records of the one version that `meta` gives, and a cache of another version is
//! not read, whether its layout or the Unicode that folded its names differs. A build over a store of another
//! version begins from an empty store. Each read checks the version in the snapshot that it reads, so a
//! [`Cache`] that a build of another version cleared or rewrote after it was opened refuses the read as
//! [`Error::Stale`] and must be opened again. [`Cache::read`] asks any number of things of one [`Snapshot`],
//! and so of one build, and the texts of the entries that it gives are those of the store and not copies.
//!
//! # The mirror
//!
//! The mirror holds each domain's accounts and groups as its directory gave them.
//! A build reads each domain whole into the mirror, a refresh brings it up to date, and the cache's
//! generation is derived from it. The mirror lives in the store's environment beside the generations, and a
//! build does not clear it.
//!
//! | Database | Key | Value |
//! |---|---|---|
//! | `mirror` | the domain's DNS name, a NUL, the class and the entry's key | its `mirrored_entry` |
//! | `mirror_meta` | `d`, then the domain's DNS name | its `domain_state` |
//! | `mirror_meta` | `pending` | the byte 1 where the mirror changed since a derivation was kept |
//! | `mirror_renames` | the domain's DNS name, a NUL, and an entry's old DN, lowered | its class and key |
//! | `mirror_dns` | the domain's DNS name, a NUL, the class and an entry's DN, lowered | the entry's key |
//! | `mirror_overrides` | the domain's DNS name, a NUL, the class and an anchor, lowered | an `id_override` |
//! | `stage.present` | the class and the key of an entry that a presence pass found | nothing |
//!
//! The class is 1 for an account and 2 for a group. An entry's key is the one that its reader gives it, which
//! stays the same through a rename. An entry's key, and a DN in a key, is kept whole where it is shorter than
//! 256 bytes and is otherwise its first 224 bytes and then its SHA-256. That leaves room before it for a
//! domain's DNS name of up to 253 bytes in the 511 bytes of an LMDB key. No two entries or DNs share a key,
//! since one kept whole is shorter than one that is not. Where a read puts an entry whose key the mirror
//! holds under another DN, the mirror keeps the old DN with the entry's class and key, so that a FreeIPA
//! group or an LDAP group under RFC 2307bis whose `member` still gives the old DN, because the directory did
//! not change the group, finds its member under the DN that the entry has now. A DN that an entry has now is
//! no entry's old DN, whichever of two entries that swap their DNs a read puts first, and `mirror_dns` tells
//! which DNs those are. A removed entry takes its old DNs with it. An Active Directory group's members are
//! read as the extended DNs of [MS-ADTS] 3.1.1.3.4.1.5 and found by the `objectGUID` that each carries, since
//! a DC changes no group when it renames, moves or deletes a member, and the DN that the group still gives
//! may be another entry's by then. So the mirror keeps no old DNs and no `mirror_dns` for an Active Directory
//! domain, and none for a generic LDAP domain under RFC 2307, whose members are names. A whole read of a
//! domain forgets the old DNs, since it reads every group's members again. A read leaves out of the mirror an
//! entry whose DN or attribute name holds a NUL, which a `mirrored_entry` cannot hold, and takes out the
//! entry that the mirror holds under its key, with its DN and old DNs.
//!
//! A FreeIPA read applies the ID view of the host that it binds as. The view's overrides are the entries of a
//! search, so the read writes them into `mirror_overrides` a page at a time, each under the class of the
//! entry that it overrides and the `ipaUniqueID` that it anchors to. The first override of a key is kept. The
//! read clears the domain's overrides before it writes the first page, and at its end it keeps their SHA-256
//! with the domain's state, taken over each override's key and record, in the order of their keys, each with
//! its length before it. A derivation runs only once every domain's read has ended. It refuses overrides
//! whose SHA-256 is not the one that the state keeps, so it never uses part of a view or a mix of two, and it
//! looks each entry's override up by key. The records are XDR, RFC 4506:
//!
//! ```text
//! typedef string text<>;
//! typedef opaque value<>;
//!
//! struct mirrored_attribute {
//!     text name;
//!     value values<>;
//! };
//!
//! struct mirrored_entry {
//!     text dn;
//!     mirrored_attribute attributes<>;
//! };
//!
//! struct id_override {
//!     value anchor;                   /* the ipaUniqueID of the entry that it overrides */
//!     bool group;                     /* whether that entry is a group */
//!     value *name;                    /* uid of a user, cn of a group */
//!     unsigned int *id;               /* uidNumber of a user, gidNumber of a group */
//!     unsigned int *gid;              /* gidNumber of a user */
//!     value *gecos;
//!     value *home;
//!     value *shell;
//! };
//!
//! struct passed_over {
//!     value entry;                    /* the entry's name or DN, or the anchor of an override */
//!     value reason;
//! };
//!
//! struct domain_state {
//!     value mark;                     /* the reader's mark of what it last read */
//!     value context;                  /* what the reader read besides the entries */
//!     value settings;                 /* the SHA-256 of the settings that it was last read under */
//!     unsigned hyper full;            /* when the domain was last read whole, in seconds of the epoch */
//!     unsigned hyper presence;        /* when it was last checked for removals, likewise */
//!     unsigned hyper users;           /* how many users its last derivation gave */
//!     unsigned hyper groups;          /* how many kept groups it gave */
//!     bool shared;                    /* whether it passed over entries, or aliases, that share a key */
//!     value cas<>;                    /* the CAs that the directory trusts for logon, each DER */
//!     opaque view[32];                /* the SHA-256 of the domain's overrides in mirror_overrides */
//!     passed_over passed_over<>;      /* what its last derivation passed over */
//! };
//! ```
//!
//! The texts of an override and of what was passed over are UTF-8, and a state that holds any other text
//! counts as no state. They are opaque, since an override whose text holds a NUL is kept, and the derivation
//! passes it over, reports it and applies the rest of the view. A domain's `mark` and `context` are XDR too.
//! Each kind of directory has a mark of its own, and a domain with no mark keeps an empty one. An Active
//! Directory domain's context is an `ad_context`. A FreeIPA domain's context is the `certmap_rules` of the
//! store where the domain reads certificates and holds enabled rules, and is otherwise empty. A generic LDAP
//! domain's context is empty:
//!
//! ```text
//! struct attribute_names {
//!     text uid;
//!     text gid;
//!     text home;
//!     text shell;
//!     text gecos;
//! };
//!
//! struct ad_context {
//!     opaque domain_sid<68>;          /* [MS-DTYP] 2.4.2.2 */
//!     attribute_names *names;         /* what idmap_ad reads, under idmap = ad */
//!     unsigned int *users_gid;        /* the gid of Domain Users, under idmap = ad */
//!     unsigned int *guests_gid;       /* the gid of Domain Guests, likewise */
//! };
//!
//! struct ad_mark {
//!     text dc;                        /* the DC's DNS name, lowered */
//!     opaque invocation_id[16];
//!     unsigned hyper usn;             /* highestCommittedUSN */
//! };
//!
//! struct ipa_mark {
//!     text server;                    /* the server, as the read was made to it */
//!     unsigned hyper usn;             /* lastusn */
//! };
//!
//! struct ldap_mark {
//!     text server;                    /* the server's URI, as the read was made to it */
//!     unsigned hyper since;           /* the server's time that the next read asks from, in seconds */
//! };
//! ```
//!
//! A generic LDAP domain's next read asks for the entries whose `entryCSN` is at or after `since`, which is
//! ten minutes before the last read began by the server's clock. The newest `entryCSN` that the read saw,
//! less the time that the read took, tells when that was, or the cache's clock does where it is earlier. A
//! read of changes that sees no `entryCSN` keeps the mark that it went on from, and a whole read that sees
//! none keeps no mark.

#![forbid(unsafe_code)]

mod build;
mod certificate;
mod certmap;
pub mod config;
mod confirm;
mod error;
mod gid_sets;
mod map;
mod mirror;
mod model;
mod read;
mod store;

pub use build::{Built, PassedOver, Report, build, refresh};
pub use certificate::{Mapped, Mapping};
pub use confirm::{Confirm, Confirmed};
pub use error::{Error, Result};
pub use model::{Group, Identity, User, Uuid};
pub use read::Pass;
pub use store::{Cache, Case, NameMatch, Page, Snapshot};
pub use truenas_rds_common::sid::Sid;
