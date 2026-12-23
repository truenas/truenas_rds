// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: GPL-3.0-or-later

//! A cache of the users and groups of Active Directory, FreeIPA and generic LDAP domains.
//!
//! A build reads each domain's directory over LDAP and computes every name and id the way the domain's
//! daemon does, from the settings that the [configuration](config) gives for the domain. winbindd serves
//! Active Directory and sssd serves the others. The build asks neither daemon for its entries, so neither
//! carries the load of a large domain. A [`build`] puts the pages of each search into the [store](Cache)'s
//! mirror of each directory in batches as they come, so it never holds a directory whole. It derives the
//! cache from the mirror a batch at a time, checks a few users of each domain against the daemon, and then
//! makes the cache the one that readers see in one LMDB transaction. A [`refresh`] reads only what changed in
//! each directory since the last read, checks for removed entries at an interval, and derives the cache again
//! where anything changed. Both run on the caller's loop of `truenas_rds_common` and answer through a
//! callback, and their blocking steps run on the loop's pool.
//!
//! Beside what NSS gives, each entry keeps the identifiers its kind of directory gives it, as an
//! [`Identity`]: its SID, and the identifier that a rename keeps. The [`Cache`] finds an entry by either, and
//! by the latter as a [`Uuid`], which an Active Directory GUID is too.
//!
//! A domain that reads certificates lets a TLS server find the user of a client certificate, by
//! [`Cache::user_by_certificate`]. The server checks the certificate's chain against the [trusted
//! CAs](Cache::trusted_cas) of the domain of the user that it maps to, and not against the CAs of every
//! domain. [`Confirm`] then asks an Active Directory domain's KDC whether the user may still log on.
//!
//! # The store
//!
//! Users and groups are kept by name, and indexed by id, by SID and by UUID. An id is a key in big-endian
//! byte order, so that keys sort as numbers. A SID is a key in the binary form of [MS-DTYP] 2.4.2.2. A UUID
//! is a key in the byte order of RFC 4122 §4.1.2, so an Active Directory GUID is kept as its string reads.
//!
//! The environment holds two generations of the databases, each under its name with `.0` or `.1` after
//! it, and `meta` names the one that readers use. A build fills the other, a transaction at a time, and
//! then names it in `meta` and clears the last in one transaction. A reader looks the generation up in
//! the snapshot of each read, so it sees the last build whole until the next one commits.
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
//! | `users_folded` | the name's folded key | the `ds_kind` of the user's directory, then the name's key |
//! | `groups_folded` | the name's folded key | the `ds_kind` of the group's directory, then the name's key |
//! | `certificates` | the SHA-256 of a mapping's key, then of a user's name's key | the name's key |
//! | `meta` | `version` | the version, an `unsigned int` |
//! | `meta` | `generation` | the generation that readers use, 0 or 1, an `unsigned int` |
//! | `meta` | `domains` | how each domain read names its entries, a `domain_record domains<>` |
//! | `meta` | `cas`, a NUL, and a domain's DNS name | the CAs of a domain that reads them, `opaque cas<>` |
//!
//! A build also keeps databases of its own under `stage.`, which no reader reads and which the next build
//! clears. Each batch of records goes there as one run of each database that it fills, sorted by key.
//! Once every domain is read, the runs of each database are merged in the order of their keys into the
//! generation, which is so written once and in order however the directory gave its entries. A domain's
//! users and groups are also staged by DN, so that a group's members can be found by DN, its users by the
//! RID of the group that lists them for being their primary group, and its groups as nodes with their own
//! members, so that each kept group can be given every member at any depth.
//!
//! A name's key is the name where it is no longer than 506 bytes, which a build can sort under the five
//! bytes of a run within the 511 bytes that LMDB takes in a key. A longer name's key is its first 473
//! bytes, then the byte 0xFF, which UTF-8 never holds, then the SHA-256 of the name. Keys keep the order
//! of the names as far as their first 473 bytes, and the record holds the whole name. A name is folded by
//! lowering each character alone, as winbindd lowers its names. Its folded key is the SHA-256 of the name
//! folded, then the SHA-256 of the name, so the names that differ in case alone share the start of their
//! folded keys. A lookup by name finds an entry of exactly that name first. Then, where its [`Case`]
//! allows, it finds the entries whose names fold to the same name.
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
//! ```
//!
//! A record is read strictly, with zero padding and no NUL in a text. An entry with a NUL in a text is
//! refused before anything is written, so every record written can be read. A cache holds the records of
//! the one version that `meta` gives, and a cache of another version is not read.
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
//! | `mirror_renames` | the domain's DNS name, a NUL, and a DN that an entry had, lowered | the DN it had next, lowered |
//! | `stage.present` | the class and the key of an entry that a presence pass found | nothing |
//!
//! The class is 1 for an account and 2 for a group. An entry's key is the one that its reader gives it,
//! which stays the same through a rename. Where a read puts an entry whose key the mirror holds under another
//! DN, the mirror keeps the old DN with the new one, so that a FreeIPA or LDAP group whose `member` still
//! gives the old DN, because the directory did not change the group, finds its member. An Active Directory
//! group's members are read as the extended DNs of [MS-ADTS] 3.1.1.3.4.1.5 and found by the `objectGUID` that
//! each carries, since a DC changes no group when it renames, moves or deletes a member, and the DN that the
//! group still gives may be another entry's by then. A whole read of the domain forgets the old DNs, since it
//! reads every group's members again. The records are XDR, RFC 4506:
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
//! struct domain_state {
//!     value mark;                     /* the reader's mark of what it last read */
//!     value context;                  /* what the reader read besides the entries */
//!     unsigned hyper full;            /* when the domain was last read whole, in seconds of the epoch */
//!     unsigned hyper presence;        /* when it was last checked for removals, likewise */
//!     unsigned hyper users;           /* how many users its last derivation gave */
//!     unsigned hyper groups;          /* how many kept groups it gave */
//!     value cas<>;                    /* the CAs that the directory trusts for logon, each DER */
//! };
//! ```
//!
//! A domain's `mark` and `context` are XDR too. Each kind of directory has a mark of its own, and a domain
//! with no mark keeps an empty one. An Active Directory domain's context is an `ad_context`, and the context
//! of a FreeIPA or LDAP domain is empty:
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
//!     unsigned hyper since;           /* the time of the mark, in seconds of the epoch */
//! };
//! ```

#![forbid(unsafe_code)]

mod build;
mod certificate;
pub mod config;
mod confirm;
mod error;
mod map;
mod mirror;
mod model;
mod read;
mod store;

pub use build::{Built, Report, build, refresh};
pub use certificate::{Mapped, Mapping};
pub use confirm::{Confirm, Confirmed};
pub use error::{Error, Result};
pub use model::{Group, Identity, User, Uuid};
pub use read::Pass;
pub use store::{Cache, Case, Page};
pub use truenas_rds_common::sid::Sid;
