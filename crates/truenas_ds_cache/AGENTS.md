# `truenas_ds_cache`

The users and groups of Active Directory, FreeIPA and generic LDAP domains, read whole over LDAP and kept in
LMDB, so that a lookup or a listing asks neither the directory nor winbindd or sssd. A domain's entries are
what the daemon that serves it on the host gives: winbindd for Active Directory, sssd for the others. The
crate links no C of its own and forbids `unsafe`. It takes `truenas_mdb`, `truenas_nss` and `truenas_xdr` from
truenas_ros_utils and the INI reader of truenas_ros, each by git at a pinned commit.

The crate knows how winbindd and sssd present a directory and nothing above that. Which domains, when to build
and refresh, and who may read the store are the consumer's.

## Configuration

- [`config`](src/config.rs) reads the configuration file, INI as Python's `configparser` writes it, without
  interpolation.
- `[cache]` gives the store's directory, how many users of each domain a build checks, and in `resolve_cache`
  the directory of the cache of lookups that a build shares with the host's other processes through
  `truenas_dns` and `truenas_ad`. With it, a read takes the addresses of hosts from that cache before it asks
  DNS, the locator pings the DCs that it keeps first, and the DC that a Kerberos bind was made to is kept as
  the one that the domain last used. Without it, nothing that a build looks up is kept. A cache of lookups
  that cannot be opened stops the build before it begins.
- `refresh`, `presence` and `rebuild` are how many seconds apart a refresh runs, checks a domain for removed
  entries and reads a domain whole, 300, 3600 and 86400 unless set, and `refresh` is at least 1.
- `[domain NAME]` gives a domain by its DNS name, its `kind` (`ad`, `ipa` or `ldap`) and the settings of that
  kind. Its `timeout` is how many seconds an LDAP operation of its reads may take before the connection is
  taken as lost, 60 unless set and at least 1.
- `[trusted NETBIOS]` gives a domain that the joined Active Directory domain trusts, by its NetBIOS name, with
  its idmap and whether a build reads it whole.
- The joined domain sets `trusted_domains`, which is winbindd's `allow trusted domains`.
- A trusted domain needs one such domain, may not be that domain or be given twice, and its range may not
  overlap another.
- The options are the settings that the host gives winbindd and sssd, and a setting that no option gives has
  the daemon's default.
- An option the cache does not know, or one of another kind, bind or idmap backend, is an error, and so are an
  option set twice and any default.

### Each kind of domain

- An Active Directory domain carries the default domain and the idmap backend with its range and options. The
  separator is `\`. The ranges of Active Directory domains may not overlap.
- A FreeIPA domain carries its realm, servers and base. Names are as the directory holds them.
- A generic LDAP domain carries its servers, which are `ldap://` and `ldaps://` URIs, its base, search bases
  and schema, and the object classes and attributes of users and groups. It binds as no one, with a DN and
  password, with SASL EXTERNAL as the subject of a client certificate, or with Kerberos. A domain that names
  no servers finds them through DNS, over `ldap://`. A client certificate needs TLS to every server, so it
  needs StartTLS where the servers are found. TLS checks a server against the system's authorities unless
  `validate_certificates` is off. sssd serves no user whose uid or primary gid is below `min_id`, 1000 unless
  set, and no group whose gid is.

### Homes and shells

- Every domain carries `homedir` and `shell`, the home and the shell of each of its users. They are
  `/var/empty` and `/usr/sbin/nologin` unless set, in every kind of domain, so a directory's user has no home
  and no shell on the host unless the host's configuration gives one. That default is the cache's own and no
  daemon's.
- `homedir` is `/var/empty` or a share's path followed by the domain and the user, which is `/%D/%U` in an
  Active Directory domain and `/%d/%u` in another, and any other is an error.
- `shell` is an absolute path of visible characters without `%`.
- `unix_nss_info` has a user take the home and the shell that the directory holds for it, where it holds one
  that is not empty, and the domain's otherwise. An Active Directory domain takes it only under `idmap_ad`, as
  winbindd does.
- A `[trusted NETBIOS]` section takes `homedir` and `shell` too, and they are the joined domain's unless set.

### Passwords

- A simple bind's password is in a file of its own, which `Secrets` reads. The file sets no defaults and names
  each domain once.
- The passwords are kept together in one region of `memfd_secret` memory, which the kernel keeps out of its
  direct map, out of swap, out of core dumps and out of forked children. Where no region can be had, for want
  of the kernel's support or of room under `RLIMIT_MEMLOCK`, they are kept on the heap, and
  `Secrets::protected` says so.
- A process forked from the one that read the file reads no password. A child that needs one reads the file
  again.
- Each copy of a password, on the heap or on a path that refuses the file, is burned with `truenas_ros`'s
  `scrub_vec` when it is dropped.
- [`tests/scrub.rs`](tests/scrub.rs) holds every freed copy to zeroes, and holds a kept password to a mapping
  that `/proc/self/maps` names `/secretmem`.
- [`tests/fork.rs`](tests/fork.rs) forks, and holds the child to reading no password.

## Reading a domain

- [`read`](src/read/mod.rs) reads a domain into a build on a loop of `truenas_rds_common`, through callbacks
  from finding its servers to its last search.
- A ticket from a key table blocks, so it runs on the loop's pool, and the lookup of an IPA domain's servers
  runs on the loop through `truenas_dns`. A simple bind's password goes into its request from the `Secrets`
  region, which the build holds through an `Rc`, with no copy between.
- Active Directory and FreeIPA bind with Kerberos, with a ticket from the domain's key table where it names
  one, and otherwise from the process's credential cache.
- A key table's ticket goes into a cache in memory of the domain's own, which is destroyed once the bind is
  done, so the default cache stays as it was for the domains that follow.
- The DC is the configured one, or the one `truenas_ad`'s locator finds.
- An IPA server is the configured one, or a target of the domain's `_ldap._tcp` SRV records. A generic LDAP
  domain's servers are its URIs, or else the targets of those records in the order that RFC 2782 gives them,
  each over `ldap://` at the port of its record.
- Among targets of one priority, the server that the domain's mark was taken from goes first, so a refresh
  goes on from its mark.
- Only a target that is the domain or a host in it is taken, whatever the bind, since DNS answers
  unauthenticated.
- A server's name must be a DNS name and nothing more before it goes into an LDAP URI.
- No read holds the directory.
- Searches are paged, and each page is made into records on the loop and put into the build on the loop's pool
  in batches of up to 10,000 records or about 8 MiB, one transaction each. The walk asks for the next page
  while a batch is put, and waits where the next batch is full first, so a read holds no more than two batches
  and a page.
- A group whose members a server gives in parts, as Active Directory gives those of a group past `MaxValRange`
  ([MS-ADTS] 3.1.1.3.1.3.3), is read for the rest from the value after the part that the search gave, before
  its page is put, in every kind of domain, with the controls of the search that gave the part.
- A domain's users are read first and indexed by DN, or in Active Directory by `objectGUID`, so that a group's
  members that are users are found as its batch is put.
- Under `idmap_ad` the gids of Domain Users and Domain Guests, which users' primary gids come from, are found
  by their SIDs before the users are read.
- A read that meets a continuation reference fails as `Error::Referred`, since the entries that it stands for
  would be missed and the cache follows no reference.
- A read of Active Directory carries the domain scope control of [MS-ADTS] 3.1.1.3.4.1.4, so a DC sends no
  reference for the naming contexts below the domain's, which hold none of its accounts.

### Active Directory

- [`read/ad.rs`](src/read/ad.rs) gives entries as winbindd on a member gives them.
- Account names are lowered and qualified unless the default domain holds.
- A user's GECOS is empty and the primary group is Domain Users, or Guests for the guest account, as winbindd
  gives them with no logon cached.
- The home directory is the domain's `homedir` with `%D` and `%U` filled in, and a name goes in with `$`,
  `` ` ``, `"`, `'`, `;`, `%` and line breaks turned to `_`, as winbindd puts it in.
- The shell is the domain's `shell`. A home or a shell from the directory is filled in the same way, and so is
  `%u` in it. One that uses a specifier that winbindd fills in from the host, such as `%N` or `%G`, is an
  error.
- The groups are the domain's security groups, which are the ones winbindd lists. A group's members are its
  users and the users of every security group of the domain nested in it, at any depth, from `member`, as the
  FreeIPA and LDAP readers give theirs.
- The groups are read with the extended DN control of [MS-ADTS] 3.1.1.3.4.1.5, which the DC answers with each
  DN's `objectGUID`, and a member is the entry whose GUID its value carries, since a DC changes no group when
  it renames, moves or deletes a member and the DN that the group still gives may be another entry's by then.
- A group's own DN is kept without its GUID, so the rest of its members is asked for under the DN. A member
  that comes without its GUID is an error.
- A computer, a contact and an object of another domain are passed over.
- An account of the domain that `member` gives is a member by name whether or not it maps to an id, as
  winbindd lists it. winbindd also lists among a group's members each user whose primary group the group is
  and who has a `uidNumber` other than 0, whatever the mapping, so the reader stages those users by the RID of
  their `primaryGroupID` and each group takes them in.
- winbindd with `winbind expand groups` at 0 lists no members.
- Under `idmap_rid` an id is the range's first plus the RID. Under `idmap_ad` it is the directory's, read from
  the attributes that the schema names for the OIDs of `schema_mode`. `unix_primary_group` takes a user's gid
  as it stands and the primary group's otherwise, and `unix_nss_info` takes home, shell and GECOS where the
  directory sets them.
- The `rfc2307` and `ldap` backends are configured and refused by a build as `Error::Unsupported`.
- Each entry keeps its `objectSid`, its `objectGUID` and the SIDs of its `sIDHistory` that name an account,
  S-1-5-21 and four more, and an entry of the domain without a GUID of 16 bytes is an error.
- An entry of a domain that a trust reaches from outside the joined forest keeps only the SIDs that [MS-PAC]
  4.1.2.2 lets across that trust, which name an account of the trusted domain or of a domain that a forest
  trust routes, and below RID 1000 only one of the entry's own domain.

### Trusted domains

- Where the joined domain sets `trusted_domains`, its read first asks its DC for its trusts and the domains of
  its forest, and the build then reads the trusted domains that the file names and that this host reaches: the
  other domains of its forest, the domains whose trusts trust the joined one, and the enabled domains of the
  forests whose trusts do.
- Each is read as an Active Directory domain of its own, found through DNS under its DNS name, bound with the
  joined domain's credentials, whose ticket follows the referral into its realm, and mapped under its own
  idmap with names that take its NetBIOS name as the trust spells it, as winbindd's do.
- The naming context of a domain that a trust or a forest's record names must have the SID that the record
  gives it, as winbindd holds a trusted domain's DC to the SID of the trust, and a derivation refuses two
  domains with one SID.
- A domain of the joined forest has no SID in its crossRef and is not held to one, since it is inside the
  forest.
- A trusted domain that no trust lets this host into is reported as passed over and not read, since winbindd
  reaches it with a trust account's password that the cache does not hold.
- Where the joined domain sets `enumerate = no`, its trusts are not read, so each trusted domain that the file
  does not configure in a section of its own is reported as passed over.
- A domain that the file configures in a `[domain NAME]` section of its own is read once.
- A forest's trusts with other forests are held on its root domain, [MS-ADTS] 6.1.6.9.3, so where the joined
  domain is not the root that the root DSE's `rootDomainNamingContext` names, the read finds a DC of the root
  through DNS, binds there with the joined domain's credentials, and reads the root's forest trusts, which
  count as the joined domain's own. The root is asked only where a trusted domain that the file names is
  reached neither through the joined domain's own trusts nor through its forest.
- No rig has a child domain, since Samba no longer joins one, so unit tests hold the root and what its trusts
  reach.

### FreeIPA and generic LDAP

- [`read/ipa.rs`](src/read/ipa.rs) and [`read/openldap.rs`](src/read/openldap.rs) give entries as sssd's IPA
  and LDAP providers give them.
- GECOS falls back to `cn`, as sssd's does.
- A user's home is the domain's `homedir`, in which `%d` is the domain's name and `%u` the user's, and its
  shell is the domain's `shell`.
- A `/` of the name goes in as `_`, and so does each dot of a name that is `.` or `..`, so a home is always
  one directory below the domain's.
- Under `unix_nss_info` a user has the home and the shell that the directory holds for it, an ID view's before
  the entry's, where that is not empty.
- A FreeIPA or generic LDAP entry with several values of its name is named by the one that its RDN holds, or
  by the first where its RDN names another attribute, and an entry whose RDN holds another value has no name.
  The other values of its name are the entry's aliases. An ID view's name for the entry changes none of them.
- sssd's responder serves no user whose uid or primary gid is 0 and no group whose gid is 0, whatever `min_id`
  says, so the FreeIPA reader serves neither, and a group with a gid of 0 is kept only for the groups nested
  in it.
- sssd's responder serves no user and no group named `root` either. It refuses a lookup by that name and
  leaves a member of that name out of a group. So both readers pass over a user and a group of that name, by
  the name that an ID view gives where it gives one. They drop an alias of that name and leave out a member
  that a group of RFC 2307 gives by it, and such a group is kept only for the groups nested in it. The name is
  matched exactly, as sssd matches a name in these domains. sssd gives a user named `root` to a lookup by
  another of the user's names, and the readers give it to none.
- The FreeIPA reader searches `cn=accounts` under the domain's base, where sssd's IPA provider searches. Its
  users are the entries of the class `posixAccount` there, so the SMB service that a host adds is a user under
  both of its names.
- FreeIPA's groups are the entries of the classes `ipaUserGroup` and `posixGroup`, so each user's private
  group is one.
- A group under RFC 2307bis or FreeIPA holds the users of every group nested in it at any depth. sssd itself
  follows `ldap_group_nesting_level` levels below a group it looks up and goes deeper only through groups it
  has read, so the cache gives what sssd gives once it has read every group.
- A FreeIPA entry keeps its `ipaUniqueID` as IPA writes it, and its `ipaNTSecurityIdentifier` where it has
  one.
- A FreeIPA user keeps its principal, which is its `krbCanonicalName`, or else its `krbPrincipalName` where
  that has one value, since a server may give several values in any order.
- A FreeIPA read applies the ID view of the host that it binds as, as sssd applies the view of its
  `ipa_hostname`.
- "Who am I?" names the bound entry, whose `ipaAssignedIDView` names the view, and the view's overrides whose
  `ipaAnchorUUID` is `:IPA:`, the domain and an entry's `ipaUniqueID` replace that entry's name, ids and
  GECOS, and under `unix_nss_info` its home and shell, or a group's name and gid, before it is staged, so a
  group's members take their users' names under the view. The bound entry's DN is the answer after `dn:`, past
  a space that a server may put there. The overrides are read a page at a time, and a view that is gone holds
  none.
- An override of an Active Directory entry, `:SID:`, is passed over, since no AD user is read through IPA.
- sssd's cache also finds an overridden entry by its first name and id, and the cache keys each entry once, by
  what the view gives it.
- sssd's lookup of an id by SID gives the id from before the view, and the cache gives the view's to every
  lookup. The FreeIPA suite of `truenas_ipa` holds sssd to that.
- The overrides go into a database of the mirror's own, keyed by the domain, the class and the lowered anchor
  that a derivation looks an entry's override up by, since a view is every entry of a search and no read holds
  a directory.
- A read clears the domain's overrides before it writes the view's first page, and at its end it keeps their
  SHA-256, in the order of their keys, with the domain's state.
- A read whose overrides changed, which the SHA-256 tells, derives the domain again though no entry did.
- A derivation runs only once every domain's read has ended. It refuses overrides whose SHA-256 is not the one
  that the state keeps, so it never uses part of a view or a mix of two.
- A generic LDAP entry keeps its `entryUUID`, RFC 4530, where the server keeps one, which is asked for by name
  since it is operational.
- A SID or a UUID that does not parse is an error.

## Building the store

- [`build`](src/build.rs) runs on the caller's loop and answers through a callback, never before the call that
  started it returns.
- The store holds two generations of its databases, and `meta` names the one that readers use.
- A build fills the other: it reads each domain whose `enumerate` holds, one after another, and each batch
  goes into a staging database as one run of each database that it fills, sorted by key.
- At the end of a domain each kept group is given its members, its own and those of every group nested in it
  at any depth, from what the domain staged, a group at a time.
- Once every domain is read the runs of each database are merged in the order of their keys into the
  generation, which is so written once and in order whatever order the directory gave its entries in, and with
  no more held than a chunk of the merge.
- The build then indexes the members of the groups as the generation holds them, so the index holds no entry
  that was passed over. It gives each member the number of a set of gids, and the members that the same groups
  list share one set.
- [`gid_sets`](src/gid_sets.rs) makes those sets as the groups are read. A set is a chain of links, each of
  which adds one gid to the set before it.
- A build holds about 32 MiB of members at a time. Where the groups list more, it reads the groups once for
  each range of names that fits, and the members of two ranges share no set.
- A build stages the links as they come to 2 MiB, 510 to a record, which fills a page of the store. Empty
  links fill up the last record of each batch, so that a link's number gives its record and its place there.
  It writes the sets and the members in batches of about that size too.
- The build then checks `verify` of each domain's users against its daemon through `truenas_nss`.
- Before another build can begin, one transaction names the new generation in `meta`, clears the last, keeps
  each domain's counts with its state and clears the mark that the mirror changed.
- A reader sees the last build or this one whole, and nothing is kept unless every domain was read and
  checked.
- The check compares a user's name and uid, and outside Active Directory its gid and GECOS too, since winbindd
  answers the GECOS and the primary gid of a user who has logged on from the logon that it cached.
- The check compares no home and no shell, since the domain's settings give those and the daemon's own
  settings may give others.
- Every step that touches the store runs on the loop's pool.
- Entries that share a name, an id, a SID or a UUID, within a batch or as the runs merge, are passed over and
  reported. None of them is served or listed among a group's members.
- No record holds a text with a NUL, so a build passes over an entry with one in a text, in its DN or in an
  attribute's name, reports it in the build's report and goes on. A derivation passes over an entry with one
  in a text.
- The read that meets an entry whose DN or attribute name holds one leaves it out of the mirror and takes out
  the entry that the mirror holds under its key. The derivation that follows that read reports it.
- A group with a NUL in a text is not served but still gives its members to the groups that it is nested in,
  and a member's name with one is left out of its group.
- A build holds a file of the store's directory locked, and a second build of the same store is
  `Error::Building`. A build lets the file go before its callback runs, whether it was kept or stopped, so a
  build that the callback starts is not refused.
- What a build that did not end left behind is cleared by the next.

## The mirror and the refresh

- The store keeps each domain's accounts and groups as its directory gave them, in a mirror beside the
  generations ([`mirror`](src/mirror.rs)), which a build does not clear.
- An entry's key, and a DN in a key, of 256 bytes or more is kept as its first 224 bytes and its SHA-256, so
  that a domain's DNS name fits before it in an LMDB key.
- A build reads each domain into the mirror and then derives the generation from it a batch at a time, through
  the readers' own conversions and the staging above.
- `refresh` reads a domain whole where the mirror holds no mark of it, where its server cannot go on from the
  mark, where its settings differ from those that it was last read under, which its state keeps as their
  SHA-256, or once `rebuild` seconds have passed since it was last read whole. A domain's state whose record
  does not decode counts as no state, so the domain is read whole.
- Where none of these holds, a refresh reads what changed since the mark. In Active Directory that is by the
  DC's update sequence numbers, on the same DC and under the same `invocationId`. In FreeIPA it is by
  `entryUSN` against the server's `lastusn`, and in a generic LDAP domain by `entryCSN`, from ten minutes
  before the last read began by the server's clock, which the newest `entryCSN` that the read saw tells, or by
  the cache's clock where that is earlier.
- An override of the ID view whose text holds a NUL is kept in the mirror, and the derivation passes it over
  and reports it.
- Once `presence` seconds have passed, a refresh walks the keys of each domain's entries into a stage database
  and takes out of the mirror what the directory no longer holds.
- An account deleted and made again under its name before that leaves the mirror two entries of one name,
  which the derivation passes over.
- A refresh that passes over entries or drops aliases for sharing a key in a domain that it did not check, and
  whose last kept derivation passed none over for that, runs once more with the check, which takes out the
  deleted entry and sets the domain's clock as any check does.
- Entries that go on sharing a key are then passed over and the rest is kept, and a later refresh that meets
  them again does not check again before its clock says so.
- A refresh derives the cache again only where the mirror changed, which an entry read again the same does
  not, where a read passed over an entry that the last derivation did not report, or where a domain's context,
  ID view or trusted CAs did, and otherwise keeps the last and reports the last derivation's counts and what
  it passed over.
- In FreeIPA domains and generic LDAP domains under RFC 2307bis, an entry put under its key with another DN
  leaves its old DN pointing to the entry, and a derivation follows a group's member DN through it to the DN
  that the entry has now, since a server need not change a group whose member it renames.
- A DN that an entry has now points nowhere, whichever of two entries that swap their DNs a read puts first,
  which an index of the entries' DNs tells.
- A whole read forgets the old DNs, and so does the removal of their entry. Only those domains keep the old
  DNs and the index, since a member found by GUID, as in Active Directory, or by name, as under RFC 2307,
  needs neither.

## Lookups

- [`Cache`](src/store.rs) answers by name, id, SID and UUID, and lists users or groups a page at a time: those
  after the last name of the page before, within a prefix.
- `Cache::gids_of` gives the gids of the groups that list a name among their members, in rising order and
  however many they are. It reads them from the index of members and reads no group.
- A group lists a user by the user's name as the cache serves it, and the name asked for must be that name
  exactly, whatever the domain.
- The gid of a user's primary group is among them only where that group lists the user.
- A SID of an Active Directory entry's history is a key of an index of its own, which a lookup by SID asks
  once the entries' own SIDs give no entry, as a DC resolves a SID of an account's history to the account
  ([MS-LSAT] 3.1.1.1.7). It asks only for a SID that no object that the build read holds as its own, served or
  not and user or group, and a build keeps the SIDs of the objects that it does not serve in an index of their
  own. The entry's own SID tells the caller which it matched.
- Two entries that hold one SID in their histories are passed over.
- Records are XDR, RFC 4506, whose definition is in the module's documentation.
- An entry's identifiers are a union on the kind of its directory, around the fields NSS gives, which every
  kind has.
- A SID is kept in the binary form of [MS-DTYP] 2.4.2.2, and is a key in that form.
- An entry's UUID, `Identity::uuid`, is its Active Directory `objectGUID`, its FreeIPA `ipaUniqueID` where
  that is the text of a UUID, or its `entryUUID`, and it is a key in the byte order of RFC 4122 §4.1.2. A DC
  gives a GUID with its first three fields little-endian, [MS-DTYP] 2.3.4.2, so the key holds them reversed,
  which is the order of the GUID's string, 2.3.4.3.
- Records are read strictly, with zero padding and no NUL in a text, and a record is decoded where the read
  transaction maps it.
- The store holds the version of its layout and the Unicode version of the standard library that folded its
  names, and another of either is refused when the cache is opened and again by each read.
- A build over a store of another version begins from an empty store, so a toolchain that moves Unicode reads
  every domain whole again.
- A read of a cache that a build of another version cleared or rewrote after it was opened is `Error::Stale`,
  and the cache must be opened again.
- A path where no build was kept, missing or an empty directory, is refused and left as it was.
- A name longer than 506 bytes, which leaves room in the 511 bytes of an LMDB key for the five before it in a
  run, is keyed by its start and its SHA-256, and a lookup of an empty name finds no entry.
- A user's name that a build stages under the RID of its primary group is cut the same way at 502 bytes, which
  leaves room for the RID.
- Each read looks the version and the live generation up in its own snapshot.
- `Cache::read` gives its closure a `Snapshot`, whose lookups and listings all answer from one build. Its
  entries are `User<&str>` and `Group<&str>`, whose texts borrow from the store. The functions of `Cache`
  itself each take a snapshot of their own and copy what they give.
- A listing of a `Snapshot` reads each entry as its iterator comes to it, and it ends behind the first error
  that it gives.
- A thread has one read of a store under way at a time, so a closure of `Cache::read` that asks the cache
  itself is refused.

### The case of a name

- A lookup by name takes a `Case`, and an entry of exactly the name asked for is the answer under each.
- `Case::Daemon` then matches as the daemon of the entry's domain does. winbindd finds an Active Directory
  name whatever its case. sssd matches a FreeIPA or LDAP name exactly under its default `case_sensitive`,
  which is off for its AD provider alone. FreeIPA lowers names as it writes them, but sssd still matches them
  exactly.
- `Case::Sensitive` matches exactly, and `Case::Insensitive` disregards case in every domain.
- A name is folded a character at a time by the case pairs of the Unicode version that the standard library
  follows, and two indexes keep each name behind the SHA-256 of its folded form.
- A capital lowers to the small letter that `UnicodeData.txt` gives as its lowercase, where the small letter's
  uppercase is the capital again and `SpecialCasing.txt` maps neither to more than one character, and every
  other character stays as it is. So İ, ẞ and the Kelvin, Ohm and Angstrom signs stay as they are.
- Served names and homes are lowered the same way.
- winbindd and smbd lower a name by the case pairs of Unicode 2.1.5, each of which the fold holds, so a name
  that smbd lowered finds its entry.
- winbindd keeps the capitals that Unicode cased later, such as Ș and Ț, so the cache serves `DOM\ștefan`
  where winbindd serves `DOM\Ștefan`.
- Several names that differ from the one asked for in case alone, where none is exact, are `Error::Ambiguous`.
- `Cache::user_by_name_matched` and `Cache::group_by_name_matched` also give a `NameMatch`, which says whether
  the entry's name or an alias is the name asked for, differs from it in ASCII case alone, or was found
  through the fold.
- A DC may hold two names that fold alike as two accounts, as a Samba DC holds "Ștefan" and "ștefan". So a
  server that answers by name answers a `NameMatch::Folded` match of an Active Directory entry only once a DC
  of the entry's domain resolves the name asked for to the entry's SID. Every DC matches ASCII case alike, so
  a `NameMatch::AsciiCase` match needs no DC.

### Aliases and other forms of a name

- A lookup by name finds a FreeIPA or generic LDAP entry by an alias as it finds it by its name, under each
  `Case` and in each form of the name, and gives the entry under its name.
- A listing gives each entry once, under its name.
- A name beats an alias, so an alias that is another entry's name is dropped and reported while both entries
  stay served.
- An alias that two entries share is dropped from both and reported, and so is an alias that holds a NUL.
- An entry that is passed over takes its aliases with it.
- A group's members stay as the directory wrote them.
- Each alias is a key of the folded index of its kind, which leads to the entry's name.
- A lookup by name also takes the other forms of a name that the domain's daemon takes, from what the build
  records of how each domain names its entries.
- winbindd takes `DOMAIN\name`, where `DOMAIN` is an Active Directory domain's NetBIOS or DNS name, and for a
  user `name@domain`, where `domain` is the domain's DNS name or realm, since the DC resolves that form as a
  user principal name. It splits a name at its first `\` and its first `@`.
- A bare name is the default domain's alone, since winbindd looks any other bare name up in the host's own
  SAM.
- sssd takes `name@domain`, where `domain` is the domain's name and follows the name's last `@`, and for
  FreeIPA `domain\name` too, but not for a generic LDAP domain.
- The domain is matched whatever its case, and the name as `Case` says.
- A form finds only an entry of the domain that it names.
- An explicit user principal name and FreeIPA's flat name are not held, so they find nothing.

## Certificates

- A domain whose section sets `certificates = yes` lets a TLS server find the user of a client certificate
  ([`certificate`](src/certificate.rs)).
- The domain's read adds each user's published certificates, `userCertificate` or `userCertificate;binary`,
  and in Active Directory its `altSecurityIdentities` and the CAs of the forest's NTAuth store. In FreeIPA it
  adds the CAs that its certificate store trusts for client authentication, which a host may read, and the CA
  of `cn=CAcert` only where the server has no certificate store.
- The generation keys each mapping to its user: a published certificate, and in Active Directory the issuer
  and serial number and the subject key identifier of KB5014754, written with the serial's bytes reversed and
  the issuer's RDNs in the order of its DER. It also keys the issuer and SID of [MS-PKCA] 3.1.5.2.1.3, whose
  SID must be the holder's own `objectSid`, as Microsoft's update that added it requires, so a value that
  names another account's SID is passed over.
- An issuer's value is read quoted, with a quotation mark in it doubled, or with the escapes of RFC 4514 §2.4.
- `Cache::user_by_certificate` parses a certificate with OpenSSL, refuses one that does not allow digital
  signatures and client authentication as sssd's default rule does, under which a certificate without the key
  usage extension allows every use of its key (RFC 5280 §4.2.1.3), and also maps by the SID that Active
  Directory's CAs write into a certificate.
- The issuer and serial number, the subject key identifier, the issuer and SID, and the SID decide, which
  [MS-PKCA] 3.1.5.2.1.5 counts as strong, and a published certificate maps only where none of them gives a
  user, since any user may publish a certificate on its own entry.
- A certificate that `altSecurityIdentities` gives to two users maps to no one, and so does one published on
  two users that nothing else maps, one that carries two SIDs, in its SAN URIs and the SID extension that its
  CA writes, and one whose SID is another user's.
- The weak forms are not used. Nor is SHA-1 of the public key, whose input [MS-PKCA] leaves open and whose
  hash is weak.
- An Active Directory user is mapped only from a certificate that a CA of the forest's NTAuth store issued
  itself, as the CA's name and key identifier and the certificate's signature show, since a CA beneath one of
  them is not trusted for logon. It does not otherwise check the chain, which the server checks against the
  `Cache::trusted_cas` of the domain of the user that it maps to.
- A member cannot read Active Directory's account state, so `Confirm` asks the domain's KDC by S4U2Self, as
  Windows' own TLS server maps a certificate.
- A FreeIPA read takes neither `nsAccountLock` nor `krbPrincipalExpiration`, so `Confirm` asks a FreeIPA
  domain's KDC the same way, which refuses a disabled user with `KDC_ERR_CLIENT_REVOKED`. It asks about the
  principal that the cache keeps for a user. A FreeIPA user's is its own, so a user whom the host's ID view
  renames is confirmed. An Active Directory user's is its `sAMAccountName` as the directory writes it, at its
  domain's realm, so a KDC that holds apart two names that fold alike finds the account. Where the cache keeps
  none, it asks about the account name at the domain's realm.
- `Confirm` counts `KDC_ERR_CLIENT_REVOKED`, `KDC_ERR_POLICY`, `KDC_ERR_NAME_EXP` and
  `KDC_ERR_C_PRINCIPAL_UNKNOWN` as refusals, keeps each answer for `refresh` seconds, and fails closed on any
  other error.

### FreeIPA's mapping rules

- A FreeIPA domain that reads certificates also reads the enabled rules under `cn=certmap`, which go into its
  context, and its users' `ipaCertMapData` and `mail` ([`certmap`](src/certmap.rs)).
- Where the domain holds rules, they map a certificate as sss-certmap(5) defines them and as sssd's IPA
  provider applies them, in place of the published certificate.
- The rules go by priority, and the first whose matching rule matches decides, even where its filter finds no
  one.
- A rule that names domains applies only where it names this one, and a rule that sssd refuses is passed over.
- Where every rule is refused, the published certificate maps again.
- A certificate reads as the rules see it. A name is the string that the manual page calls RFC 4514's, as
  OpenSSL's RFC 2253 printing writes it, with the attribute names of NSS, and a SAN template takes the last
  name of its kind.
- A mapping rule expands into an LDAP filter, whose values are escaped as sssd escapes them.
- A `{cert!digest}` template takes the digests that sssd lists, which are the names that OpenSSL registers for
  its digests, in either case, apart from the names of RSA signatures.
- The filter is evaluated against indexes of the attributes that the domain's rules compare: `ipaCertMapData`,
  `krbPrincipalName`, `krbCanonicalName`, `uid` and `mail`, and the published certificate.
- Each comparison follows the attribute's matching rule over ASCII values.
- Where the cache cannot decide as sssd would in one domain, the certificate maps to no one in any domain,
  since the user that the domain might give it and a user of another domain are two users. That covers:
  - a regular expression outside the dialect that the `regex` crate and glibc's POSIX matcher read alike;
  - a pattern whose meaning depends on the locale, over text beyond ASCII;
  - a pattern with an anchor, over text that holds a line feed, beside which glibc lets an anchor inside a
    pattern stand;
  - the iPAddress SAN, which sssd reads as raw bytes;
  - a filter of another attribute, or of substrings, presence or negation;
  - two rules of one priority that both match, between which sssd's choice is undefined;
  - a rule's entry with two values of its `cn`, its priority, its matching rule or its mapping rule, or with a
    priority that is no number, where sssd keeps the rules that it had.
- A certificate that sssd cannot read maps to no one too, such as one with an x400Address or ediPartyName SAN,
  two SIDs in its SID extension, or a serial number that is not positive.
- The key usage and extended key usage that `Cache::user_by_certificate` requires still apply.

## Tests

### Without a directory

- [`tests/config.rs`](tests/config.rs) holds every option of every kind, the defaults, and the refusals.
- Unit tests hold records to bytes written out by hand from RFC 4506 and [MS-DTYP] 2.4.2.2, a UUID's bytes to
  the example of RFC 4122 §3, a GUID that a packet carries to the UUID of its string, [MS-DTYP] 2.3.4.2 and
  2.3.4.3, the store's lookups and pages over a temporary environment, names longer than an LMDB key, the
  matching of case and the folded keys, how a lookup's name matched, a name's fold to the case pairs of
  Unicode, the forms of a name that the daemons take, and the naming and nesting rules.
- Unit tests hold the Active Directory mapping of groups, members, homes and shells, the search for the
  primary groups by SID, `min_id`, FreeIPA's entries with an id of 0, the entries named `root`, a FreeIPA and
  an Active Directory user's principal, the home and the shell that a domain gives its users, the aliases that
  the readers give, an ID view written to the mirror a page at a time, an override found by its key, a view
  that changed told by its SHA-256 and a view that its read did not keep whole refused, an empty member value,
  which names no member, a certificate that names two users, and the servers whose names go into a URI.
- Unit tests hold an Active Directory member to the entry of its GUID whatever DN its value gives, a member
  without its GUID refused, a domain's SID held to its trust's and to one domain, and an extended DN read as
  its DN with the rest of a value asked for with the search's controls, against a scripted directory.
- Unit tests hold the staging and the store to these:
  - members found by DN through nesting and a loop;
  - a member's gids through nesting and in the order of the numbers, for names that begin alike and for names
    longer than a key, with the index held to records written out by hand;
  - one set for the members that the same groups list, the same gids for each however few members a build
    holds at a time and however their keys sort, no gids for an empty name, and a member whose set is missing
    refused;
  - no gid of a group that is passed over, and none for a user that is;
  - a member's gids from the build that a snapshot is of, and none from a build before the last;
  - runs merged in order a record at a time;
  - an id that two entries share passed over in a batch and across batches, and so is a UUID;
  - an alias found under each `Case` and listed once;
  - a name that beats an alias, an alias that two entries share, and aliases that are not served;
  - a reader that sees the last build while one is under way, and a second build refused;
  - a snapshot that stays with its build when another is kept;
  - a change that the next build makes still marked after the last build's commit;
  - a reader refused once the store's version or the Unicode of its fold changes under it;
  - a reader refused while a build of another version has the store cleared;
  - a listing ended behind its first error;
  - a folded name whose record is cut off refused;
  - a build over another version begun from an empty store;
  - domains staged apart;
  - an entry with a NUL in a text, in its DN or in an attribute's name passed over;
  - an entry that comes back with a NUL in its DN taken out of the mirror;
  - what a read passed over reported by its own domain's derivation.
- One unit test holds a walk to batches that wait for the one being put, against a scripted directory whose
  pages come faster than a batch is put.
- [`tests/build.rs`](tests/build.rs) builds on a loop of its own a generic LDAP domain from a scripted
  directory, which takes a simple bind with the password of a secrets file and gives users a page at a time
  and a group's members in parts, and holds each user's gids to the groups that list it. A second domain that
  is not read whole names a server that is not there.
  Another test holds a read whose directory leaves a search unanswered to an end at the domain's timeout, and
  another the trusted domains of a joined domain that is not read passed over.
- [`tests/refresh.rs`](tests/refresh.rs) builds and refreshes a generic LDAP domain against a scripted
  directory that changes between runs and answers a read of changes by `entryCSN`.
- The refresh suite holds a change read from a server whose clock is years behind the cache's, a member's
  gids as the groups list it once a refresh has read them changed, a domain read whole under new settings, a
  domain under RFC 2307 that keeps neither the DN index nor an old DN through a move while one under RFC
  2307bis keeps both, an entry whose text or DN holds a NUL passed over and reported, a refresh run once more
  that reports what its first run passed over, a second `uid` and `cn` found as aliases until a refresh reads
  them gone, an account made again under its name taken out by one more run with the check, and entries that
  go on sharing a key passed over and checked once. Another test starts a build on another thread from the
  callback of a build that stopped at a read or at the check, and the second build is not refused.
- [`tests/memory.rs`](tests/memory.rs) builds 120,000 users and their groups from a scripted directory that
  makes each page as it is asked for, and holds what the build adds to the process's anonymous memory to 120
  MiB, which the users alone would pass. It is a binary of its own, so that no other test shares the memory it
  measures, and it skips under memcheck, which keeps its own.
- The build, refresh and memory suites need io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns their skip into a
  failure.
- [`tests/confirm.rs`](tests/confirm.rs) has `Confirm` ask a KDC of MIT Kerberos of its own about a FreeIPA
  domain's users, and holds a principal that may have no tickets, one that has expired and one that the KDC
  does not hold to refusals, and a user whom an ID view renames to a confirmation by the principal that the
  cache keeps for it. It needs the MIT KDC tools, and `TRUENAS_DS_REQUIRE_KDC=1` turns their absence into a
  failure.

### Against live directories

- The live suites of `truenas_ds_client` and `truenas_ipa` build the cache from their directories, with the
  settings their daemons run under, and compare every user and group with the daemon's answer. These are
  winbindd as an Active Directory member under `idmap_rid` and then under `idmap_ad`, for which the suite
  gives its own entries RFC 2307 attributes, sssd over the sssd suite's `slapd` under RFC 2307, and sssd with
  IPA's provider.
- The member runs with `winbind expand groups` deep enough to expand every nesting of its domain, so an Active
  Directory group's members are held to winbindd's, apart from computers, which the cache does not hold as
  users.
- sssd can give one member twice, so members are compared as sets.
- Each cached SID is held to winbindd's mapping or sssd's SID. The Active Directory suite holds its own
  entries' SIDs and GUIDs to the directory's, the FreeIPA suite its users' `ipaUniqueID` and SID, and the sssd
  suite the `entryUUID` that its LDIF gives each entry. Each suite finds those entries by their UUID, and the
  Active Directory suite has the DC find each by its UUID's text as the string of a GUID, [MS-ADTS]
  3.1.1.3.1.2.4.
- The FreeIPA suite builds from the joined host's key table, and holds the process's default credential cache
  to the ticket it held before the build. It finds the SMB service that its host added in the cache by each of
  the names that sssd gives it.
- The sssd suite builds again over TLS with a client certificate, whose subject alone may read the directory
  there.
- Each suite asks its daemon and the cache for a name in another case: winbindd and `Case::Daemon` find it,
  and sssd and `Case::Daemon` do not.
- The sssd suite's directory holds a user and a group named `root`, a user with that name beside its own and a
  group with a member of that name. sssd and the cache give neither the user nor the group by that name or by
  its id, and both leave that member out.
- The builds of the live suites set `verify = 0`, since those daemons answer at sockets of their own and NSS
  asks the system's.
- The Active Directory and FreeIPA suites then run one build with `verify` in a child that enters a mount
  namespace with the daemon's sockets at the system's path. That child runs outside memcheck, which does not
  follow `unshare`. The build passes, and it fails where the ids differ from winbindd's or where no sssd
  answers.
- Each suite gives its cache the home and the shell that its daemon serves, which are winbindd's templates in
  the Active Directory suite and `unix_nss_info` in the sssd and FreeIPA suites. The FreeIPA suite gives its
  sssd the cache's own home and shell as `fallback_homedir` and `default_shell`, for an entry that holds none.
- Each of those suites also finds every cached user and group again by its id and its SID, and the daemon
  gives the same name for each id.
- The Active Directory suite serves a user and a group whose names hold Ș under the small letter, finds each
  through the fold by the name that winbindd gives it, and gives it winbindd's id.
- The sssd suite and the Active Directory suite then change their directories and refresh.
- A refresh after no change keeps the last cache, a refresh holds a removed entry until it checks for
  removals, and the refreshed cache equals a new build entry for entry.
- The Active Directory suite also renames the RDN of a member of its group, which Samba records on the member
  alone, and changes an account's name. It then makes new accounts at the renamed member's old DN and at a
  deleted member's DN, which the group still does not take in.
- Each suite then publishes a certificate it makes on a user and maps it.
- The Active Directory suite puts the CA that makes its certificates in the forest's NTAuth store while it
  maps them, and takes it out again. It also maps by issuer and serial a certificate that another user
  publishes too, by subject key identifier, by issuer and SID and by SID, passes over an issuer and SID that
  names another user's SID, refuses a weak mapping, holds the CAs to NTAuth's, and has `Confirm` refuse a
  disabled and an expired user and find the user whose name holds Ș by its own account name, against Samba and
  Windows.
- The FreeIPA suite holds that the host reads the CAs of the certificate store. Before sssd starts it adds
  rules of its run, each over an issuer of the run's own, and its mapping step holds the cache to sssd's
  lookup of the users of a certificate. That covers `ipaCertMapData`, `mail`, an LDAPU1 template, a rule
  outranked by priority, a rule of another domain, a disabled rule, two users that one rule finds, a published
  certificate through the default mapping, and a certificate that no rule matches. `Confirm` refuses the
  disabled and expired users there.
- The sweeps take the rules of earlier runs.
