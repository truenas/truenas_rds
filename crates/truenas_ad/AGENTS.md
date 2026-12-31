# `truenas_ad`

Active Directory's client side, written from Microsoft's Open Specifications. Samba's source is read for
behaviour that they leave open. The crate links no C of its own and forbids `unsafe`. It is split as
`truenas_ldap` is. The ping, the locator's decisions, the filters, attributes and readers of entries, the
schema table and `Sid` need no I/O and are always there. The `client` feature, on by default, adds the drivers
in [`client`](src/client/mod.rs), which run on a loop of `truenas_rds_common` and answer through callbacks.
The `cache` feature, on by default, adds the cache of DCs.

The crate knows Active Directory's client protocols and nothing above them. Which domain, which flags a
consumer needs, and what to do with the DC found are the consumer's.

## The locator

- [`Search`](src/locate.rs) decides which records to look up and whom to ping, and [`Pings`](src/locate.rs) is
  one round of pings.
- A driver supplies the time, the message id and the lookups, so neither reads a clock or a socket.
- [`client::Locator`](src/client/locator.rs) drives them on a loop. Together they find a domain controller as
  [MS-ADTS] 6.3.6 describes.
- The records it looks up follow the flags needed, as [MS-NRPC] 3.5.4.3.1 has it: `_ldap._tcp.pdc._msdcs`
  where PDC is needed, which a site has none of, `_ldap._tcp.gc._msdcs` of the forest that the domain asked
  for names where GC is, `_kerberos._tcp.dc._msdcs` where KDC is, and `_ldap._tcp.dc._msdcs` otherwise, each
  of the domain or under a site's `_sites`, through `truenas_dns` on the loop.
- The addresses of the targets that a reply gave none are looked up there too, all at once, and the targets
  keep the order of RFC 2782.
- The locator pings each target, a moment after the last, at the port of an LDAP record, and at the LDAP
  ping's port 389 of [MS-ADTS] 3.1.1.3.1.11 for a GC's record or a KDC's, whose ports are their services',
  3268 and 88.
- A test points the ping at a port of its own with `set_ping_port`.
- Each ping goes over a UDP socket of the loop's that is connected to its target, and the locator takes the
  first logon response with the flags asked for.
- A reply from any other address is not read, and a target that the kernel reports unreachable is given up on
  at once.
- A reply that names another domain as the DC's own is not taken, since [MS-ADTS] 6.3.3.2 has a DC answer for
  the domain that the ping names, and a name compares whatever its case and with or without a final dot.
- A round gives its sockets back when it ends.
- A ping that finds the loop's UDP sockets all in use waits for one, in its round's order, until the round
  ends.
- A DC that the records give twice is pinged once.
- The round's timeout runs from its last ping, so every target is pinged whatever the stagger, and a round
  that has ended stays over.
- A signal does not end the wait.
- A failure to read a site's records gives way to the domain's, since a site is a preference.
- `ping` returns a DC's reply whatever its form, a paused DC's and one about an unknown user among them.
- When no site was asked for, and the DC found says that the client is in another site and that it is not the
  closest, the DCs of the client's site are tried first.

### The ping that a round sends

- Each round sends the ping that `Search::ping` gives, as the locator of [MS-NRPC] 3.5.4.3.1 sends it.
- It asks for NETLOGON_NT_VERSION_5EX with AVOID_NT4EMUL, which has a DC answer an LDAP ping that it would
  otherwise ignore.
- `set_host` puts the client's NetBIOS name in it as `Host`.
- `set_next_closest` is the P flag. It sets WITH_CLOSEST_SITE, and a search that turns to the client's own
  site then tries the next-closest site that the DC named before the domain's DCs.
- `find_with` takes a `Wanted`. Its `prefers` are flags that a DC had better have: within one round a DC with
  them is taken over one with only those needed, which is held until the round ends. Its account goes into the
  ping as `User` and `AAC`, the AAC in the account bits of [MS-SAMR] 2.2.1.12, and a DC that does not hold the
  account answers that the user is unknown, which [MS-ADTS] 6.3.3.2 has it do for a disabled account too. A
  search in which a DC answered so and that finds no DC ends with `Error::UnknownAccount` rather than
  `Error::NoDomainController`, as [MS-NRPC] 3.5.4.3.1 has the locator return ERROR_NO_SUCH_USER.
- `find_by_guid` looks a domain up by the record `_ldap._tcp.<GUID>.domains._msdcs.<forest>` of [MS-ADTS]
  6.3.2.3, which it keeps through a rename. Its pings name the GUID in place of the domain, a reply counts
  only where it gives the same GUID, and the cache is neither asked nor told.

## The cache of DCs

- [`cache::DcCache`](src/cache.rs) keeps DCs in two tables of a `truenas_dns` cache, which the processes of a
  host share.
- The locator's answer for a domain is kept for fifteen minutes under the DNS name that was searched, and only
  where the reply names that domain as its own.
- The answer is kept as the DC's address and the reply of [MS-ADTS] 6.3.1.9 that `Netlogon::encode` writes,
  each name whole, with the options under which it decodes back to itself.
- A name that a reply gives for itself, its NetBIOS name among them, keys nothing, since a DC that answers for
  one domain must not be found for another.
- The DC that a client used is kept for 900 seconds and the DC that joined this host to the domain for an
  hour, as addresses.
- Each entry starts with the version of its layout, and an entry of another version is not read.
- A locator with a cache pings the DCs of its cache in one round before it looks up any SRV records, the DC of
  a join first, then the DC last used and the DC last found. One that answers as asked is taken if it is in
  the site asked for, or where none was asked if it does not place the client in another site.
- A DC of that round that could not be reached, or that gave no reply in the timeout after its ping, is
  forgotten from every entry that names it. One whose wait another DC's reply cut short was only slower and is
  kept.
- What the locator keeps and forgets is written on the loop's pool, and the search goes on once it is written.
- Where no DC of the cache is taken, the search goes on from the SRV records, and the DC that it finds is
  kept.
- A DC that the cache gave is not kept again, so its entry runs out and a later search reads the records anew.
- `rediscover` passes the cache by and keeps what it finds.

## The LDAP ping

- [`ping`](src/ping.rs) encodes the LDAP ping of [MS-ADTS] 6.3.3 and decodes its reply without I/O.
- The request and the reply are messages of `truenas_ldap`'s codec.
- The request's constructed elements take lengths of four bytes, as Windows writes them, so the example of
  6.3.3 comes out byte for byte.
- The reply is the NETLOGON_SAM_LOGON_RESPONSE_EX of 6.3.1.9, whose names are compressed with pointers counted
  from its start, 6.3.7.
- A DC that finds the filter invalid answers with no attributes, 6.3.3.3.
- The reply's forest, domain and host must be DNS names, since they go into DNS queries and LDAP URLs.
- A site that is not one DNS label is taken as no site, since a site goes into an SRV name as one label.
- `Sid` is the SID of `truenas_rds_common`, which the crate re-exports.

## Accounts, groups and trusts

- [`Account`, `Group` and `Trust`](src/directory.rs) give the filters and the attributes that find and read
  them, and read their entries.
- [`client::Directory`](src/client/directory.rs) reads them through a connection on the loop, bound as whoever
  reads.
- An account's lockout and the expiry of its password are the bits of `msDS-User-Account-Control-Computed`,
  [MS-ADTS] 3.1.1.4.5.17, and a user's groups are `tokenGroups`, 3.1.1.4.5.19. The DC works both out as it
  answers, and gives them only to a search of the entry itself.
- An attribute that an account's state rests on and that the DC does not give is an error, and so are the
  `tokenGroups` that a DC with no global catalog leaves out.
- A DC gives `tokenGroups` in ranges of MaxValRange values unless its dSHeuristics say otherwise, [MS-ADTS]
  6.1.1.2.4.1.2, and `token_groups` reads the ranges after the first.
- `token_groups_without_gc` reads `tokenGroupsNoGCAcceptable`, which a DC gives whether or not a global
  catalog answers it and may then leave the groups of other domains out of. The AD suites hold it to
  `tokenGroups` for a DC that a global catalog answers.
- A password that must be changed at the next logon is one set to zero or never set, except for an account
  that logs on with a smartcard, whose password never expires, or that is a trust account, as 3.1.1.4.5.17
  exempts them.
- A name goes into a filter escaped as RFC 4515 §3 has it.
- A trust lets this domain's accounts into the trusted domain where its `trustDirection` holds
  TRUST_DIRECTION_INBOUND, [MS-ADTS] 6.1.6.7.12, in which the trusted domain trusts this one.
- A trust whose `trustAttributes` hold TRUST_ATTRIBUTE_FOREST_TRANSITIVE, 6.1.6.7.9, is to another forest's
  root, and its `msDS-TrustForestTrustInfo` lists that forest's domains, [MS-ADTS] 6.1.6.9.3.
- `forest_domains` reads that value: a version of 1, a count, and records of a length, flags, an eight-byte
  timestamp, a type and data, every number four bytes little-endian and nothing padded. A domain's record
  holds its SID, DNS name and NetBIOS name, each after its length, as the IDL of a reference implementation
  lays them out where the document leaves the widths open.
- A top-level name's record and an exclusion's hold the name after its length.
- The forest routes a domain, which `enabled` says, only where an enabled top-level name holds its DNS name,
  no disabled top-level name and no enabled exclusion holds it, and neither its record nor the record of a
  domain above it is disabled for SIDs, as [MS-ADTS] 6.1.6.9.3.2 gives the flags of each record.
  `netbios_enabled` is also false where only the record's NetBIOS name is disabled.
- A value with bytes to spare is refused.
- `ForestMember` is a domain of this forest, the `crossRef` under `CN=Partitions` of the configuration naming
  context whose `systemFlags` hold FLAG_CR_NTDS_NC and FLAG_CR_NTDS_DOMAIN, and
  `client::Directory::forest_members` reads them.

## Changes since a cookie, and notifications

- `Directory::dirsync` reads a page of the changes since a cookie with the DirSync control of [MS-ADTS]
  3.1.1.3.4.1.3, whose flags go out as the 32-bit signed INTEGER that their bits make. A page is of 1 MiB at
  most, the least MaxBytes that a DC takes.
- The AD suites have an administrator read every user, add and delete one, and read again from the cookie, and
  the deleted user comes back as deleted.
- Under LDAP_DIRSYNC_OBJECT_SECURITY a member's machine account gets no deleted objects from Samba or from
  Windows, and without that flag it is refused, so DirSync cannot show the cache its deletions. The cache's
  refresh keeps its presence walk.
- `Directory::watch` streams the changes to an object, or to those within a scope of it, with the change
  notification control of [MS-ADTS] 3.1.1.3.4.1.9, whose filter must be `(objectClass=*)`. Each entry holds
  the attributes asked for as they now are, which need not be those that changed.
- The AD suites watch a user, change it until the change comes through, since a DC may deliver a notification
  seconds later, and abandon the watch.

## The schema table

- [`schema`](src/schema.rs) is the table of the attributes that the workspace reads, each with the syntax of
  [MS-ADTS] 3.1.1.2.2.2 that its definition gives it, declared with `truenas_ldap`'s `attribute_types!`. A SID
  decodes from its binary form and a GUID from its 16 bytes.
- A FILETIME and a word of flags decode from decimal text, the flags as a signed 32-bit number whose top bit
  is a flag.

## Computer accounts

- [`computer`](src/computer.rs) is a computer's account, without I/O.
- `Computer` names the account. Its name is 1 to 15 letters, digits and hyphens. Its DNS name is in the
  domain, and its container is given.
- Its entry holds the six attributes that [MS-ADTS] 3.1.1.5.2.2 lets a requester give who creates the account
  through its quota of machine accounts:
  - `objectClass` computer;
  - `sAMAccountName`, the name and `$`;
  - `userAccountControl` WORKSTATION_TRUST_ACCOUNT;
  - `dNSHostName`;
  - the `HOST/` and `RestrictedKrbHost/` SPNs of both names;
  - the password.
- `Computer::settings` are the changes that set what the entry leaves out. They are the UPN
  `host/<DNS name>@<realm>` and the operating system where asked, and the aliases' DNS names and SPNs.
- `Computer::enctypes_change` sets `msDS-SupportedEncryptionTypes`, which holds the AES bits of [MS-KILE]
  2.2.7 unless the caller gives others.
- `unicode_pwd` is the password in quotation marks as UTF-16LE, [MS-ADTS] 3.1.1.3.1.5.1.
  - It is written once into a buffer of its final length, so no other copy of the password is left in freed
    memory.
  - A change by the account is a delete of the old value and an add of the new.
  - A reset by an administrator is a replace.
  - A DC takes either only over a sealed connection or TLS.
- `Computer::salt` is the salt of [MS-KILE] 3.1.1.2. `Computer::principals` are the principals of the
  account's key table: the account, and `host/` with each name.
- `computer::user_salt` is the salt that 3.1.1.2 gives a user account's keys. Its name is that of the
  account's UPN where it has one, the part before the last `@` with every `/` dropped, and the
  `sAMAccountName` where it has none. An account renamed since its password was set keeps its old salt, and so
  does an administrator whose password dates from before the server was a DC, salted with the server's own
  name. `truenas_krb5::etype_info` reads the salt that the KDC holds.
- `enctypes::keys` gives the enctypes whose keys an account of the given bits holds, those of AES-SHA2 from
  RFC 8009 among them.
- The domain's Computers container is the well-known object of [MS-ADTS] 6.1.1.4.
- `Computer::set_aliases` gives the computer NetBIOS aliases. Each gets the SPNs that the computer's name has,
  and its DNS name in the domain goes in `msDS-AdditionalDnsHostName`, [MS-ADTS] 3.1.1.5.3.1.1.3. Samba's join
  writes `HOST/` for each alias and its DNS name. The key table's principals add `host/` with each. An alias
  whose DNS name is the computer's own is refused, by either setter, since the account's SPNs would hold it
  twice.
- `computer::container` reads an organizational unit as Samba's `net ads join` reads `createcomputer`. A DN is
  taken less the spaces around its separators that RFC 4514 §3 lets a reader drop. It is read as a server
  writes one, with a backslash allowed before a character that needs no escape. It is given back in the form
  of RFC 4514 §2, so `OU=Lab\?` becomes `OU=Lab?`. `Computers` is `CN=Computers`, and `A/B` is `OU=B,OU=A`
  under the base. Each name of a path is the unit's name as it is, which is escaped as RFC 4514 §2.4 requires,
  where Samba passes a path's names on as they are written.
- `ComputerAccount` reads an account back with `msDS-KeyVersionNumber`, the version of its keys, which the DC
  works out as it answers.

### Joining, rejoining and leaving

- `client::Directory` also creates, changes and deletes a computer's account: `join`, `rejoin`,
  `set_enctypes`, `add_spns`, `remove_spns`, `reset_password`, `change_password`, `disable` and `leave`.
- `join` adds the account with the six attributes alone that [MS-ADTS] 3.1.1.5.2.2 lets a requester give that
  creates it through its quota of machine accounts, and then sets the UPN and the operating system with a
  modify where they are given. A refused modify fails the join and leaves the account for the caller to keep
  or remove.
- `set_enctypes` sets the account's enctypes on a connection bound as the machine once it holds its keys,
  since a DC lets an account write its own enctypes and refuses them to the creator of an account that a quota
  made. After a join, that connection goes to the DC that the join wrote to, and the bind's ticket for that
  DC's `ldap` service comes from the same DC as the KDC, since a DC that the new account has not yet reached
  refuses it.
- `truenas_krb5::service_ticket_at` gets that ticket into the machine's cache, where the bind finds it and
  asks no other KDC.
- A computer's DNS name may differ from its name, as `Computer::set_dns_host_name` gives it, and its SPNs and
  UPN follow it.
- `rejoin` takes over an account that exists, and it requires one that the caller or a principal it trusts
  made, since the creator of an account keeps the rights to change it. It takes the account as read, and of
  its `userAccountControl` it changes only the disabled bit and the bits of the account's type, so its
  delegation and key credentials stay as they are, [MS-ADTS] 2.2.16. A first modify sets the UPN and the
  operating system where they are given. A second then sets the password and leaves out the UPN, the operating
  system and the enctypes, which a DC may refuse to the creator of an account that a quota made. Where the DC
  refuses either modify, the rejoin fails and the account keeps its old password.
- A caller that rejoins as a principal that may not write the UPN or the operating system leaves them out, as
  with a join. The enctypes are left to `set_enctypes`, as for a join.
- `leave` deletes with the tree delete control of [MS-ADTS] 3.1.1.3.4.1.15, so an account that holds other
  entries goes with them.
- A password in a request is burned once the request is sent.
- The add of a join keeps to the computer's own SPNs, and the aliases' SPNs and DNS names go in the modify
  after it, with the UPN and the OS.
- A rejoin gives the account the SPNs that it holds and the computer's, a name compared whatever its case, so
  that one set for another service or host stays. It replaces `msDS-AdditionalDnsHostName` only where the
  computer has aliases.
- `move_computer` moves an account into a container with a ModifyDN of RFC 4511 §4.9 that keeps its RDN, as
  Samba moves a rejoined account into the organizational unit that it was asked for. An account that is there
  already stays, since the DNs are compared as Active Directory compares them, whatever their case.
- `clock_offset` gives the DC's clock less this host's, from the root DSE's `currentTime`, [MS-ADTS]
  3.1.1.3.2.2, as `net ads info` reads it, and `current_time` parses that Generalized Time.
- The leap second of RFC 4517 §3.3.13, second 60, is the first second of the next minute.

## Tests

### Without a domain controller

- [`tests/ping.rs`](tests/ping.rs) holds the request to the example of [MS-ADTS] 6.3.3. The example's network
  payload reads 0x66 for the ninth byte of `DnsDomain`, where its own text says `n`, and the test follows the
  text. It holds the reply and SIDs to bytes written out by hand, and runs the decoders over a hostile corpus.
- [`tests/dc_cache.rs`](tests/dc_cache.rs) holds the cache's entries to bytes written out by hand, each
  lifetime to its second, a reply for another domain to not being kept and an entry of another version to not
  being read.
- [`tests/locate.rs`](tests/locate.rs) drives the search and its rounds by hand, with no I/O, and holds a
  reply for another domain to not being taken.
- [`tests/extended_dn.rs`](tests/extended_dn.rs) holds the extended DN to the example of [MS-ADTS]
  3.1.1.3.4.1.5 and the control to a `Flag` of 0.
- [`tests/locator.rs`](tests/locator.rs) runs the locator on a loop against a scripted nameserver and scripted
  DCs on loopback ports. It covers a DC without a flag asked for, a silent one, an unreachable one, the
  client's own site, a signal during a ping, and more rounds than the loop has sockets. It needs io_uring, and
  `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure.
- [`tests/directory.rs`](tests/directory.rs) holds the escaping, the filters and entries of accounts, groups
  and trusts as a DC writes them, and what an account's attributes say, with no directory.
- [`tests/schema.rs`](tests/schema.rs) holds each syntax to values written out by hand from [MS-ADTS]
  3.1.1.2.2.2.
- [`tests/scrub.rs`](tests/scrub.rs) runs a join, a rejoin, a reset and a change against a scripted DC under
  an allocator that zeroes each block that it makes. It holds every buffer of bytes that the test's thread
  frees to holding no part of a password, and each password's value to its final length.
- [`tests/machine.rs`](tests/machine.rs) runs the join step's bind as the machine against a scripted DC and a
  realm of MIT Kerberos of the suite's own. The suite's configuration names a port where nothing listens as
  the realm's KDC, and the realm's KDC is named as the DC of the join. The scripted DC accepts the machine's
  bind and takes the enctypes that it sets. The suite needs the MIT KDC tools, and `TRUENAS_AD_REQUIRE_KDC=1`
  turns their absence into a failure. It needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns that skip into
  a failure.

### Against a domain controller

- [`tests/samba_ad.rs`](tests/samba_ad.rs) provisions a Samba AD domain controller as `truenas_ds_client`'s
  suite does, with a user in each state an account can be in. It finds the DC through its DNS and the LDAP
  ping, and reads the users back over LDAP bound with Kerberos. It needs root, `unshare`, `mount`, `ip`, and
  Samba's AD DC with its provisioning data; `TRUENAS_AD_REQUIRE_SAMBA_AD=1` turns its skip into a failure.
- [`tests/active_directory.rs`](tests/active_directory.rs) runs against the domain controller that
  `TRUENAS_DS_AD_SERVER` and the variables beside it name, as `truenas_ds_client`'s suite takes them. It
  writes only computer accounts, two users and two organizational units whose names carry the run's tag, and
  it deletes them, also when a step fails. It pings the controller, locates a DC through the controller's DNS,
  and reads what [MS-ADTS] 6.1.1.6 puts in every domain. It holds each row of the schema table to the
  `attributeSyntax` of the DC's own schema.
- The Active Directory suite reads the root DSE, which lists the DirSync and notification controls, and parses
  the DC's whole subschema, whose sAMAccountName and repsFrom it holds to [MS-ADA3]. The subschema comes in
  one frame of more than 64 KiB, so that step skips under memcheck.
- Where `TRUENAS_DS_AD_CA` names the PEM file of the authority that issued the controller's certificate, or
  `TRUENAS_DS_AD_SAM_LDB` names a Samba DC's database, beside which Samba makes its own authority as
  `tls/ca.pem`, as in CI's Samba job, the suite binds with GSSAPI over `ldaps://` and reads back that it is
  bound as the administrator. Samba's default `ldap server require strong auth = yes` refuses a SASL bind over
  TLS without the channel binding of TLS, so the step fails where a GSSAPI bind sends none. Without either
  variable the step is ignored. Without a controller it skips, and `TRUENAS_AD_REQUIRE_AD=1` turns that skip
  into a failure.
- CI's `directory` job runs both with their gates set, the second against its Samba DC. A change to what the
  second covers also runs it against a Windows one.
- The AD suites ask for an account that the DC holds and one that it does not, find the domain by its GUID,
  and send `Host` and WITH_CLOSEST_SITE, against Samba in CI and the Windows lab.

### The join step

- [`tests/join`](tests/join/mod.rs) is the `join` step of both suites. It finds the Computers container and
  joins an account, then gets tickets at that DC, named as the KDC, as the account and as its UPN. The tickets
  come from a key table that `Keytab::rotate` writes at the DC's kvno under the salt of [MS-KILE] 3.1.1.2.
  Each bind as the machine gets its initial ticket and its ticket for the DC's `ldap` service at that DC
  before it binds.
- The account has two aliases, and an administrator's ticket for `host@` each alias's DNS name is accepted
  with the key table.
- The step adds an SPN and rotates the password. It holds the kvno to the next, gets a ticket from the new key
  and is refused one from the old. It disables the account and is refused a ticket.
- The step rejoins the computer without its aliases, which keeps the SPN and the aliases' names and SPNs. The
  rejoin writes the operating system in a modify before the one that sets the password. The step then removes
  the SPN and leaves.
- The Samba suite changes the password as the machine, because its rig sets no minimum password age.
- The Active Directory suite resets it as the administrator, because a domain's minimum age refuses a fresh
  account's own change.
- The Active Directory suite names its accounts, users and organizational units with a prefix of its own and
  the run's tag. It first deletes those of that form that are an hour or more old, which an earlier run left.
- The key tables take their enctypes from the account's bits.
- The Active Directory suite also derives the administrator's keys under the salt that the KDC gives and gets
  a ticket with them.
- The Active Directory suite then holds the DC's clock to within the skew that Kerberos allows. It makes the
  organizational units of a path, moves an account into them and back, and is not moved when it is there. The
  inner unit's name holds a `?`, which a Samba DC writes as `\?` in the DNs that it gives. The account is
  moved on from the DN that the DC gives for it.
