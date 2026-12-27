# Working in this repo

## Workspace

Virtual workspace, no umbrella crate. Its members are the directories under `crates/`. A member takes
another only where it builds on it, and a consumer depends on the ones it wants. Crate names use
underscores.

An application runs one loop per reactor thread. Each client in the workspace runs on a loop that its caller
passes in, and no library makes a loop of its own. The loop and its constructor live in `truenas_rds_common`,
and `truenas_dns` and `truenas_ldap` re-export them.

Code that more than one crate needs and that no protocol owns lives in `truenas_rds_common`, or in
`truenas_testkit` where only tests need it. Both are MIT. Nothing in either may draw on the design of a GPL
source. Each git dependency is pinned once, in `[workspace.dependencies]`.

Cryptography comes from OpenSSL, libkrb5 or libgssapi, and nothing in the workspace implements a primitive of
its own. That covers hashes, MACs, ciphers, key derivation, signatures and the random bytes that a key or a
password is made from.

A format that the workspace defines for itself stays at version 1 until its first release. Changes to its
layout before then do not change its version.

Edition 2024 and `rust-version = "1.100.1"` are set once in
`[workspace.package]`; members inherit both. Lints come from
`[workspace.lints.rust]`, with `lints.workspace = true` in each member.
`Cargo.lock` is committed. rustfmt uses `max_width = 110`.

`unsafe_code` is `deny`, not `forbid`, so an FFI crate can lift it per module
with `#![allow(unsafe_code)]`. Every `unsafe` block carries a `// SAFETY:` note
naming the invariant it relies on. A crate with no FFI sets
`#![forbid(unsafe_code)]` at its own root instead.

## Licensing

`truenas_ad`, `truenas_ds_cache`, `truenas_ds_client`, `truenas_ipa`,
`truenas_ldap` and `truenas_netlogon` are GPL-3.0-or-later, and each sets
`license` in its own manifest. [`COPYING`](COPYING) holds the text. Their design
draws on the sources of Samba and sssd, which are GPLv3. A file that takes code
from either keeps that code's copyright lines.

The other members are MIT and inherit `license.workspace = true`.
[`LICENSE`](LICENSE) holds the text. An MIT crate does not depend on a GPL
crate.

Each source file, manifest, and workflow opens with a two-line SPDX header, so
the license and its holder travel with the file rather than only with the
repository:

```rust
// SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
// SPDX-License-Identifier: MIT
```

A file of a GPL crate names `GPL-3.0-or-later` instead. `#` replaces `//` in
TOML and YAML. The copyright line matches `LICENSE` verbatim; keep the two in
step. A new file gets the header when it is created. Prose files
(`README.md`, `AGENTS.md`, `CLAUDE.md`), `LICENSE` and `COPYING` do not carry
one.

## Documentation and comments

Rust source carries no comments apart from these:

- the SPDX header;
- the doc of each item that `missing_docs` requires one for, which is the public API and the root of each
  test suite;
- a `// SAFETY:` note on each `unsafe` block;
- in tests, the section of the specification that a test follows, and the names of the fields over bytes
  written out by hand.

Delete any other comment rather than reword it. Manifests, workflows and `valgrind.supp` keep their comments
that say why something is there.

What remains is terse and factual. No marketing, no persuasion, no weighing the design against alternatives
that were not chosen.

- A doc says what the signature does not, such as the contract, the units and what is refused. It does not
  restate the item's name or type.
- State a constraint as a requirement, not as the consequence of violating it.
- A `// SAFETY:` note gives only the reason that the block is sound.
- Do not reference other repositories, earlier implementations, or defects in them. This is green-field
  code and reads as such.
- Do not name a consumer of the crate.
- Use plain words.
- Keep each thought in one complete sentence rather than breaking it into short sentences or fragments.
- Do not glue separate thoughts into one sentence with commas, colons or semicolons.
- Leave out asides, history and figures from a single run.
- Wrap code, comments and Markdown at 110 columns.

## Testing

Cover the public API surface as closely as is reasonable. Test this
workspace's own decisions — copying, lifetimes, locking, error classification,
wire layout — and take the correctness of what it binds to or depends on as
given.

Expected values come from the specification, written out by hand. Do not
capture them from a run of the implementation: a test built that way only
proves the code still does what it did, not that it does the right thing.

A suite that can skip must be able to fail instead, under an environment
variable CI sets. A skip must never be able to read as a pass.

A live suite runs its steps as the named checks of `truenas_testkit`, so that a log names each step that ran,
failed or could not run. A step, a test or a suite that cannot run prints as `ignored` with its reason.
A test that cannot run under memcheck asks `truenas_testkit::under_memcheck`, which panics where
`TRUENAS_REQUIRE_NATIVE=1` says that the run is native. CI sets it in every job and step that
runs tests without valgrind, so such a skip can fail.

## Memory safety

Every crate runs its suites under valgrind memcheck in CI, through
`CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`, apart from two suites that
the Verification section names. A crate that forbids `unsafe` still runs the
unsafe code of the standard library and of its dependencies, and a live
suite drives the bindings along paths that their own suites do not. Only
`definite` leak kinds count as errors: a process-lifetime static is reported
as possibly lost and is not one. `--trace-children=yes` follows a suite's
re-executed children — the Kerberos and LDAP suites run their cases there,
and the Active Directory suites make their calls there — while the programs
a suite starts and does not test are skipped: they are not memcheck-clean.
Valgrind runs one thread at a time, and `--fair-sched=yes` gives each thread
its turn in order. Without it a thread can wait for seconds, so a scripted
server would miss the timeout of the client on the loop that waits for it.

## Implementing a published standard

When a crate implements a specification:

- Fetch the specification and test against it clause by clause, with each test
  naming the section it comes from.
- Reproduce any worked example the document gives, byte for byte.
- Read the reference implementations for behaviour the document leaves open and
  for the error conventions they use. Record what they establish in the crate's
  documentation, not what they are called or where they live.

## `truenas_ad`

Active Directory's client side, written from Microsoft's Open Specifications. Samba's source is read for
behaviour that they leave open. The crate links no C of its own and forbids `unsafe`. It is split as
`truenas_ldap` is. The ping, the locator's decisions, the filters, attributes and readers of entries, the
schema table and `Sid` need no I/O and are always there. The `client` feature, on by default, adds the drivers
in [`client`](crates/truenas_ad/src/client/mod.rs), which run on a loop of `truenas_rds_common` and answer
through callbacks. The `cache` feature, on by default, adds the cache of DCs.

[`Search`](crates/truenas_ad/src/locate.rs) decides which records to look up and whom to ping, and
[`Pings`](crates/truenas_ad/src/locate.rs) is one round of pings. A driver supplies the time, the message id
and the lookups, so neither reads a clock or a socket.
[`client::Locator`](crates/truenas_ad/src/client/locator.rs) drives them on a loop. Together they find a
domain controller as [MS-ADTS] 6.3.6 describes. The records it looks up follow the flags needed, as
[MS-NRPC] 3.5.4.3.1 has it: `_ldap._tcp.pdc._msdcs` where PDC is needed, which a site has none of,
`_ldap._tcp.gc._msdcs` of the forest that the domain asked for names where GC is, `_kerberos._tcp.dc._msdcs`
where KDC is, and `_ldap._tcp.dc._msdcs` otherwise, each of the domain or under a site's `_sites`, through
`truenas_dns` on the loop. The addresses of the targets that a reply gave none are looked up there too, all at
once, and the targets keep the order of RFC 2782. It pings each target, a moment after the last, at the port
of an LDAP record, and at the LDAP ping's port 389 of [MS-ADTS] 3.1.1.3.1.11 for a GC's record or a KDC's,
whose ports are their services', 3268 and 88. A test points the ping at a port of its own with
`set_ping_port`. Each ping goes over a UDP socket of the loop's that is connected to its target, and the
locator takes the first logon response with the flags asked for. A reply from any other address is
not read, and a target that the kernel reports unreachable is given up on at once. A reply that names another
domain as the DC's own is not taken, since [MS-ADTS] 6.3.3.2 has a DC answer for the domain that the ping
names, and a name compares whatever its case and with or without a final dot. A round gives its sockets
back when it ends. A ping that finds the loop's UDP sockets all in use waits for one, in its round's order,
until the round ends. A DC that the records give twice is pinged once. The round's timeout runs from its last
ping, so every target is pinged whatever the stagger, and a round that has ended stays over. A signal does not
end the wait. A failure to read a site's records gives way to the domain's, since a site is a preference.
`ping` returns a DC's reply whatever its form, a paused DC's and one about an unknown user among them. When no
site was asked for and that DC says the client is in another site and is not the closest, the DCs of the
client's site are tried first.

Each round sends the ping that `Search::ping` gives, as the locator of [MS-NRPC] 3.5.4.3.1 sends it.
- It asks for NETLOGON_NT_VERSION_5EX with AVOID_NT4EMUL, which has a DC answer an LDAP ping that it would
  otherwise ignore.
- `set_host` puts the client's NetBIOS name in it as `Host`.
- `set_next_closest` is the P flag. It sets WITH_CLOSEST_SITE, and a search that turns to the client's own
  site then tries the next-closest site that the DC named before the domain's DCs.
- `find_with` takes a `Wanted`. Its `prefers` are flags that a DC had better have: within one round a DC with
  them is taken over one with only those needed, which is held until the round ends. Its account goes into
  the ping as `User` and `AAC`, the AAC in the account bits of [MS-SAMR] 2.2.1.12, and a DC that does not
  hold the account answers that the user is unknown, which [MS-ADTS] 6.3.3.2 has it do for a disabled
  account too. A search in which a DC answered so and that finds no DC ends with `Error::UnknownAccount`
  rather than `Error::NoDomainController`, as [MS-NRPC] 3.5.4.3.1 has the locator return
  ERROR_NO_SUCH_USER.
- `find_by_guid` looks a domain up by the record `_ldap._tcp.<GUID>.domains._msdcs.<forest>` of [MS-ADTS]
  6.3.2.3, which it keeps through a rename. Its pings name the GUID in place of the domain, a reply counts
  only where it gives the same GUID, and the cache is neither asked nor told.

The AD suites ask for an account that the DC holds and one that it does not, find the domain by its GUID,
and send `Host` and WITH_CLOSEST_SITE, against Samba in CI and the Windows lab.

[`cache::DcCache`](crates/truenas_ad/src/cache.rs) keeps DCs in two tables of a `truenas_dns` cache, which the
processes of a host share. The locator's answer for a domain is kept for fifteen minutes under the DNS name
that was searched, and only where the reply names that domain as its own. A name that a reply gives for
itself, its NetBIOS name among them, keys nothing, since a DC that answers for one domain must not be found
for another. It is the DC's address and the reply of [MS-ADTS] 6.3.1.9 that `Netlogon::encode` writes, each
name whole, with the options under which it decodes back to itself. The DC that a client used is kept for 900
seconds and the DC that joined this host to the domain for an hour, as addresses. Each entry starts with the
version of its layout, and an entry of another version is not read. A locator with a cache pings those DCs in
one round before it looks up any SRV records, the DC of a join first, then the DC last used and the DC last
found. One that answers as asked is taken if it is in the site asked for, or where none was asked if it does
not place the client in another site. A DC of that round that could not be reached, or that gave no reply in
the timeout after its ping, is forgotten from every entry that names it. One whose wait another DC's reply cut
short was only slower and is kept. What the locator keeps and forgets is written on the loop's pool, and the
search goes on once it is written. Otherwise the search goes on from the SRV records, and the DC that it finds
is kept. A DC that the cache gave is not kept again, so its entry runs out and a later search reads the
records anew. `rediscover` passes the cache by and keeps what it finds.

[`ping`](crates/truenas_ad/src/ping.rs) encodes the LDAP ping of [MS-ADTS]
6.3.3 and decodes its reply without I/O. The request and the reply are
messages of `truenas_ldap`'s codec. The request's constructed elements take
lengths of four bytes, as Windows writes them, so the example of 6.3.3 comes
out byte for byte. The reply is the NETLOGON_SAM_LOGON_RESPONSE_EX of
6.3.1.9, whose names are compressed with pointers counted from its start,
6.3.7. A DC that finds the filter invalid answers with no attributes,
6.3.3.3. The reply's forest, domain and host must be DNS names, since they
go into DNS queries and LDAP URLs. A site that is not one DNS label is taken
as no site, since a site goes into an SRV name as one label.
`Sid` is the SID of `truenas_rds_common`, which the crate re-exports.

[`Account`, `Group` and `Trust`](crates/truenas_ad/src/directory.rs) give the
filters and the attributes that find and read them, and read their entries.
[`client::Directory`](crates/truenas_ad/src/client/directory.rs) reads them
through a connection on the loop, bound as whoever reads. An
account's lockout and the expiry of its password are the bits of
`msDS-User-Account-Control-Computed`, [MS-ADTS] 3.1.1.4.5.17, and a user's
groups are `tokenGroups`, 3.1.1.4.5.19. The DC works both out as it answers,
and gives them only to a search of the entry itself. An attribute that an
account's state rests on and that the DC does not give is an error, and so
are the `tokenGroups` that a DC with no global catalog leaves out. A DC gives
`tokenGroups` in ranges of MaxValRange values unless its dSHeuristics say
otherwise, [MS-ADTS] 6.1.1.2.4.1.2, and `token_groups` reads the ranges after
the first. `token_groups_without_gc` reads `tokenGroupsNoGCAcceptable`, which a DC gives whether or not a
global catalog answers it and may then leave the groups of other domains out of. The AD suites hold it to
`tokenGroups` for a DC that a global catalog answers. A
password that must be changed at the next logon is one set to zero or never
set, except for an account that logs on with a smartcard, whose password
never expires, or that is a trust account, as 3.1.1.4.5.17 exempts them. A
name goes into a filter escaped as RFC 4515 §3 has it.

`Directory::dirsync` reads a page of the changes since a cookie with the DirSync control of [MS-ADTS]
3.1.1.3.4.1.3, whose flags go out as the 32-bit signed INTEGER that their bits make. A page is of 1 MiB at
most, the least MaxBytes that a DC takes. The AD suites have an administrator read every user, add and delete
one, and read again from the cookie, and the deleted user comes back as deleted. Under
LDAP_DIRSYNC_OBJECT_SECURITY a member's machine account gets no deleted objects from Samba or from Windows,
and without that flag it is refused, so DirSync cannot show the cache its deletions. The cache's refresh
keeps its presence walk.

`Directory::watch` streams the changes to an object, or to those within a scope of it, with the change
notification control of [MS-ADTS] 3.1.1.3.4.1.9, whose filter must be `(objectClass=*)`. Each entry holds the
attributes asked for as they now are, which need not be those that changed. The AD suites watch a user, change
it until the change comes through, since a DC may deliver a notification seconds later, and abandon the watch.

A trust lets this domain's accounts into the trusted domain where its `trustDirection` holds
TRUST_DIRECTION_INBOUND, [MS-ADTS] 6.1.6.7.12, in which the trusted domain trusts this one. A trust whose
`trustAttributes` hold TRUST_ATTRIBUTE_FOREST_TRANSITIVE, 6.1.6.7.9, is to another forest's root, and its
`msDS-TrustForestTrustInfo` lists that forest's domains, [MS-ADTS] 6.1.6.9.3. `forest_domains` reads that
value: a version of 1, a count, and records of a length, flags, an eight-byte timestamp, a type and data,
every number four bytes little-endian and nothing padded. A domain's record holds its SID, DNS name and
NetBIOS name, each after its length, as the IDL of a reference implementation lays them out where the document
leaves the widths open. A top-level name's record and an exclusion's hold the name after its length. The
forest routes a domain, which `enabled` says, only where an enabled top-level name holds its DNS name, no
disabled top-level name and no enabled exclusion holds it, and neither its record nor the record of a domain
above it is disabled for SIDs, as [MS-ADTS] 6.1.6.9.3.2 gives the flags of each record. `netbios_enabled` is
also false where only the record's NetBIOS name is disabled. A value with bytes to spare is refused.
`ForestMember` is a domain of this forest, the `crossRef` under `CN=Partitions` of the configuration naming
context whose `systemFlags` hold FLAG_CR_NTDS_NC and FLAG_CR_NTDS_DOMAIN, and
`client::Directory::forest_members` reads them.

[`schema`](crates/truenas_ad/src/schema.rs) is the table of the attributes that the workspace reads, each
with the syntax of [MS-ADTS] 3.1.1.2.2.2 that its definition gives it, declared with `truenas_ldap`'s
`attribute_types!`. A SID decodes from its binary form and a GUID from its 16 bytes. A FILETIME and a word
of flags decode from decimal text, the flags as a signed 32-bit number whose top bit is a flag.

[`tests/ping.rs`](crates/truenas_ad/tests/ping.rs) holds the request to the
example of [MS-ADTS] 6.3.3. The example's network payload reads 0x66 for
the ninth byte of `DnsDomain`, where its own text says `n`, and the test
follows the text. It holds the reply and SIDs to bytes written out by hand,
and runs the decoders over a hostile corpus.
[`tests/dc_cache.rs`](crates/truenas_ad/tests/dc_cache.rs) holds the cache's entries to bytes written out by
hand, each lifetime to its second, a reply for another domain to not being kept and an entry of another
version to not being read.
[`tests/locate.rs`](crates/truenas_ad/tests/locate.rs) drives the search and
its rounds by hand, with no I/O, and holds a reply for another domain to not being taken.
[`tests/extended_dn.rs`](crates/truenas_ad/tests/extended_dn.rs) holds the extended DN to the example of
[MS-ADTS] 3.1.1.3.4.1.5 and the control to a `Flag` of 0.
[`tests/locator.rs`](crates/truenas_ad/tests/locator.rs) runs the locator on a loop against a scripted
nameserver and scripted DCs on loopback ports. It covers a DC without a flag asked for, a silent one, an
unreachable one, the client's own site, a signal during a ping, and more rounds than the loop has sockets. It
needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure.
[`tests/directory.rs`](crates/truenas_ad/tests/directory.rs) holds the escaping,
the filters and entries of accounts, groups and trusts as a DC writes them,
and what an account's attributes say, with no directory.
[`tests/schema.rs`](crates/truenas_ad/tests/schema.rs) holds each syntax to
values written out by hand from [MS-ADTS] 3.1.1.2.2.2.
[`tests/scrub.rs`](crates/truenas_ad/tests/scrub.rs) runs a join, a rejoin, a reset and a change against a
scripted DC under an allocator that zeroes each block that it makes. It holds every buffer of bytes that the
test's thread frees to holding no part of a password, and each password's value to its final length.

[`computer`](crates/truenas_ad/src/computer.rs) is a computer's account, without I/O.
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
  - It is written once into a buffer of its final length, so no other copy of the password is left in
    freed memory.
  - A change by the account is a delete of the old value and an add of the new.
  - A reset by an administrator is a replace.
  - A DC takes either only over a sealed connection or TLS.
- `Computer::salt` is the salt of [MS-KILE] 3.1.1.2. `Computer::principals` are the principals of the
  account's key table: the account, and `host/` with each name.
- `computer::user_salt` is the salt that 3.1.1.2 gives a user account's keys. Its name is that of the
  account's UPN where it has one, the part before the last `@` with every `/` dropped, and the
  `sAMAccountName` where it has none. An account renamed since its password was set keeps its old salt,
  and so does an administrator whose password dates from before the server was a DC, salted with the
  server's own name. `truenas_krb5::etype_info` reads the salt that the KDC holds.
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

`client::Directory` also creates, changes and deletes a computer's account: `join`, `rejoin`, `set_enctypes`,
`add_spns`, `remove_spns`, `reset_password`, `change_password`, `disable` and `leave`. `join` adds the account
with the six attributes alone that [MS-ADTS] 3.1.1.5.2.2 lets a requester give that creates it through its
quota of machine accounts, and then sets the UPN and the operating system with a modify where they are given.
A refused modify fails the join and leaves the account for the caller to keep or remove. `set_enctypes` sets
the account's enctypes on a connection bound as the machine once it holds its keys, since a DC lets an account
write its own enctypes and refuses them to the creator of an account that a quota made. After a join, that
connection goes to the DC that the join wrote to, and the bind's ticket for that DC's `ldap` service comes
from the same DC as the KDC, since a DC that the new account has not yet reached refuses it.
`truenas_krb5::service_ticket_at` gets that ticket into the machine's cache, where the bind finds it and asks
no other KDC. A computer's DNS name
may differ from its name, as `Computer::set_dns_host_name` gives it, and its SPNs and UPN follow it. `rejoin`
takes over an account that exists, and it requires one that the caller or a principal it trusts made, since
the creator of an account keeps the rights to change it. It takes the account as read, and of its
`userAccountControl` it changes only the disabled bit and the bits of the account's type, so its delegation
and key credentials stay as they are, [MS-ADTS] 2.2.16. A first modify sets the UPN and the operating system
where they are given. A second then sets the password and leaves out the UPN, the operating system and the
enctypes, which a DC may refuse to the creator of an account that a quota made. Where the DC refuses either
modify, the rejoin fails and the account keeps its old password. A caller that rejoins as a principal that may
not write the UPN or the operating system leaves them out, as with a join. The enctypes are left to
`set_enctypes`, as for a join. `leave` deletes with the tree delete control of [MS-ADTS] 3.1.1.3.4.1.15, so an
account that holds other entries goes with them. A password in a request is burned once the request is sent.
The add of a join keeps to the computer's own SPNs, and the aliases' SPNs and DNS names go in the modify after
it, with the UPN and the OS. A rejoin gives the account the SPNs that it holds and the computer's, a name
compared whatever its case, so that one set for another service or host stays. It replaces
`msDS-AdditionalDnsHostName` only where the computer has aliases. `move_computer` moves an account into a
container with a ModifyDN of RFC 4511 §4.9 that keeps its RDN, as Samba moves a rejoined account into the
organizational unit that it was asked for. An account that is there already stays, since the DNs are compared
as Active Directory compares them, whatever their case. `clock_offset` gives the DC's clock less this host's,
from the root DSE's `currentTime`, [MS-ADTS] 3.1.1.3.2.2, as `net ads info` reads it, and `current_time`
parses that Generalized Time. The leap second of RFC 4517 §3.3.13, second 60, is the first second of the next
minute.

[`tests/samba_ad.rs`](crates/truenas_ad/tests/samba_ad.rs) provisions a Samba AD domain controller as
`truenas_ds_client`'s suite does, with a user in each state an account can be in. It finds the DC through its
DNS and the LDAP ping, and reads the users back over LDAP bound with Kerberos. It needs root, `unshare`,
`mount`, `ip`, and Samba's AD DC with its provisioning data; `TRUENAS_AD_REQUIRE_SAMBA_AD=1` turns its skip
into a failure. [`tests/active_directory.rs`](crates/truenas_ad/tests/active_directory.rs) runs against the
domain controller that `TRUENAS_DS_AD_SERVER` and the variables beside it name, as `truenas_ds_client`'s suite
takes them. It writes only computer accounts, two users and two organizational units whose names carry the
run's tag, and it deletes them, also when a step fails. It pings the controller, locates a DC through
the controller's DNS, and reads what [MS-ADTS] 6.1.1.6 puts in every domain. It holds each row of the schema
table to the `attributeSyntax` of the DC's own schema. It reads the root DSE, which lists the DirSync and
notification controls, and parses the DC's whole subschema, whose sAMAccountName and repsFrom it holds to
[MS-ADA3]. The subschema comes in one frame of more than 64 KiB, so that step skips under memcheck. Where
`TRUENAS_DS_AD_CA` names the PEM file of the authority that issued the controller's certificate, or
`TRUENAS_DS_AD_SAM_LDB` names a Samba DC's database, beside which Samba makes its own authority as
`tls/ca.pem`, as in CI's Samba job, it binds with GSSAPI over `ldaps://` and reads back that it is bound as
the administrator. Samba's default `ldap server require strong auth = yes` refuses a SASL bind over TLS
without the channel binding of TLS, so the step fails where a GSSAPI bind sends none. Without either variable
the step is ignored. Without a controller it skips, and `TRUENAS_AD_REQUIRE_AD=1` turns that skip into a
failure. CI's `directory` job runs both with their gates set, the second against its Samba DC. A change to
what the second covers also runs it against a Windows one.

[`tests/join`](crates/truenas_ad/tests/join/mod.rs) is the `join` step of both suites. It finds the Computers
container and joins an account, then gets tickets at that DC, named as the KDC, as the account and as its UPN.
The tickets come from a key table that `Keytab::rotate` writes at the DC's kvno under the salt of [MS-KILE]
3.1.1.2. Each bind as the machine gets its initial ticket and its ticket for the DC's `ldap` service at that
DC before it binds. The account has two aliases, and an administrator's ticket for `host@` each alias's DNS
name is accepted with the key table. The step adds an SPN and rotates the password. It holds the kvno to the
next, gets a ticket from the new key and is refused one from the old. It disables the account and is refused a
ticket. It rejoins the computer without its aliases, which keeps the SPN and the aliases' names and SPNs. The
rejoin writes the operating system in a modify before the one that sets the password. It then removes the SPN
and leaves.
- The Samba suite changes the password as the machine, because its rig sets no minimum password age.
- The Active Directory suite resets it as the administrator, because a domain's minimum age refuses a fresh
  account's own change.
- The Active Directory suite names its accounts, users and organizational units with a prefix of its own and
  the run's tag. It first deletes those of that form that are an hour or more old, which an earlier run
  left.
- The key tables take their enctypes from the account's bits.
- The Active Directory suite also derives the administrator's keys under the salt that the KDC gives and
  gets a ticket with them.
- The Active Directory suite then holds the DC's clock to within the skew that Kerberos allows. It makes the
  organizational units of a path, moves an account into them and back, and is not moved when it is there. The
  inner unit's name holds a `?`, which a Samba DC writes as `\?` in the DNs that it gives. The account is
  moved on from the DN that the DC gives for it.

[`tests/machine.rs`](crates/truenas_ad/tests/machine.rs) runs the join step's bind as the machine against a
scripted DC and a realm of MIT Kerberos of the suite's own. The suite's configuration names a port where
nothing listens as the realm's KDC, and the realm's KDC is named as the DC of the join. The scripted DC
accepts the machine's bind and takes the enctypes that it sets. The suite needs the MIT KDC tools, and
`TRUENAS_AD_REQUIRE_KDC=1` turns their absence into a failure. It needs io_uring, and
`TRUENAS_REQUIRE_IO_URING=1` turns that skip into a failure.

The crate knows Active Directory's client protocols and nothing above
them. Which domain, which flags a consumer needs, and what to do with the DC
found are the consumer's.

## `truenas_dns`

DNS queries of RFC 1035 and the SRV records of RFC 2782, which the domain controller locator of `truenas_ad`
starts from, and the addresses of a host. The crate links no C of its own and forbids `unsafe`. A lookup's
logic is without I/O, and a driver runs it on the io_uring loop through callbacks. No lookup blocks a thread,
so the crate has no blocking resolver and does not call the C library's.

[`message`](crates/truenas_dns/src/message.rs) encodes a query and decodes a reply without I/O.
- A name is printable ASCII labels joined by dots, and a label that holds a dot or any other byte is refused
  in either direction, so a name read back means what its text says.
- The mailbox of an SOA record is the one name whose labels may hold any byte, because RFC 1035 §8 puts the
  local part of an address, dots and all, in its first label. Its text writes a dot or a backslash within a
  label after a backslash and any other byte that is not printable ASCII as a backslash and three decimal
  digits, as RFC 1035 §5.1 does. An SOA record is encoded from the same text.
- A compression pointer must point back from where it stands, which bounds every walk.
- A reply cut short keeps its question alone, and a reply of more than one question is refused.
- A query carries the OPT record of RFC 6891, which offers a UDP payload of 1232 bytes. With the headers of
  IPv6 and UDP that fills the 1280 bytes that every IPv6 link carries, so a reply needs no fragments, as RFC
  6891 §6.2.3 asks. A larger answer comes over TCP. `query_plain` makes the query without the record.

[`name`](crates/truenas_dns/src/name.rs) says whether a label or a name is plain, which is labels of 1 to 63
letters, digits, hyphens and underscores in a name of at most 253 characters. A plain name goes into a query,
an SRV name or a URI with nothing to escape. `truenas_ad` holds the names of a ping's reply to the rule, and
`truenas_ds_cache` the name of a server before it goes into an LDAP URI.

[`Walk`](crates/truenas_dns/src/walk.rs) is one name's walk over the nameservers, without I/O.
- It asks the first nameserver, and for each second without an answer it asks the next as well.
- Once every nameserver has been asked, those that have not failed are asked again in order, with the wait
  doubled each round, RFC 1123 §6.1.3.3. A query sent again is the same query, so a reply to any sending
  counts, RFC 1035 §7.3.
- A query waits ten seconds in all unless its configuration sets another wait.
- A reply counts only if it matches the query's id, opcode and question. A reply that reports a failure may
  leave the question out, RFC 7766 §7.
- A success, or a name that does not exist, is the answer if its aliases can be followed. Any other response
  code fails that nameserver alone, and the next is asked at once.
- A truncated reply is asked again of the same nameserver over TCP, and a reply cut short there too fails it.
- A nameserver that answers FORMERR is asked once more at once without the OPT record, as RFC 6891 §6.2.2
  allows, unless the query sets the DO bit, whose records need it. A second FORMERR fails it, unless it
  comes over UDP while a sending with the record has had no FORMERR, since it may answer that sending.
- `Config::attempts` caps the rounds, after which the walk waits for its deadline.
- A nameserver named twice is asked once.
- A walk that fails reports each nameserver's failure in [`ServerError`](crates/truenas_dns/src/error.rs).

[`Resolution`](crates/truenas_dns/src/resolution.rs) is one lookup over the names that it asks in turn,
without I/O. A name that does not exist gives way to the next. The first that exists ends the lookup with
an [`Answer`](crates/truenas_dns/src/answer.rs), or with `Error::NoAnswer` where it has no records of the
type, and a walk that fails ends the lookup with its failure. An answer follows the reply's aliases from the
name asked, RFC 1034 §3.6.2. It takes the records at the end of the chain, keeps the lowest TTL on the way,
and refuses a chain of 16 aliases and an answer to a name that the reply says does not exist.

[`client::Resolver`](crates/truenas_dns/src/client.rs), under the default `client` feature, runs a lookup on
a loop of `truenas_ros`'s io_uring client through callbacks. `client::Loop` is the loop of
`truenas_rds_common`, which `truenas_ldap` re-exports too, so one loop carries both. No callback runs before
the call that started it returns.
- Each nameserver is asked from a UDP socket of its own that is connected to it, so a reply has to come from
  the nameserver to a port that no other query used, as RFC 5452 §9.1 and §9.2 ask. A query sent again goes
  out on the same socket.
- A query starts only when the loop has a UDP socket for each of its nameservers, so that no query holds one
  socket while it waits for another. The lookups of a loop hold at most half of its UDP sockets between them,
  which leaves the rest to the locator's pings. A query that finds every socket in use all the same waits for
  one.
- The loop keeps one TCP connection to a nameserver, which is opened when a query first needs it and closed
  after five idle seconds, and the queries for that nameserver share it, RFC 7766 §6.2.
- On a loop whose client does not pair replies with requests the queries are pipelined, no two in flight with
  one id, and each reply goes to the query with its id, RFC 7766 §6.2.1 and §7. Otherwise they go one at a
  time.
- A query that a connection did not answer before it closed is sent once more on a new one, RFC 7766 §6.2.4.
- A fallback that finds the loop's pool of connections full waits for one, and asks the loop's evictor of
  `truenas_rds_common` for one each time that it finds none. It waits on the walk of its query and not in the
  queue of `dial`, since that walk waits for UDP sockets as well.
- `resolve` asks a name as given. `resolve_name` takes an address as it stands, then reads the hosts file
  first, and reads it again whenever its time of change, its size or its inode changes, since two writes
  within one tick of the file system's clock leave the time as it was. Then it asks for the AAAA and the A
  records of each name of the search list in turn, both at once, until a name exists. IPv6 addresses come
  first where the host has a global IPv6 address that it may send from.
- `srv` gives the targets of `Answer::targets`, and none for a name that does not exist or has no SRV
  records.
- With a cache, `resolve_name` reads each name of the search list from it before it asks DNS for that name,
  so a name later in the list is read only once those before it are known not to exist. The hosts file comes
  first. What DNS answers is kept, and a lookup where one family failed is not.

[`dnssec`](crates/truenas_dns/src/dnssec.rs) holds what a lookup asks of DNSSEC and the terms that a
validator works in. Validation is not implemented, and `dnssec::validate` fails with `Error::Unsupported`.
- `Dnssec::dnssec_ok` sets the DO bit of RFC 3225, so that a reply carries the records that DNSSEC adds. An
  answer keeps them in its reply as bytes.
- `Dnssec::trust_ad` sets the AD bit of RFC 6840 §5.7, and an answer is `authenticated` only where it is set
  and the reply's AD bit is too, since a stub may rely on a nameserver's validation only over a trusted
  channel, RFC 4035 §4.9.3. `options trust-ad` of `resolv.conf` sets it for the loop's resolver.
- `Dnssec::checking_disabled` sets the CD bit of RFC 4035 §3.2.2, for a lookup that validates for itself.

[`Hosts`](crates/truenas_dns/src/hosts.rs) reads a hosts file as hosts(5) lays it out. A `#` begins a comment
wherever it stands. A name matches whatever its case, with or without a trailing dot, and a name on several
lines has the address of each in the file's order. [`ResolvConf`](crates/truenas_dns/src/conf.rs) reads the
`nameserver`, `search`, `domain` and `options` lines of `resolv.conf` as resolv.conf(5) describes them. A
nameserver's IPv6 address may carry its zone after a `%`, RFC 4007 §11, as the index or the name of one of
the host's interfaces, and the nameserver is asked within that zone. The last `search` or `domain` line wins,
a domain of `.` adds nothing, and without either line the search list is the domain of the host's own name.
`ndots` is held to 15. `options rotate`, `timeout:n` and `attempts:n` are read as well. The timeout is held to
30 seconds and sets the stagger, and the attempts are held to 1 to 5 and cap the rounds. A resolver made from
the file waits until each nameserver has had its rounds, two where `attempts` is not set, and ten seconds at
least. Under `rotate` the queries of a loop start at each nameserver in turn.

[`cache::Cache`](crates/truenas_dns/src/cache.rs), under the `cache` feature, is an LMDB environment of
`truenas_mdb` that the processes of a host share. `Cache::system` opens `/var/lib/truenas_resolve`, whose
entries outlast a reboot until they expire, and `Cache::open` takes another directory. LMDB trusts the pages
that it maps, so the directory must be one that only the processes which share the cache can modify. The
environment holds tables of entries that expire, and other crates keep tables of their own beside the hosts'
through `Cache::table`. An entry is a version byte, the second it was stored and the second it expires, eight
bytes each, big-endian and from the Unix epoch, then its payload. It counts from the second it was stored
until the second it expires, so a clock that is set back cannot stretch it. A host's entry holds its canonical
name and its addresses. It is kept for 660 seconds or the lowest TTL of its answers, whichever is shorter, and
an answer whose TTL is zero, or that did not come from DNS, is not kept. A store is a commit that waits for
the disk, so the resolver runs it on the loop's pool, and a lookup answers once its store is done, so that the
cache holds what a lookup found by the time it answers. A store that finds the environment full removes what
has expired and tries once more.

[`update`](crates/truenas_dns/src/update.rs) is the dynamic update of RFC 2136, signed with the TSIG of RFC
8945 under a key that TKEY of RFC 2930 sets up through GSS-API as RFC 3645 has it, without I/O.
- `message` builds an update. It holds a zone section of the zone's SOA, the prerequisites of §2.4.1 and
  §2.4.3 to §2.4.5, which carry no data, and the changes of §2.5.1 to §2.5.4. No name is compressed.
- The message codec reads PTR and SOA records too, so a zone's primary is the MNAME of its SOA, as RFC 2136
  §1 names it.
- `tkey_query` carries a GSS-API token in a TKEY record of the additional section, RFC 3645 §3.1.2, and
  `Tkey::decode` reads the token that comes back.
- `mac_input` is what a MAC covers, RFC 8945 §4.3. That is a response's request MAC with its size, the
  message as it was signed and the TSIG variables, with names lower-cased and uncompressed. `signed` appends
  the TSIG record.
- `answer` reads an answer's header and its TSIG record without decoding the data of the other records, so
  an answer that copies an update's sections, as RFC 2136 §3.8 allows, is read whole. A TSIG record that is
  not the last record is refused, RFC 8945 §5.2.
- The algorithm is `gss-tsig` alone. The older `gss.microsoft.com` leaves the request MAC's size out of a
  response's MAC, and it is not offered.

[`updater::update`](crates/truenas_dns/src/updater.rs), under the `update` feature, runs a signed update on
the loop over one TCP connection to the server. The context is for the principal `DNS/<server>`, which
`truenas_gssapi`'s `Name::service` gives without DNS canonicalizing the server's name.
- The context is under Kerberos, with mutual authentication, integrity and replay detection. Its steps run
  on the loop's pool because a step may ask the KDC.
- Each token goes to the server in a TKEY query under a key name of 32 random hexadecimal digits.
- The last TKEY answer must be signed where the client finished its side first, RFC 3645 §3.1.3.1, and it
  is verified wherever it is signed.
- The update is signed with the context's MIC. Its answer must carry a TSIG under the same key and
  algorithm, whose MIC verifies over the request's MAC and whose time lies within its fudge of the clock,
  RFC 8945 §5.4.
- A refusal is `Error::Rejected` with the response code, or `Error::Refused` with the TSIG or TKEY error. An
  answer that does not verify is `Error::Unverified`.
- The update connects through `dial` of `truenas_rds_common`, so a connect that finds every connection of the
  loop in use waits for one within the update's time, behind the dials of the loop that came before it.
- A message longer than the two bytes of its length can count, RFC 1035 §4.2.2, is refused before it is
  sent.

[`tests/message.rs`](crates/truenas_dns/tests/message.rs) holds a query and a reply with compression pointers
to bytes written out by hand, the DNSSEC bits of a query, the header bits of a reply and the mailbox of RFC
1035 §8's example in an answer and in a negative answer, and runs the decoder over a hostile corpus.
[`tests/walk.rs`](crates/truenas_dns/tests/walk.rs) drives the walk with replies made
from its own query, at times that each case sets.
[`tests/resolution.rs`](crates/truenas_dns/tests/resolution.rs) runs lookups over replies written by hand.
[`tests/hosts.rs`](crates/truenas_dns/tests/hosts.rs) reads hosts files written by hand.
[`tests/conf.rs`](crates/truenas_dns/tests/conf.rs) reads `resolv.conf` text written by hand.
[`tests/cache.rs`](crates/truenas_dns/tests/cache.rs) holds an entry's layout and a host's to bytes written
out by hand, and each lifetime to its second. [`tests/client.rs`](crates/truenas_dns/tests/client.rs) runs the
loop's resolver against scripted nameservers on 127.0.0.1 and ::1, and under the `cache` feature with a cache.
It needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure.
[`tests/update.rs`](crates/truenas_dns/tests/update.rs) holds each message and record of an update to bytes
written out from RFC 2136, RFC 2930 and RFC 8945, and reads every cut and every changed byte of a signed
answer. The `dns_update` step of `truenas_ds_client`'s Active Directory suite runs an update against the DC's
DNS, in CI's Samba domain and in the Windows lab. An unsigned update must be refused. Then a signed update
adds an A record and an AAAA record for a name of the run's own, which the DC must answer for each type, and
deletes the name, which it must then deny for both.

The crate knows DNS lookups and signed updates and nothing above them. Which names to ask or to change, and
what a service's hosts are for, belong to the consumer.

## `truenas_ds_cache`

The users and groups of Active Directory, FreeIPA and generic LDAP domains, read whole over LDAP and kept
in LMDB, so that a lookup or a listing asks neither the directory nor winbindd or sssd. A domain's entries
are what the daemon that serves it on the host gives: winbindd for Active Directory, sssd for the
others. The crate links no C of its own and forbids `unsafe`. It takes `truenas_mdb`, `truenas_nss` and
`truenas_xdr` from truenas_ros_utils and the INI reader of truenas_ros, each by git at a pinned commit.

[`config`](crates/truenas_ds_cache/src/config.rs) reads the configuration file, INI as Python's `configparser`
writes it, without interpolation. `[cache]` gives the store's directory, how many users of each domain a build
checks, and in `resolve_cache` the directory of the cache of lookups that a build shares with the host's other
processes through `truenas_dns` and `truenas_ad`. With it, a read takes the addresses of hosts from that cache
before it asks DNS, the locator pings the DCs that it keeps first, and the DC that a Kerberos bind was made to
is kept as the one that the domain last used. Without it, nothing that a build looks up is kept. A cache of
lookups that cannot be opened stops the build before it begins. `refresh`, `presence` and `rebuild` are how
many seconds apart a refresh runs, checks a domain for removed entries and reads a domain whole, 300, 3600 and
86400 unless set, and `refresh` is at least 1. `[domain NAME]` gives a domain by its DNS name, its `kind`
(`ad`, `ipa` or `ldap`) and the settings of that kind. Its `timeout` is how many seconds an LDAP operation of
its reads may take before the connection is taken as lost, 60 unless set and at least 1. `[trusted NETBIOS]`
gives a domain that the joined Active Directory domain trusts, by its NetBIOS name, with its idmap and whether
a build reads it whole. The joined domain sets `trusted_domains`, which is winbindd's `allow trusted domains`.
A trusted domain needs one such domain, may not be that domain or be given twice, and its range may not
overlap another. The options are the settings that the host gives winbindd and sssd, and a setting that no
option gives has the daemon's default. An option the cache does not know, or one of another kind, bind or
idmap backend, is an error, and so are an option set twice and any default.

Every domain carries `homedir` and `shell`, the home and the shell of each of its users. They are `/var/empty`
and `/usr/sbin/nologin` unless set, in every kind of domain, so a directory's user has no home and no shell on
the host unless the host's configuration gives one. That default is the cache's own and no daemon's. `homedir`
is `/var/empty` or a share's path followed by the domain and the user, which is `/%D/%U` in an Active
Directory domain and `/%d/%u` in another, and any other is an error. `shell` is an absolute path of visible
characters without `%`. `unix_nss_info` has a user take the home and the shell that the directory holds for
it, where it holds one that is not empty, and the domain's otherwise. An Active Directory domain takes it only
under `idmap_ad`, as winbindd does. A `[trusted NETBIOS]` section takes `homedir` and `shell` too, and they
are the joined domain's unless set.

- An Active Directory domain carries the default domain and the idmap backend with its range and options.
  The separator is `\`. The ranges of Active Directory domains may not overlap.
- A FreeIPA domain carries its realm, servers and base. Names are as the directory holds them.
- A generic LDAP domain carries its servers, which are `ldap://` and `ldaps://` URIs, its base, search bases
  and schema, and the object classes and attributes of users and groups. It binds as no one, with a DN and
  password, with SASL EXTERNAL as the subject of a client certificate, or with Kerberos. A domain that names
  no servers finds them through DNS, over `ldap://`. A client certificate needs TLS to every server, so it
  needs StartTLS where the servers are found. TLS checks a server against the system's authorities unless
  `validate_certificates` is off. sssd serves no user whose uid or primary gid is below `min_id`, 1000 unless
  set, and no group whose gid is.

A simple bind's password is in a file of its own, which `Secrets` reads. The file sets no defaults and
names each domain once. The passwords are kept together in one region of `memfd_secret` memory, which the
kernel keeps out of its direct map, out of swap, out of core dumps and out of forked children. Where no region
can be had, for want of the kernel's support or of room under `RLIMIT_MEMLOCK`, they are kept on the heap,
and `Secrets::protected` says so. A process forked from the one that read the file reads no password. A
child that needs one reads the file again. Each copy of a password, on the heap or on a path that refuses
the file, is burned with `truenas_ros`'s `scrub_vec` when it is dropped.
[`tests/scrub.rs`](crates/truenas_ds_cache/tests/scrub.rs) holds every freed copy to zeroes, and holds a
kept password to a mapping that `/proc/self/maps` names `/secretmem`.
[`tests/fork.rs`](crates/truenas_ds_cache/tests/fork.rs) forks, and holds the child to reading no
password.

[`read`](crates/truenas_ds_cache/src/read/mod.rs) reads a domain into a build on a loop of
`truenas_rds_common`, through callbacks from finding its servers to its last search. A ticket from a key table
blocks, so it runs on the loop's pool, and the lookup of an IPA domain's servers runs on the loop through
`truenas_dns`. A simple bind's password goes into its request from the `Secrets` region, which the build holds
through an `Rc`, with no copy between. Active Directory and FreeIPA bind with Kerberos, with a ticket from the
domain's key table where it names one, and otherwise from the process's credential cache. A key table's ticket
goes into a cache in memory of the domain's own, which is destroyed once the bind is done, so the default
cache stays as it was for the domains that follow. The DC is the configured one, or the one `truenas_ad`'s
locator finds. An IPA server is the configured one, or a target of the domain's `_ldap._tcp` SRV records. A
generic LDAP domain's servers are its URIs, or else the targets of those records in the order that RFC 2782
gives them, each over `ldap://` at the port of its record. Among targets of one priority, the server that the
domain's mark was taken from goes first, so a refresh goes on from its mark. Only a target that is the domain
or a host in it is taken, whatever the bind, since DNS answers unauthenticated. A server's name must
be a DNS name and nothing more before it goes into an LDAP URI. No read holds the directory. Searches are
paged, and each page is made into records on the loop and put into the build on the loop's pool in batches of
up to 10,000 records or about 8 MiB, one transaction each. The walk asks for the next page while a batch is
put, and waits where the next batch is full first, so a read holds no more than two batches and a page. A
group whose members a server gives in parts, as Active Directory gives those of a group past `MaxValRange`
([MS-ADTS] 3.1.1.3.1.3.3), is read for the rest from the value after the part that the search gave, before its
page is put, in every kind of domain, with the controls of the search that gave the part. A domain's users are
read first and indexed by DN, or in Active Directory by `objectGUID`, so that a group's members that are users
are found as its batch is put. Under `idmap_ad` the gids of Domain Users and Domain Guests, which users'
primary gids come from, are found by their SIDs before the users are read.

[`read/ad.rs`](crates/truenas_ds_cache/src/read/ad.rs) gives entries as winbindd on a member gives
them. Account names are lowered and qualified unless the default domain holds. A user's GECOS is empty and the
primary group is Domain Users, or Guests for the guest account, as winbindd gives them with no logon cached.
The home directory is the domain's `homedir` with `%D` and `%U` filled in, and a name goes in with `$`,
`` ` ``, `"`, `'`, `;`, `%` and line breaks turned to `_`, as winbindd puts it in. The shell is the domain's
`shell`. A home or a shell from the directory is
filled in the same way, and so is `%u` in it. One that uses a specifier that winbindd fills in from the host,
such as `%N` or `%G`, is an error. The groups are the domain's security groups, which are the ones winbindd
lists. A group's members are its users and the users of every security group of the domain nested in it, at
any depth, from `member`, as the FreeIPA and LDAP readers give theirs. The groups are read with the extended
DN control of [MS-ADTS] 3.1.1.3.4.1.5, which the DC answers with each DN's `objectGUID`, and a member is the
entry whose GUID its value carries, since a DC changes no group when it renames, moves or deletes a member and
the DN that the group still gives may be another entry's by then. A group's own DN is kept without its GUID,
so the rest of its members is asked for under the DN. A member that comes without its GUID is an error. A
computer, a contact and an object of another domain are passed over. An account of the domain that `member`
gives is a member by name whether or not it maps to an id, as winbindd lists it. winbindd also lists among a
group's members each user whose primary group the group is and who has a `uidNumber` other than 0, whatever
the mapping, so the reader stages those users by the RID of their `primaryGroupID` and each group takes them
in. winbindd with `winbind expand groups` at 0 lists no members. Under `idmap_rid` an id
is the range's first plus the RID. Under `idmap_ad` it is the directory's, read from the attributes that the
schema names for the OIDs of `schema_mode`. `unix_primary_group` takes a user's gid as it stands and the
primary group's otherwise, and `unix_nss_info` takes home, shell and GECOS where the directory sets them. The
`rfc2307` and `ldap` backends are configured and refused by a build as `Error::Unsupported`. Each entry keeps
its `objectSid`, its `objectGUID` and the SIDs of its `sIDHistory` that name an account, S-1-5-21 and four
more, and an entry of the domain without a GUID of 16 bytes is an error. An entry of a domain that a trust
reaches from outside the joined forest keeps only the SIDs that [MS-PAC] 4.1.2.2 lets across that trust,
which name an account of the trusted domain or of a domain that a forest trust routes, and below RID 1000 only
one of the entry's own domain.

[`read/ipa.rs`](crates/truenas_ds_cache/src/read/ipa.rs) and
[`read/openldap.rs`](crates/truenas_ds_cache/src/read/openldap.rs) give entries as sssd's IPA and LDAP
providers give them. GECOS falls back to `cn`, as sssd's does. A user's home is the domain's `homedir`, in
which `%d` is the domain's name and `%u` the user's, and its shell is the domain's `shell`. A `/` of the name
goes in as `_`, and so does each dot of a name that is `.` or `..`, so a home is always one directory below
the domain's. Under `unix_nss_info` a user has the home and the shell that the directory holds for it, an ID
view's before the entry's, where that is not empty. A FreeIPA or generic LDAP entry with several
values of its name is named by the one that its RDN holds, or by the first where its RDN names another
attribute, and an entry whose RDN holds another value has no name. The other values of its name are the
entry's aliases. An ID view's name for the entry changes none of them. sssd's responder serves no user
whose uid or primary gid is 0 and no group whose gid is 0, whatever `min_id` says, so the FreeIPA reader
serves neither, and a group with a gid of 0 is kept only for the groups nested in it. sssd's responder serves
no user and no group named `root` either. It refuses a lookup by that name and leaves a member of that name
out of a group. So both readers pass over a user and a group of that name, by the name that an ID view gives
where it gives one. They drop an alias of that name and leave out a member that a group of RFC 2307 gives by
it, and such a group is kept only for the groups nested in it. The name is matched exactly, as sssd matches a
name in these domains. sssd gives a user named `root` to a lookup by another of the user's names, and the
readers give it to none. The FreeIPA reader searches `cn=accounts` under the domain's base, where sssd's IPA
provider searches. Its users are the entries of the class `posixAccount` there, so the SMB service that a host
adds is a user under both of its names. FreeIPA's groups are the
entries of the classes `ipaUserGroup` and `posixGroup`, so each user's private group is one. A group under RFC
2307bis or FreeIPA holds the users of every group nested in it at any depth. sssd itself follows
`ldap_group_nesting_level` levels below a group it looks up and goes deeper only through groups it has read,
so the cache gives what sssd gives once it has read every group. A FreeIPA entry keeps its `ipaUniqueID` as
IPA writes it, and its `ipaNTSecurityIdentifier` where it has one. A FreeIPA user keeps its principal, which
is its `krbCanonicalName`, or else its `krbPrincipalName` where that has one value, since a server may give
several values in any order. A FreeIPA read applies the ID view of the host that it binds as, as sssd applies
the view of its `ipa_hostname`. "Who am I?" names the bound entry, whose `ipaAssignedIDView` names the view,
and the view's overrides whose `ipaAnchorUUID` is `:IPA:`, the domain and an entry's `ipaUniqueID` replace
that entry's name, ids and GECOS, and under `unix_nss_info` its home and shell, or a group's name and gid,
before it is staged, so a group's
members take their users' names under the view. The bound entry's DN is the answer after `dn:`, past a space
that a server may put there. The overrides are read a page at a time, and a view that is gone holds none. An
override of an Active Directory entry, `:SID:`, is passed over, since no AD user is read
through IPA. sssd's cache also finds an overridden entry by its first name and id, and the cache keys each
entry once, by what the view gives it. sssd's lookup of an id by SID gives the id from before the view, and
the cache gives the view's to every lookup. The FreeIPA suite holds sssd to that. The overrides go into a
database of the mirror's own, keyed by the domain, the class and the lowered anchor that a derivation looks an
entry's override up by, since a view is every entry of a search and no read holds a directory. A read clears
the domain's overrides before it writes the view's first page, and at its end it keeps their SHA-256, in the
order of their keys, with the domain's state. A read whose overrides changed, which the SHA-256 tells, derives
the domain again though no entry did. A derivation runs only once every domain's read has ended. It
refuses overrides whose SHA-256 is not the one that the state keeps, so it never uses part of a view or a mix
of two. A generic LDAP entry keeps its `entryUUID`, RFC 4530, where the server keeps one, which is asked for
by name since it is operational. A SID or a UUID that does not parse is an error.

[`build`](crates/truenas_ds_cache/src/build.rs) runs on the caller's loop and answers through a callback,
never before the call that started it returns. The store holds two generations of its databases, and `meta`
names the one that readers use. A build fills the other: it reads each domain whose `enumerate` holds, one
after another, and each batch goes into a staging database as one run of each database that it fills, sorted
by key. At the end of a domain each kept group is given its members, its own and those of every group nested
in it at any depth, from what the domain staged, a group at a time. Once every domain is read the runs of each
database are merged in the order of their keys into the generation, which is so written once and in order
whatever order the directory gave its entries in, and with no more held than a chunk of the merge. The build
then checks `verify` of each domain's users against its daemon through `truenas_nss`. Before another build can
begin, one transaction names the new generation in `meta`, clears the last, keeps each domain's counts with
its state and clears the mark that the mirror changed. A reader sees the last build or this one whole, and
nothing is kept unless every domain was read and checked. The check compares a user's name and uid, and
outside Active Directory its gid and GECOS too, since winbindd answers the GECOS and the primary gid of a user
who has logged on from the logon that it cached. It compares no home and no shell, since the domain's
settings give those and the daemon's own settings may give others.

Where the joined domain sets `trusted_domains`, its read first asks its DC for its trusts and the domains of
its forest, and the build then reads the trusted domains that the file names and that this host reaches: the
other domains of its forest, the domains whose trusts trust the joined one, and the enabled domains of the
forests whose trusts do. Each is read as an Active Directory domain of its own, found through DNS under its
DNS name, bound with the joined domain's credentials, whose ticket follows the referral into its realm, and
mapped under its own idmap with names that take its NetBIOS name as the trust spells it, as winbindd's do. The
naming context of a domain that a trust or a forest's record names must have the SID that the record gives it,
as winbindd holds a trusted domain's DC to the SID of the trust, and a derivation refuses two domains with one
SID. A domain of the joined forest has no SID in its crossRef and is not held to one, since it is inside the
forest. A trusted domain that no trust lets this host into is reported as passed over and not read, since
winbindd reaches it with a trust account's password that the cache does not hold. Where the joined domain sets
`enumerate = no`, its trusts are not read, so each trusted domain that the file does not configure in a
section of its own is reported as passed over. A domain that the file configures in a `[domain NAME]` section
of its own is read once. A forest's trusts with other forests are held on its root domain, [MS-ADTS]
6.1.6.9.3, so where the joined domain is not the root that the root DSE's `rootDomainNamingContext` names, the
read finds a DC of the root through DNS, binds there with the joined domain's credentials, and reads the
root's forest trusts, which count as the joined domain's own. The root is asked only where a trusted domain
that the file names is reached neither through the joined domain's own trusts nor through its forest. No rig
has a child domain, since Samba no longer joins one, so unit tests hold the root and what its trusts reach.
Every step that touches the store runs on the loop's pool. Entries that share a name, an id, a SID or a UUID,
within a batch or as the runs merge, are passed over and reported. None of them is served or listed among a
group's members. No record holds a text with a NUL, so a build passes over an entry with one in a text, in its
DN or in an attribute's name, reports it in the build's report and goes on. A derivation passes over an entry
with one in a text. The read that meets an entry whose DN or attribute name holds one leaves it out of the
mirror and takes out the entry that the mirror holds under its key. The derivation that follows that read
reports it. A group with a NUL in a text is not served but still gives its members to the groups that it is
nested in, and a member's name with one is left out of its group. A build holds a file of the store's
directory locked, and a second build of the same store is `Error::Building`. A build lets the file go before
its callback runs, whether it was kept or stopped, so a build that the callback starts is not refused. What a
build that did not end left behind is cleared by the next.

The store keeps each domain's accounts and groups as its directory gave them, in a mirror beside the
generations ([`mirror`](crates/truenas_ds_cache/src/mirror.rs)), which a build does not clear. An entry's key,
and a DN in a key, of 256 bytes or more is kept as its first 224 bytes and its SHA-256, so that a domain's DNS
name fits before it in an LMDB key. A build reads each domain into the mirror and then derives the generation
from it a batch at a time, through the readers' own conversions and the staging above. `refresh` reads a
domain whole where the mirror holds no mark of it, where its server cannot go on from the mark, where its
settings differ from those that it was last read under, which its state keeps as their SHA-256, or once
`rebuild` seconds have passed since it was last read whole. A domain's state whose record does not decode
counts as no state, so the domain is read whole. An override of the ID view whose text holds a NUL is kept
in the mirror, and the derivation passes it over and reports it. Otherwise it reads what changed since the
mark. In Active Directory that is by the DC's update sequence numbers, on the same DC and under the same
`invocationId`. In FreeIPA it is by `entryUSN` against the server's `lastusn`, and in a generic LDAP domain by
`entryCSN`, from ten minutes before the last read began by the server's clock, which the newest `entryCSN`
that the read saw tells, or by the cache's clock where that is earlier. Once `presence` seconds have passed, a
refresh walks the keys of each domain's entries into a stage database and takes out of the mirror what the
directory no longer holds. An account deleted and made again under its name before that leaves the mirror two
entries of one name, which the derivation passes over. A refresh that passes over entries or drops aliases for
sharing a key in a domain that it did not check, and whose last kept derivation passed none over for that,
runs once more with the check, which takes out the deleted entry and sets the domain's clock as any check
does. Entries that go on sharing a key are then passed over and the rest is kept, and a later refresh that
meets them again does not check again before its clock says so. A refresh derives the cache again only where
the mirror changed, which an entry read again the same does not, where a read passed over an entry that the
last derivation did not report, or where a domain's context, ID view or trusted CAs did, and otherwise keeps
the last and reports the last derivation's counts and what it passed over. In FreeIPA domains and generic LDAP
domains under RFC 2307bis, an entry put under its key with another DN leaves its old DN pointing to the entry,
and a derivation follows a group's member DN through it to the DN that the entry has now, since a server need
not change a group whose member it renames. A DN that an entry has now points nowhere, whichever of two
entries that swap their DNs a read puts first, which an index of the entries' DNs tells. A whole read forgets
the old DNs, and so does the removal of their entry. Only those domains keep the old DNs and the index, since
a member found by GUID, as in Active Directory, or by name, as under RFC 2307, needs neither.

A read that meets a continuation reference fails as `Error::Referred`, since the entries that it stands for
would be missed and the cache follows no reference. A read of Active Directory carries the domain scope
control of [MS-ADTS] 3.1.1.3.4.1.4, so a DC sends no reference for the naming contexts below the domain's,
which hold none of its accounts.

A domain whose section sets `certificates = yes` lets a TLS server find the user of a client certificate
([`certificate`](crates/truenas_ds_cache/src/certificate.rs)). Its read adds each user's published
certificates, `userCertificate` or `userCertificate;binary`, and in Active Directory its
`altSecurityIdentities` and the CAs of the forest's NTAuth store. In FreeIPA it adds the CAs that its
certificate store trusts for client authentication, which a host may read, and the CA of `cn=CAcert` only
where the server has no certificate store. The generation keys each mapping to its user: a published
certificate, and in Active Directory the issuer and serial number and the subject key identifier of KB5014754,
written with the serial's bytes reversed and the issuer's RDNs in the order of its DER. It also keys the
issuer and SID of [MS-PKCA] 3.1.5.2.1.3, whose SID must be the holder's own `objectSid`, as Microsoft's update
that added it requires, so a value that names another account's SID is passed over. An issuer's value is read
quoted, with a quotation mark in it doubled, or with the escapes of RFC 4514 §2.4.
`Cache::user_by_certificate` parses a certificate with OpenSSL, refuses one that does not allow digital
signatures and client authentication as sssd's default rule does, under which a certificate without the key
usage extension allows every use of its key (RFC 5280 §4.2.1.3), and also maps by the SID that Active
Directory's CAs write into a certificate. The issuer and serial number, the subject key identifier, the issuer
and SID, and the SID decide, which [MS-PKCA] 3.1.5.2.1.5 counts as strong, and a published certificate maps
only where none of them gives a user, since any user may publish a certificate on its own entry. A certificate
that `altSecurityIdentities` gives to two users maps to no one, and so does one published on two users that
nothing else maps, one that carries two SIDs, in its SAN URIs and the SID extension that its CA writes, and
one whose SID is another user's. The weak forms are not used. Nor is SHA-1 of the public key, whose input
[MS-PKCA] leaves open and whose hash is weak. An Active Directory user is mapped only from a certificate that
a CA of the forest's NTAuth store issued itself, as the CA's name and key identifier and the certificate's
signature show, since a CA beneath one of them is not trusted for logon. It does not otherwise check the
chain, which the server checks against the `Cache::trusted_cas` of the domain of the user that it maps to. A
member cannot read Active Directory's account state, so `Confirm` asks the domain's KDC by S4U2Self, as
Windows' own TLS server maps a certificate. A FreeIPA read takes neither `nsAccountLock` nor
`krbPrincipalExpiration`, so `Confirm` asks a FreeIPA domain's KDC the same way, which refuses a disabled user
with `KDC_ERR_CLIENT_REVOKED`. It asks about the principal that the cache keeps for a user. A FreeIPA user's
is its own, so a user whom the host's ID view renames is confirmed. An Active Directory user's is its
`sAMAccountName` as the directory writes it, at its domain's realm, so a KDC that holds apart two names that
fold alike finds the account. Where the cache keeps none, it asks about the account name at the domain's
realm. It counts `KDC_ERR_CLIENT_REVOKED`, `KDC_ERR_POLICY`, `KDC_ERR_NAME_EXP` and
`KDC_ERR_C_PRINCIPAL_UNKNOWN` as refusals, keeps each answer for `refresh` seconds, and fails closed on any
other error.

A FreeIPA domain that reads certificates also reads the enabled rules under `cn=certmap`, which go into its
context, and its users' `ipaCertMapData` and `mail` ([`certmap`](crates/truenas_ds_cache/src/certmap.rs)).
Where the domain holds rules, they map a certificate as sss-certmap(5) defines them and as sssd's IPA provider
applies them, in place of the published certificate. The rules go by priority, and the first whose matching
rule matches decides, even where its filter finds no one. A rule that names domains applies only where it
names this one, and a rule that sssd refuses is passed over. Where every rule is refused, the published
certificate maps again. A certificate reads as the rules see it. A name is the string that the manual page
calls RFC 4514's, as OpenSSL's RFC 2253 printing writes it, with the attribute names of NSS, and a SAN
template takes the last name of its kind. A mapping rule expands into an LDAP filter, whose values are escaped
as sssd escapes them. A `{cert!digest}` template takes the digests that sssd lists, which are the names that
OpenSSL registers for its digests, in either case, apart from the names of RSA signatures. The filter is
evaluated against indexes of the attributes that the domain's rules compare: `ipaCertMapData`,
`krbPrincipalName`, `krbCanonicalName`, `uid` and `mail`, and the published certificate. Each comparison
follows the attribute's matching rule over ASCII values. Where the cache cannot decide as sssd would in one
domain, the certificate maps to no one in any domain, since the user that the domain might give it and a user
of another domain are two users. That covers:

- a regular expression outside the dialect that the `regex` crate and glibc's POSIX matcher read alike;
- a pattern whose meaning depends on the locale, over text beyond ASCII;
- a pattern with an anchor, over text that holds a line feed, beside which glibc lets an anchor inside a
  pattern stand;
- the iPAddress SAN, which sssd reads as raw bytes;
- a filter of another attribute, or of substrings, presence or negation;
- two rules of one priority that both match, between which sssd's choice is undefined;
- a rule's entry with two values of its `cn`, its priority, its matching rule or its mapping rule, or with
  a priority that is no number, where sssd keeps the rules that it had.

A certificate that sssd cannot read maps to no one too, such as one with an x400Address or ediPartyName SAN,
two SIDs in its SID extension, or a serial number that is not positive. The key usage and extended key usage
that `Cache::user_by_certificate` requires still apply.

[`Cache`](crates/truenas_ds_cache/src/store.rs) answers by name, id, SID and UUID, and lists users or groups a
page at a time: those after the last name of the page before, within a prefix. A SID of an Active Directory
entry's history is a key of an index of its own, which a lookup by SID asks once the entries' own SIDs give no
entry, as a DC resolves a SID of an account's history to the account ([MS-LSAT] 3.1.1.1.7). It asks only for a
SID that no object that the build read holds as its own, served or not and user or group, and a build keeps
the SIDs of the objects that it does not serve in an index of their own. The entry's own SID tells the caller
which it matched. Two entries that hold one SID in their histories are passed over. Records are XDR, RFC 4506,
whose definition is in the module's documentation. An entry's identifiers are a union on the kind of its
directory, around the fields NSS gives, which every kind has. A SID is kept in the binary form of [MS-DTYP]
2.4.2.2, and is a key in that form. An entry's UUID, `Identity::uuid`, is its Active Directory `objectGUID`,
its FreeIPA `ipaUniqueID` where that is the text of a UUID, or its `entryUUID`, and it is a key in the byte
order of RFC 4122 §4.1.2. A DC gives a GUID with its first three fields little-endian, [MS-DTYP] 2.3.4.2, so
the key holds them reversed, which is the order of the GUID's string, 2.3.4.3. Records are read strictly, with
zero padding and no NUL in a text, and a record is decoded where the read transaction maps it. The store holds
the version of its layout and the Unicode version of the standard library that folded its names, and another
of either is refused when the cache is opened and again by each read. A build over a store of another version
begins from an empty store, so a toolchain that moves Unicode reads every domain whole again. A read of a
cache that a build of another version rewrote after it was opened is `Error::Stale`, and the cache must be
opened again. A path where no build was kept, missing or an empty directory, is refused and left as it was. A
name longer than 506 bytes, which leaves room in the 511 bytes of an LMDB key for the five before it in a run,
is keyed by its start and its SHA-256, and a lookup of an empty name finds no entry. A user's name that a
build stages under the RID of its primary group is cut the same way at 502 bytes, which leaves room for the
RID. Each read looks the version and the live generation up in its own snapshot.

A lookup by name takes a `Case`, and an entry of exactly the name asked for is the answer under each.
`Case::Daemon` then matches as the daemon of the entry's domain does. winbindd finds an Active Directory name
whatever its case. sssd matches a FreeIPA or LDAP name exactly under its default `case_sensitive`, which is
off for its AD provider alone. FreeIPA lowers names as it writes them, but sssd still matches them exactly.
`Case::Sensitive` matches exactly, and `Case::Insensitive` disregards case in every domain. A name is folded a
character at a time by the case pairs of the Unicode version that the standard library follows, and two
indexes keep each name behind the SHA-256 of its folded form. A capital lowers to the small letter that
`UnicodeData.txt` gives as its lowercase, where the small letter's uppercase is the capital again and
`SpecialCasing.txt` maps neither to more than one character, and every other character stays as it is. So İ, ẞ
and the Kelvin, Ohm and Angstrom signs stay as they are. Served names and homes are lowered the same way.
winbindd and smbd lower a name by the case pairs of Unicode 2.1.5, each of which the fold holds, so a name
that smbd lowered finds its entry. winbindd keeps the capitals that Unicode cased later, such as Ș and Ț, so
the cache serves `DOM\ștefan` where winbindd serves `DOM\Ștefan`. Several names that differ from the one asked
for in case alone, where none is exact, are `Error::Ambiguous`.

`Cache::user_by_name_matched` and `Cache::group_by_name_matched` also give a `NameMatch`, which says whether
the entry's name or an alias is the name asked for, differs from it in ASCII case alone, or was found through
the fold. A DC may hold two names that fold alike as two accounts, as a Samba DC holds "Ștefan" and "ștefan".
So a server that answers by name answers a `NameMatch::Folded` match of an Active Directory entry only once a
DC of the entry's domain resolves the name asked for to the entry's SID. Every DC matches ASCII case alike, so
a `NameMatch::AsciiCase` match needs no DC.

A lookup by name finds a FreeIPA or generic LDAP entry by an alias as it finds it by its name, under each
`Case` and in each form of the name, and gives the entry under its name. A listing gives each entry once,
under its name. A name beats an alias, so an alias that is another entry's name is dropped and reported while
both entries stay served. An alias that two entries share is dropped from both and reported, and so is an
alias that holds a NUL. An entry that is passed over takes its aliases with it. A group's members stay as
the directory wrote them. Each alias is a key of the folded index of its kind, which leads to the entry's
name.

A lookup by name also takes the other forms of a name that the domain's daemon takes, from what the build
records of how each domain names its entries. winbindd takes `DOMAIN\name`, where `DOMAIN` is an Active
Directory domain's NetBIOS or DNS name, and for a user `name@domain`, where `domain` is the domain's DNS name
or realm, since the DC resolves that form as a user principal name. It splits a name at its first `\` and its
first `@`. A bare name is the default domain's alone, since winbindd looks any other bare name up in the
host's own SAM. sssd takes `name@domain`, where `domain` is the domain's name and follows the name's last `@`,
and for FreeIPA `domain\name` too, but not for a generic LDAP domain. The domain is matched whatever its case,
and the name as `Case` says. A form finds only an entry of the domain that it names. An explicit user
principal name and FreeIPA's flat name are not held, so they find nothing.

[`tests/config.rs`](crates/truenas_ds_cache/tests/config.rs) holds every option of every kind, the defaults,
and the refusals. Unit tests hold records to bytes written out by hand from RFC 4506 and [MS-DTYP] 2.4.2.2, a
UUID's bytes to the example of RFC 4122 §3, a GUID that a packet carries to the UUID of its string, [MS-DTYP]
2.3.4.2 and 2.3.4.3, the store's lookups and pages over a temporary environment, names longer than an LMDB
key, the matching of case and the folded keys, how a lookup's name matched, a name's fold to the case pairs of
Unicode, the forms of a name that the daemons take, and the naming and nesting rules. They hold the Active
Directory mapping of groups, members, homes and shells, the search for the primary groups by SID, `min_id`,
FreeIPA's entries with an id of 0, the entries named `root`, a FreeIPA and an Active Directory user's
principal, the home and the shell that a domain gives its users, the aliases that the
readers give, an ID view written to the mirror a page at a time, an override found by its key, a view that
changed told by its SHA-256 and a view that its read did not keep whole refused, an empty member value, which
names no member, a certificate that names two users, and the servers whose names go into a URI. They hold an
Active Directory member to the entry of its GUID whatever DN its value gives, a member without its GUID
refused, a domain's SID held to its trust's and to one domain, and an extended DN read as its DN with the rest
of a value asked for with the search's controls, against a scripted directory. They hold the staging to
members found by DN through nesting and a loop, runs merged in order a record at a time, an id that two
entries share passed over in a batch and across batches, and so is a UUID, an alias found under each `Case`
and listed once, a name that beats an alias, an alias that two entries share, aliases that are not served, a
reader that sees the last build while one is under way, a second build refused, a change that the next build
makes still marked after the last build's commit, a reader refused once the store's version or the Unicode of
its fold changes under it, a build over another version begun from an empty store, domains staged apart, an
entry with a NUL in a text, in its DN or in an attribute's name passed over, an entry that comes back with a
NUL in its DN taken out of the mirror, and what a read passed over reported by its own domain's derivation.
One holds a walk to batches that wait for the one being put, against a scripted directory whose pages come
faster than a batch is put. [`tests/build.rs`](crates/truenas_ds_cache/tests/build.rs) builds on a loop of its
own a generic LDAP domain from a scripted directory, which takes a simple bind with the password of a secrets
file and gives users a page at a time and a group's members in parts. A second domain that is not read whole
names a server that is not there. Another holds a read whose directory leaves a search unanswered to an end at
the domain's timeout, and another the trusted domains of a joined domain that is not read passed over.
[`tests/refresh.rs`](crates/truenas_ds_cache/tests/refresh.rs) builds and refreshes a generic LDAP domain
against a scripted directory that changes between runs and answers a read of changes by `entryCSN`. It holds a
change read from a server whose clock is years behind the cache's, a domain read whole under new settings, a
domain under RFC 2307 that keeps neither the DN index nor an old DN through a move while one under RFC 2307bis
keeps both, an entry whose text or DN holds a NUL passed over and reported, a refresh run once more that
reports what its first run passed over, a second `uid` and `cn` found as aliases until a refresh reads them
gone, an account made again under its name taken out by one more run with the check, and entries that go on
sharing a key passed over and checked once. Another starts a build on another thread from the callback of a
build that stopped at a read or at the check, and the second build is not refused.
[`tests/memory.rs`](crates/truenas_ds_cache/tests/memory.rs) builds 120,000 users and their groups from a
scripted directory that makes each page as it is asked for, and holds what the build adds to the process's
anonymous memory to 120 MiB, which the users alone would pass. It is a binary of its own, so that no other
test shares the memory it measures, and it skips under memcheck, which keeps its own. Both need io_uring, and
`TRUENAS_REQUIRE_IO_URING=1` turns their skip into a failure.
[`tests/scrub.rs`](crates/truenas_ds_cache/tests/scrub.rs) watches the allocator for a copy of a password
freed with its bytes. [`tests/confirm.rs`](crates/truenas_ds_cache/tests/confirm.rs) has `Confirm` ask a KDC
of MIT Kerberos of its own about a FreeIPA domain's users, and holds a principal that may have no tickets, one
that has expired and one that the KDC does not hold to refusals, and a user whom an ID view renames to a
confirmation by the principal that the cache keeps for it. It needs the MIT KDC tools, and
`TRUENAS_DS_REQUIRE_KDC=1` turns their absence into a failure. The live suites of `truenas_ds_client` and
`truenas_ipa` build the cache from their directories, with the settings their daemons run under, and compare
every user and group with the daemon's answer. These are winbindd as an Active Directory member under
`idmap_rid` and then under `idmap_ad`, for which the suite gives its own entries RFC 2307 attributes, sssd
over the sssd suite's `slapd` under RFC 2307, and sssd with IPA's provider. The member runs with `winbind
expand groups` deep enough to expand every nesting of its domain, so an Active Directory group's members are
held to winbindd's, apart from computers, which the cache does not hold as users. sssd can give one member
twice, so members are compared as sets. Each cached SID is held to winbindd's mapping or sssd's SID. The
Active Directory suite holds its own entries' SIDs and GUIDs to the directory's, the FreeIPA suite its users'
`ipaUniqueID` and SID, and the sssd suite the `entryUUID` that its LDIF gives each entry. Each suite finds
those entries by their UUID, and the Active Directory suite has the DC find each by its UUID's text as the
string of a GUID, [MS-ADTS] 3.1.1.3.1.2.4. The FreeIPA suite builds from the joined host's key table, and
holds the process's default credential cache to the ticket it held before the build. It finds the SMB service
that its host added in the cache by each of the names that sssd gives it. The sssd suite builds
again over TLS with a client certificate, whose subject alone may read the directory there. Each suite asks
its daemon and the cache for a name in another case: winbindd and `Case::Daemon` find it, and sssd and
`Case::Daemon` do not. The sssd suite's directory holds a user and a group named `root`, a user with that name
beside its own and a group with a member of that name. sssd and the cache give neither the user nor the group
by that name or by its id, and both leave that member out. The builds there set `verify = 0`, since those
daemons answer at sockets of their own
and NSS asks the system's. The Active Directory and FreeIPA suites then run one build with `verify` in a child
that enters a mount namespace with the daemon's sockets at the system's path. That child runs outside
memcheck, which does not follow `unshare`. The build passes, and it fails where the ids differ from
winbindd's or where no sssd answers. Each suite gives its cache the home and the shell that its daemon serves,
which are winbindd's templates in the Active Directory suite and `unix_nss_info` in the sssd and FreeIPA
suites. The FreeIPA suite gives its sssd the cache's own home and shell as `fallback_homedir` and
`default_shell`, for an entry that holds none. Each of those suites also finds every cached user and group
again by its
id and its SID, and the daemon gives the same name for each id. The Active Directory suite serves a user and a
group whose names hold Ș under the small letter, finds each through the fold by the name that winbindd gives
it, and gives it winbindd's id. The sssd suite and the Active Directory suite then change their directories
and refresh. A refresh after no change keeps the last cache, a refresh holds a removed entry until it checks
for removals, and the refreshed cache equals a new build entry for entry. The Active Directory suite also
renames the RDN of a member of its group, which Samba records on the member alone, and changes an account's
name. It then makes new accounts at the renamed member's old DN and at a deleted member's DN, which the group
still does not take in. Each suite then publishes a certificate it makes on a user and maps it. The Active
Directory suite puts the CA that makes its certificates in the forest's NTAuth store while it maps them, and
takes it out again. It also maps by issuer and serial a certificate that another user publishes too, by
subject key identifier, by issuer and SID and by SID, passes over an issuer and SID that names another user's
SID, refuses a weak mapping, holds the CAs to NTAuth's, and has `Confirm` refuse a disabled and an expired
user and find the user whose name holds Ș by its own account name, against Samba and Windows. The FreeIPA
suite holds that the host reads the CAs of the certificate store. Before sssd starts it adds rules of its run,
each over an issuer of the run's own, and its mapping step holds the cache to sssd's lookup of the users of a
certificate. That covers `ipaCertMapData`, `mail`, an LDAPU1 template, a rule outranked by priority, a rule of
another domain, a disabled rule, two users that one rule finds, a published certificate through the default
mapping, and a certificate that no rule matches. `Confirm` refuses the disabled and expired users there. The
sweeps take the rules of earlier runs.

The crate knows how winbindd and sssd present a directory and nothing above that. Which domains, when to
build and refresh, and who may read the store are the consumer's.

## `truenas_ds_client`

The client protocols of winbindd and sssd over their Unix sockets — passwd
and group entries, a user's groups, SIDs and the ids they map to, and
winbindd's domains. The crate speaks both wire formats itself and links no
C.

Each daemon has a module,
[`winbind`](crates/truenas_ds_client/src/winbind/mod.rs) and
[`sss`](crates/truenas_ds_client/src/sss/mod.rs), of the same three parts:
`Request` builds a request and `Reply` reads a reply without I/O, and
`Client` sends over the socket. Nothing is shared between the two but the
entry types, the error, and the connection.

winbindd's format is two fixed C structures, 2136 and 4008 bytes, in the
host's byte order, each followed by variable data. Interface version 33
alone: the client asks the version first and another one is
`Error::Version`.

sssd's is a header of four words — length, command, an errno, one reserved
— then a body per command, in the host's byte order. `sss::Client` speaks
to the NSS responder, protocol version 1, which it offers first. A
responder reads no more than 1024 bytes of request, and 10 times that for the users of a certificate, which
`name_by_certificate` and `names_by_certificate` send in base64. No result is
`Ok(None)`, an errno in the header is `Error::Status`, and a reply to
another command drops the connection. A group list is as many ids as the
responder counts, not as many as the body holds: it sizes the body for more
than it counts, and counts none for a user in no group as for a name it
does not know.

`sss::Pam` asks the PAM responder, protocol version 3, whether an account
may be used: the account phase of a login and nothing else of one. sssd
2.9.9 keeps a socket for root alone, in `private` under its socket
directory, and that one is used where it exists. sssd 2.10.1 has one
socket for every caller, and a private socket that refuses the connection,
as one that an earlier sssd left behind does, gives way to it at each
connect. The request is items between two marker words — the user, the
service, and the caller's process id, which version 3 requires — and the
reply is a PAM result and a list of items, of which the domain's name is
kept. What the result rests on is the domain's access provider: `permit`,
sssd's default, passes any account it finds.

[`Client`](crates/truenas_ds_client/src/client.rs) at the crate's root is
one handle over either daemon for the questions both answer, and it is where
their answers are made the same. Neither daemon's list of a user's groups
need hold the user's primary group: sssd lists the groups a user is a member
of, and winbindd the groups of the user's token, which under idmap_ad may
leave out the group that `gidNumber` names. So the handle adds the primary
group where it is missing. It asks for a user's groups only once it has the
user's entry, so a failure of winbindd to list them is `Error::Failed` and
not `None`. sssd maps one SID or id a request, and refuses
with `EINVAL` the SID of an entry that has none, a well-known SID among
them, which the handle reads as no SID. winbindd asks each id as a uid or a
gid, so the handle asks an id of both kinds as a uid and, where that gives
no SID, as a gid. Names are not translated: each daemon takes and gives its
own form. `domains` is winbindd's to answer and `account` sssd's, and each
is `None` from the other.

A socket is trusted by who owns it. The directory and the socket must
belong to the user the daemon runs as, root unless the caller says
otherwise, and neither may be a symbolic link. The toolchain has no stable
peer-credential call, and the crate has no `unsafe` to make one. The check
and the connection each look the path up, so no other user may write to
the directory unless it is sticky, and the directories above it must be
ones only root can change.

A client holds one connection and replaces it where the daemon has closed
it: winbindd sheds idle clients once it has `winbind max clients` of them,
and an sssd responder closes any that sat idle for `client_idle_timeout`, a
minute unless configured. [`Link`](crates/truenas_ds_client/src/link.rs)
sends the request that met the closed connection once more on a new one,
after the version is asked again. A walk is not resumed, since its place is
state of the connection it began on. Any other failure in a transfer drops
the connection, so nothing is written behind a reply that was not read to
its end. A connect waits no longer than the client's timeout, which it
sets as the socket's send timeout first, since a connect to a full backlog
otherwise waits without limit. A timeout of zero is refused whether or not
a connection is open. The root handle opens its connection to the PAM
responder under its own timeout. A child after `fork` drops the connection
it inherited and opens one of its own, and its requests carry its own
process id, since the daemon answers in order and either process could
read the other's reply.

winbindd answers a lookup of a name it does not know and one whose domain
it could not ask the same way, so both are `Ok(None)`. An entry's names
must be UTF-8 and present, its descriptive fields decode lossily, and its
password fields are dropped. The name of a SID must be present too, except
for a domain's own SID, which winbindd names with an empty one.

winbindd of interface version 33 sends no status with the failure of any
request the crate makes, so a failed `ping_dc` is `Error::Failed`. It
answers a step of a walk that failed as it answers the walk's end, so a
walk that fails part way ends early and without an error. Its domain list
counts every domain of its cache and leaves out one whose trust it cannot
name, so the lines may be fewer than the count, and are never more.

Mapping requests are cut to 512 SIDs or ids, under the 128 KiB of data the
daemon reads behind a request. An enumeration belongs to the connection, so
its iterator borrows the client and ends the walk when dropped.

[`tests/client.rs`](crates/truenas_ds_client/tests/client.rs) runs the handle
against both daemons scripted, and each live suite asks it once more. It
also runs a copy of itself under a umask of 002, whose scripted daemons'
socket directories set their own modes and must still be trusted.

[`tests/winbind_wire.rs`](crates/truenas_ds_client/tests/winbind_wire.rs) places
every field by hand at its offset.
[`tests/winbind_client.rs`](crates/truenas_ds_client/tests/winbind_client.rs) runs
the client against a scripted daemon.
[`tests/winbindd.rs`](crates/truenas_ds_client/tests/winbindd.rs) runs real
winbindd out of a temporary directory as the controller of a domain of its
own, so what it must answer follows from that configuration and the
system's passwd and group files. It needs root, `setpriv`, `unshare`, and
`winbindd`, `pdbedit` and `net` of interface version 33, from
`TRUENAS_DS_SAMBA_BIN` or the system directories;
`TRUENAS_DS_REQUIRE_WINBINDD=1` turns its skip into a failure. A daemon
enumerates nothing of the domain it controls, so batches of entries are
read against the scripted daemon only.

Samba's tools reach winbindd through its client library, at a socket path
fixed in the build that `winbindd socket directory` does not move: the
system's daemon, where one runs. The suite runs them with `_NO_WINBINDD=1`
and writes the account database before its own daemon starts, so nothing is
asked of a winbindd it did not start. winbindd runs in a pid namespace of
its own, which `setpriv` and `unshare` end when the thread that started it
ends, so nothing it starts outlives the suite however the suite ends. A
shell is the namespace's first process and winbindd its child, since
winbindd's domain children report a domain online only to a parent whose
pid is above 1. The suite fails if a process that names its directory is
left.

[`tests/sss_wire.rs`](crates/truenas_ds_client/tests/sss_wire.rs) and
[`tests/sss_client.rs`](crates/truenas_ds_client/tests/sss_client.rs) are the same
two for sssd. [`tests/sssd.rs`](crates/truenas_ds_client/tests/sssd.rs) runs real
sssd, whose configuration, cache and sockets are at paths fixed in its
build: the suite gives it a mount namespace where those are private and its
socket directory is the suite's own, and a process namespace that ends
everything it started. Its first domain is the proxy provider over passwd
and group files the suite writes, with the `simple` access provider
allowing one of its two users. Its second is a directory that `slapd`
serves on a loopback port, whose entries carry a SID as text and one of
whose users has expired, so SIDs, stored attributes and an expired account
are read from the real daemon. A `truenas_ds_cache` built from that
directory is held to sssd's answer for each of its users and groups.
slapd also serves the directory over TLS on a second port, where only the
subject of a client certificate may read it, and a cache built there with
that certificate reads it whole. It needs root, `unshare`, `mount`,
`chroot` and an installed sssd, and for the directory `slapd` as Debian
lays it out and `openssl`;
`TRUENAS_DS_SSSD_ROOT` and `TRUENAS_DS_SLAPD_ROOT` take either from another
root file system, such as an unpacked TrueNAS image. Without slapd the
suite runs the domain of files alone, and without the rest it skips;
`TRUENAS_DS_REQUIRE_SSSD=1` makes either a failure. An sssd that exits
once started is a failure, and so is a temporary directory under one that
the namespace covers. The suite sets `client_idle_timeout` to its floor of
ten seconds and waits it out, to see the responder close a connection and
the client's next call answered.

[`tests/samba_ad.rs`](crates/truenas_ds_client/tests/samba_ad.rs) provisions a
Samba AD domain controller in a temporary directory and runs it in network,
mount and pid namespaces of its own. `/run` and Samba's state directories
are tmpfs there and `/etc/hosts` names the DC, so nothing of the host's
Samba is read or written. Provisioning writes every setting of the
configuration it loads into the DC's, so it loads an empty one. The
accounts are added with `samba-tool` before the DC starts. The suite then
asks the DC's own winbindd through the winbind client and the one handle,
the KDC for S4U2Self tickets through `truenas_krb5`, and the directory
through `truenas_ldap`, which are dev-dependencies for this suite and
the next. Samba's KDC refuses a disabled account with
`KDC_ERR_POLICY`, an expired one with `KDC_ERR_NAME_EXP` and a locked-out
one with `KDC_ERR_CLIENT_REVOKED`, and issues a ticket for an account whose
password must be changed; the suite holds it to that. It needs root,
`unshare`, `mount`, `ip`, and Samba's AD DC with its provisioning data;
`TRUENAS_DS_REQUIRE_SAMBA_AD=1` turns its skip into a failure. The
temporary directory must not be under one that the namespaces cover.

[`tests/active_directory.rs`](crates/truenas_ds_client/tests/active_directory.rs)
runs against a domain controller the environment names, and nothing of one
is in the repository: `TRUENAS_DS_AD_SERVER`, `TRUENAS_DS_AD_PASSWORD` for
the administrator `TRUENAS_DS_AD_ADMIN`, `Administrator` unless set,
`TRUENAS_DS_AD_ADDRESS` where the controller's name does not resolve here,
and `TRUENAS_DS_AD_DOMAIN`, `TRUENAS_DS_AD_REALM` and `TRUENAS_DS_AD_BASE`
where they are not the controller's domain's. As the administrator, over
LDAP bound with Kerberos, it adds an organizational unit with a user in
each state an account can be in, a service with a principal name, a group,
and a fine-grained password policy that locks one user out at its first
wrong password; passwords are set through `unicodePwd`, which the
directory takes over the sealed connection. A domain controller closes a connection that has been idle for
`MaxConnIdleTime`, 900 seconds unless set. The administrator's connection opens and binds again where it is
no longer open, because a run that compares every entry of a large domain leaves it idle for longer.
It reads each state back, asks
the KDC for each user's own ticket and, as the service, for one in each
user's name. It gives alice a user principal name under another suffix, gets
her a ticket by it as an enterprise name and asks S4U2self for it. It gets a
ticket and changes a password armoured with the service's ticket, demanding
FAST of Samba and trying it with Windows. It adds a computer account and gets a ticket with keys derived
under the salt that [MS-KILE] 3.1.1.2 gives computers. Keys under the
principal's default salt are refused. Then it joins a host of its own with
`net ads join`, naming the controller with `-S` since a hosts file holds no
SRV records and putting the computer in the suite's organizational unit
with `createcomputer`. It runs winbindd as that member under `idmap_rid`,
so every id is the range's first plus the RID and every mapping
`ID_TYPE_BOTH`, and asks it through the winbind client and the one handle.
It builds a `truenas_ds_cache` of the domain with the member's settings,
holds every user in it and every group's name and id to winbindd's
answer. The member keeps its keys in a dedicated key table, which must hold
its account's principal, and that build binds as the member from it. A
build that names an absent key table fails. Where `TRUENAS_DS_AD_DNS=1`
says that this host's DNS serves the domain, a build with no `servers`
finds the controller through it and keeps it in its cache of lookups, and a
generic LDAP domain with no `uris` finds it through the domain's `_ldap._tcp`
records and reads the suite's own user and group under its organizational unit, bound with the
administrator's ticket.
Where `TRUENAS_DS_AD_SAM_LDB` names the DC's own database, as CI's Samba job sets it, the suite writes a
SID into the history of alice and of its group with `ldbmodify`, since Samba refuses `sIDHistory` over
LDAP, and finds both in a cache built from the domain by those SIDs. Without it that step is ignored.
Then it gives its own entries RFC 2307 attributes, starts
winbindd again under `idmap_ad` with `schema_mode = rfc2307`,
`unix_primary_group` and `unix_nss_info`, and compares a cache built
under the same mapping again. alice gets a uid, a gid, a home, a shell
and GECOS, the group a gid, and the accounts in the other states a uid
alone, so that their gid is Domain Users' where the domain gives Domain
Users one. CI's job gives its throwaway controller's Domain Users a gid in
the suite's range, and the suite changes no entry but its own. Samba's
cache keeps no id that a mapping gives, so that the second mapping does
not answer with the first one's ids, and it leaves.
`TRUENAS_DS_AD_TRUSTED_SERVER` names a controller of a domain that trusts
the joined one, and `TRUENAS_DS_AD_TRUSTED_ADDRESS` gives its address where
its name does not resolve here. The member then maps that domain under
`idmap_rid` too. The cache built under `idmap_rid` reads it through the
trust, and each of its entries agrees with winbindd as the joined domain's
do. That build keeps a cache of lookups, and the DC that the read through
the locator was bound to must be kept as the domain's last used. The suite asks for both as of the build's
end, because they are kept for 15 minutes and a comparison at scale takes longer. Under `idmap_rid` each
other form of a name that winbindd takes gives what winbindd gives. These are a
domain's DNS name before the account name, a user's UPN under the domain's
DNS name or realm, and a bare name. The trusted domain's SRV records must
resolve through the host's nameservers. `TRUENAS_DS_REQUIRE_AD_TRUST=1` makes
a run without a trusted domain a failure.
The tools take the administrator's password from `PASSWD`, so none
is written to a file.

The KDC's answers are the vendor's, and the root DSE's `vendorName` tells
Samba's from Windows'. A user's own request is refused as [MS-KILE]
3.3.5.6.3 has it, by both: `KDC_ERR_CLIENT_REVOKED` for a disabled, an
expired or a locked-out account and `KDC_ERR_KEY_EXPIRED` for a password
that must change, which Samba's `samba_kdc_map_policy_err` matches. No
specification says how a KDC answers S4U2Self in the name of an account in
each state: [MS-SFU] 3.2.5.1 checks the names alone. So those answers are
each KDC's own. Windows refuses a disabled, an expired and a locked-out
account with `KDC_ERR_CLIENT_REVOKED`. Samba's KDC goes by Heimdal's
`kdc_check_flags`: `KDC_ERR_POLICY` for a disabled account and
`KDC_ERR_NAME_EXP` for an expired one. Neither holds the password against
S4U2Self. Active Directory names the RFC 4532 response with the request's
OID, which the RFC leaves out.

Every entry the suite writes is named `tnad` and the run's tag that `truenas_testkit` makes, and it
touches no entry not so named: a name the directory matches to the prefix
must be the prefix and digits exactly. When the suite ends it removes what
it wrote, whatever failed, over a connection of its own. A run that is
killed leaves its entries, so when the suite starts it removes any of
another run's that is an hour old. A younger one may be a run still going.
The passwords it sets are made when it runs. The member
needs root, `setpriv`, `unshare`, and `net` and `winbindd` of interface
version 33, from `TRUENAS_DS_SAMBA_BIN` or the system directories. Without
a controller it skips, and without the tools it runs the rest;
`TRUENAS_DS_REQUIRE_AD=1` makes either a failure. CI's `directory` job
provisions two Samba domains on loopback addresses, with a two-way forest
trust between them, and runs it there with both gates set. Each DC has a
`/run/samba` of its own, since two DCs cannot share Samba's runtime
directory. A change to what the suite covers also runs it against a Windows
controller.

## `truenas_krb5`

Links the system MIT `libkrb5` (and `libk5crypto`, where
`krb5_c_string_to_key_with_params` lives). Kerberos state is host state —
`krb5.conf`, key tables, credential caches — shared with every other
consumer, and one implementation must interpret it, so there is nothing to
vendor.

Every handle owns its `krb5_context`. libkrb5 binds a handle to the context
that produced it and forbids concurrent use, so [`src/context.rs`](crates/truenas_krb5/src/context.rs)
gives each `Keytab` and `Ccache` a context of its own: the types are `Send`
and not `Sync`, handles never mix across values, and there is no context
type in the API. The cost is one configuration read per value, which is why
`kinit_keytab` takes names and resolves the handles itself rather than
accepting them.

Error messages are captured, not deferred. `krb5_get_error_message` can
carry detail about the specific failing call and only until the next call on
the context, so [`Error`](crates/truenas_krb5/src/error.rs) records the message the
moment a non-zero code is seen and owns it thereafter. `ErrCode` is the krb5
com_err table — variant names verbatim from `krb5.h`, values pinned to the
linked library — and the table has retired slots, so it is `from_raw` over a
match, not a range. System `errno` values pass through raw, and this crate's
own refusals (interior NUL, non-UTF-8 identity) are `EINVAL`.

Key tables go through the library in every direction.
[`Keytab::from_bytes`](crates/truenas_krb5/src/keytab.rs) backs a `FILE` table
with an anonymous `memfd` reached through `/proc/self/fd`, and `as_bytes`
serializes by writing entries into a fresh one and reading the file back, so the
on-disk format is always libkrb5's own — key material from a database column
never touches a filesystem path. The `FILE` writer stamps its own write time, so
a serialize round trip preserves principals, keys, versions, and enctypes but
not timestamps, which [`tests/krb5.rs`](crates/truenas_krb5/tests/krb5.rs)
states. Key bytes are scrubbed before release and redacted in `Debug`, and so is
the copy of a password that a call makes for the library, on every path. A `memfd` table and the one that
`as_bytes` writes are zeroed before their descriptors close, which the hermetic suite holds through a
descriptor of its own. A
`memfd` table's name names the descriptor that its `Keytab` holds, so it is
valid only while the `Keytab` lives. A `MEMORY` table is refused, since the
library frees an entry that a removal takes while an iteration stands on it.

[`etype_info`](crates/truenas_krb5/src/init.rs) asks the KDC for the enctype, the salt and the
string-to-key parameters that it holds for a principal, from the etype-info of RFC 4120 §5.2.7.5 in its
answer to a first request for an initial ticket. The KDC suite holds them to the default salt of a principal
and to the salt of one whose key has none of the realm, and gets a ticket with a key made under the latter.

`InitOptions::renewable` asks for a renewable ticket-granting ticket, and
[`Ccache::renew`](crates/truenas_krb5/src/ccache.rs) renews it (`kinit -R`)
and puts the renewed ticket in place of every ticket that the cache held,
keeping its configuration entries. It builds the new contents in a memory
cache and moves that over the cache whole with `krb5_cc_move`, so a renewal
that fails leaves the cache as it was.
[`kinit_certificate`](crates/truenas_krb5/src/init.rs) gets a ticket with
PKINIT, RFC 4556. It gives the identity and the anchors to the library as
`X509_user_identity` and `X509_anchors`, with no password and no prompter.
`InitOptions::kdc` may be the `https://` URL of a KDC proxy of [MS-KKDCP],
which the library speaks through its TLS plugin. The pinned profile then
names the URL as the realm's KDC, primary KDC and password server, and
`InitOptions::proxy_ca` becomes its `http_anchors`. A URL, a path or a realm
that the profile cannot hold is refused with `EINVAL`.

The KDC suite renews a ticket and is refused a renewal of one that is not renewable. A child whose files are
held to 512 bytes fails to write a renewal and leaves the cache's ticket in place, and an armour cache keeps
its `fast_avail` entry through a renewal. It issues a CA, the KDC's certificate for `krbtgt` with
id-pkinit-KPKdc and the client's with id-pkinit-KPClientAuth, each naming its principal in the SAN of RFC 4556
§3.2.2, and gets a ticket with them. It runs a KDC proxy over TLS that relays each KDC-PROXY-MESSAGE of
[MS-KKDCP] 2.2.2 to the rig's KDC and gets a ticket through it. Under a CA that issued neither certificate,
both are refused. Those two steps skip without the library's PKINIT and TLS plugins (`krb5-pkinit`,
`krb5-k5tls`), and `TRUENAS_KRB5_REQUIRE_PLUGINS=1` makes the skip a failure.

Principals parse and unparse through the library, whose quoting rules are the
wire contract; realm and components must be UTF-8, because they are identity.
[`tests/krb5.rs`](crates/truenas_krb5/tests/krb5.rs) is hermetic because each case
re-executes with a generated `KRB5_CONFIG`. It reproduces the DES3 vector of
RFC 3961 Appendix A.4 and the AES-SHA2 vectors of RFC 8009 Appendix A byte
for byte. The AES-SHA1 vectors of RFC 3962 use iteration counts below the
4096 that libkrb5 accepts. [`tests/kdc.rs`](crates/truenas_krb5/tests/kdc.rs) pins
that derivation instead, because a key table this crate derives from a
password must pass a real AS exchange against a throwaway KDC there. That
suite skips without the MIT KDC tools. `TRUENAS_KRB5_REQUIRE_KDC=1` makes
the skip a failure.

[`string_to_key`](crates/truenas_krb5/src/keytab.rs) derives a key from a password with a salt and an
iteration count that the caller gives. `KeySpec::Salted` adds such a key to a key table. Both serve a
principal whose KDC does not salt its keys with the principal's name, such as an Active Directory computer
account. `Keytab::rotate` writes a set of principals' keys at a key version for each enctype. It keeps their
entries of the version before and removes the older ones. A principal matches by its realm and components,
whatever name type it was written with, and an entry whose principal is not UTF-8 belongs to another
principal. Every key is derived before any entry is removed, so a key that the library refuses leaves the
table as it was. The hermetic suite holds a refused RC4 key to a table left as it was, and a rotation to an
entry that is not UTF-8, which it keeps. libkrb5 refuses an iteration count below the enctype's default with
`KRB5_ERR_BAD_S2K_PARAMS`. It refuses any count for an enctype that takes none. No published vector has a
count above the default, so the suite holds such a count's key apart from the default's.

`kinit_keytab_with` and `kinit_password_with` take [`InitOptions`](crates/truenas_krb5/src/init.rs), which
asks for a ticket lifetime in whole seconds. `InitOptions::forwardable` asks for a forwardable ticket-granting
ticket, which a service needs for constrained delegation. `InitOptions::kdc` names the KDC to ask in place of
the realm's. The call's context takes a configuration whose subsection for the realm names that KDC as its KDC
and its primary KDC, and its host without the port as the password server and the admin server, which keep
their own ports. The library asks a realm's primary KDC again after a refusal from another, so the primary is
the KDC named too. A unit test holds that host to a name, a bracketed IPv6 address and a bare one. The
subsection is marked final, so the host's files add no server to it, and it holds every other relation that
the host's configuration gives the realm. Each value is quoted so that the library reads it back as the host's
file gives it, and a relation that a line of the file cannot hold refuses the pin with `EINVAL`. Unit tests
hold the copied relations, a subsection and the anchors of a proxy among them, to their values. The context
reads the configuration from a memfd that it holds, so nothing is written to disk, and it reads the realm's
KDC and primary KDC back from the library. A configuration that the library did not read, as in a process
without `/proc`, refuses the pin with `ENOENT`, which a unit test holds. A locate plugin of the library
answers before any configuration, and no setting turns one off, so a pin holds only where no such plugin
answers for the realm. `tests/kdc.rs` gets a ticket from the KDC named. It is refused at a port where nothing
listens, though the realm's own configuration names the KDC that answers. The client asks for an end time on
its estimate of the KDC's clock. The KDC caps that time at the principal's and the realm's limits. A lifetime
that the library cannot take is `EINVAL` before anything is resolved.
[`tests/kdc.rs`](crates/truenas_krb5/tests/kdc.rs) checks that a half-hour request ends half an hour after
some moment of the call. It also checks that a two-day request ends at the realm's one-day limit, counted from
the ticket's issue. `Ccache::principal` reads the client that a cache's credentials belong to.
A call that fails destroys a `MEMORY` cache that held no principal before it, since the library keeps
every memory cache that a name made until it is destroyed, and it keeps any other cache. The hermetic suite
holds a thousand such failures to no growth of the heap.

[`service_ticket_at`](crates/truenas_krb5/src/ccache.rs) gets a ticket to a service with the ticket-granting
ticket of a cache, RFC 4120 §3.3, from a KDC that the caller names, under the pin of `InitOptions::kdc` for
the realm of the cache's principal. It stores the ticket in the cache, so a GSS-API initiator that later asks
for the service with the cache finds the ticket there and asks no KDC. A ticket that the cache holds already
is given back without asking the KDC. `tests/kdc.rs` runs a child whose configuration names a port where
nothing listens as the realm's KDC. There an initial ticket that is not pinned is refused, and an initial
ticket and a service ticket from the KDC named are had. The service ticket then comes back from the cache
under a pin to the port where nothing listens.

[`change_password`](crates/truenas_krb5/src/password.rs) and
`change_password_keytab` change a principal's own password through the
KDC's password service, RFC 3244's change. The initial ticket for
`kadmin/changepw` that RFC 3244 asks for comes from the old password or a
key table, and is not stored. A host changes its own password this way.
`change_password_at` and `change_password_keytab_at` take the KDC to ask,
whose host is the password server too, so a change and the key version that
the caller reads next come from one DC.
`Ccache::set_password` is RFC 3244's set, with a ticket that the cache's
ticket-granting ticket gets. The KDC decides who may set whose password. A
refusal is `PasswordError::Refused` with the result code of RFC 3244 §2,
which the `KRB5_KPASSWD_` constants name, and the library's reading of the
reply, which for Active Directory includes
its password policy. [`tests/kdc.rs`](crates/truenas_krb5/tests/kdc.rs) runs
`kadmind` as the realm's password service and takes the result codes from
its source. Those are `KRB5_KPASSWD_SOFTERROR` for a password the policy
refuses, `KRB5_KPASSWD_ACCESSDENIED` for a set the principal may not make,
and `KRB5_KPASSWD_INITIAL_FLAG_NEEDED` for a set of one's own password
without an initial ticket. MIT's `kdb5_util` makes `kadmin/changepw` refuse tickets got
with a ticket-granting ticket, so the realm there allows them, as Active
Directory does.

[`Ccache::s4u2self`](crates/truenas_krb5/src/ccache.rs) asks the KDC for a ticket
to the cache's own principal in a user's name. No password is involved, and
a KDC decides the request as it would the user's own, so its refusal is the
account's state as the KDC holds it. [`tests/kdc.rs`](crates/truenas_krb5/tests/kdc.rs)
reads each from the throwaway KDC: unknown, expired, barred from tickets,
and locked out by a failed password, and a ticket all the same for a
principal whose password has expired. The ticket is not stored, so the next
call asks the KDC again. `krb5_get_credentials_for_user` is exported by the
library and declared in no installed header, so its prototype in
[`src/ffi.rs`](crates/truenas_krb5/src/ffi.rs) is the one there that is not
`krb5.h`'s.

`InitOptions::enterprise` takes the principal as an enterprise name of RFC 6806 §5, such as a user principal
name whose suffix is not the realm. It is parsed with `KRB5_PRINCIPAL_PARSE_ENTERPRISE`, which makes the name
one component whose realm follows a second `@` or is the default one, and the request asks the KDC to
canonicalize it, so the cache that the call writes holds the name that the KDC answers with. Under
`InitOptions::kdc` the pinned profile is the enterprise name's realm and not a realm named after its suffix.
[`Ccache::s4u2self_enterprise`](crates/truenas_krb5/src/ccache.rs) asks S4U2self for such a name, and the
ticket names the user as asked, [MS-SFU] 3.2.5.1.2. `InitOptions::armor` armours the request with the
ticket-granting ticket of a credential cache, RFC 6113 §5.4.1.1. `Armor::Try` armours it where the cache
records that its KDC offers FAST. `Armor::Demand` armours it whatever the cache records and fails where the
KDC does not take FAST. Both settings apply to `etype_info`, and with the KDC to ask to
[`change_password_with`](crates/truenas_krb5/src/password.rs), whose ticket for `kadmin/changepw` they get.
The hermetic suite holds an enterprise name to one component of name type 10 and to its unparsed form, and
an enterprise name asked at a pinned KDC to its own realm. It holds `Demand` armour from a cache that is not
there to a refusal before any KDC is asked, where `Try` goes on without armour. The KDC suite runs a second
child under a configuration that sets `disable_encrypted_timestamp`, which leaves encrypted challenge, RFC
6113 §5.4.6, as the only preauthentication. There a password ticket without armour is refused, and one with
either armour and a password change with armour are had. Under a KDC named in place of the realm's, the
realm keeps that setting, so a ticket without armour is refused there too and one with armour is had.

The crate knows MIT Kerberos and nothing above it. What a principal is
allowed to do, and which key table or cache a deployment uses, are the
consumer's.

## `truenas_gssapi`

Links the system `libgssapi_krb5`. A GSSAPI exchange is only meaningful
against the host's Kerberos state and the mechanisms the mechglue carries, so
there is nothing to vendor.

Both sides of the exchange. [`AcceptorCred`](crates/truenas_gssapi/src/cred.rs)
acquires from a key table through the `gssapi_ext.h` credential store
(`gss_acquire_cred_from` with a `keytab` element) for every mechanism the
glue offers, so one credential serves a `Negotiate` endpoint whichever way a
peer arrives. [`Acceptor`](crates/truenas_gssapi/src/accept.rs) is the accept-side
context as a step loop: feed the initiator's token, send back any token the
step yields, stop when it completes — Kerberos in one step, SPNEGO across an
extra leg, the same loop either way. A step completes on `GSS_S_COMPLETE` alone
and goes on on `GSS_S_CONTINUE_NEEDED` alone, and any other status fails it, as
the mechglue takes it.

A step of either side once its context is established is refused as `DEFECTIVE_TOKEN` before the library sees
it, because the mechanism would fail it and leave a context that it has deleted. An initiator's empty token is
passed to the library as no token only on the first step, and after it is refused the same way, because the
SPNEGO mechanism reads the absent token of a later step.

`Error::token` gives the token that a failed step of an acceptor owes the
initiator. A Kerberos acceptor writes the KRB-ERROR of RFC 4121 §4.1 for an
initiator that asked for mutual authentication, and it carries the server's
time for an initiator whose clock is skewed. The negotiate suite gives an
acceptor a key table of its principal's earlier key and holds the refusal's
token to that KRB-ERROR, and the refusal of a token that is not GSS-API owes
nothing.

[`OwningAcceptor`](crates/truenas_gssapi/src/accept.rs) runs the same loop over a
credential of its own, so it is `Send`, moves to the thread that accepts,
and can be kept for a second leg.

[`InitiatorCred`](crates/truenas_gssapi/src/cred.rs) acquires the tickets of the default credential cache, or
of one the store's `ccache` element names, and `set_negotiable` limits what SPNEGO offers under it.
`claim_only_requested_protection` sets the library's `GSS_KRB5_CRED_NO_CI_FLAGS_X` on it, so that a Kerberos
initial token claims confidentiality and integrity only where the initiator asks for them, because the library
otherwise claims both and the acceptor reports what the token claims.
[`Initiator`](crates/truenas_gssapi/src/initiate.rs) is the initiating side as the same step loop, from an
empty first token, toward a service that [`Name::service`](crates/truenas_gssapi/src/name.rs) names as the
principal `ldap/host@realm`. The host keeps the form it was given, in lower case, and is never canonicalized
through DNS, [MS-KILE] 3.1.5.11, and the realm is the one that `domain_realm` maps the host to, or the
referral realm. A host of one label is first qualified as the library qualifies a host-based name that it does
not canonicalize, with krb5.conf's `qualify_shortname` or else the resolver's first search domain, and an
empty `qualify_shortname` leaves it as it is. It asks by default for mutual authentication, replay and
sequence detection, confidentiality and integrity, which a SASL security layer needs. It can bind the context
to a channel: bindings of application data alone, as RFC 5056 binds a context to TLS, which an acceptor holds
an initiator to with `set_channel_bindings`. The mechanism completes a context whose initiator sent no
bindings and reports it without `CHANNEL_BOUND`, so an acceptor that set bindings refuses a context without
that flag as `BAD_BINDINGS` and leaves it unestablished.

[`Context`](crates/truenas_gssapi/src/context.rs) is the established context taken
out of either side once it completes. It owns itself, so it outlives the
credential, and it binds `gss_get_mic`, `gss_verify_mic`, `gss_wrap`,
`gss_unwrap`, `gss_wrap_size_limit` and `gss_context_time`, each under the
mechanism's default quality of protection. The per message calls take
`&mut self`, since the library advances the context's own sequence state in
each, and the type is `Send` and not `Sync`, so one thread serves a context
at a time. The lifetime a context reports is the one the initiator's ticket
bounds. Where the context detects replay or keeps sequence, a token the
detection flags as a duplicate, too old, out of order or after a gap is an
error: over a stream each means a token was replayed, dropped or reordered.
`Error::supplementary` says which, and no message of such a token is given,
in place or copied. The library opens a sealed token in place before it checks its sequence or, for some
enctypes, its checksum, so `unwrap_in_place` burns every token that it refuses.

Every buffer the library allocates is burned before it is released, with
volatile stores and a fence the optimizer cannot drop, since an unwrapped
message and an integrity-only token hold a message in the clear. What the
calls give back is the caller's to burn, and the in place calls let a
caller keep a message in memory of its own choosing.

The calls that give a buffer back copy once. `unwrap` also copies the token, because the library rewrites
the token that it opens and the caller's token is borrowed shared, and it burns the copy. Beside them,
`get_mic_into` appends a checksum to a buffer of the caller's, `get_mic_within` appends
the checksum of bytes already in that buffer, `wrap_lengths` and
`wrap_in_place` seal a message where it stands with the header, padding
and trailer written around it, and `unwrap_in_place` opens a token inside
itself and says where the message lies, through the library's IOV calls,
so a consumer that protects large messages copies nothing. The tokens made
in place are the tokens `gss_wrap` makes, and the live suite holds them to
the initiator's plain calls in both directions.

Identity comes from the mechanism, never a claim. The authenticated name is
whatever the ticket proves; [`Name::localname`](crates/truenas_gssapi/src/name.rs)
maps it to a Unix account through the mechanism's own rules (`gss_localname`,
which for Kerberos honours `auth_to_local`), and an unmappable name is an
error, not a guess, as is a mapped name that is not UTF-8. `Name` also imports,
displays, canonicalizes, exports (RFC 2743 §3.2), and compares — comparison and
mapping are the library's, so name equivalence is never reimplemented here. An
import takes bytes, so an exported name, which is not text, imports again.

[`Name::attribute`](crates/truenas_gssapi/src/name.rs) gives an attribute of a name, RFC 6680 §7.5, with
whether the mechanism authenticated each value. `source_pac` on either acceptor and on a context gives the
whole PAC of a Kerberos initiator's ticket, MIT's `urn:mspac:` attribute, only where its server checksum
verifies under a key of the accepting credential's key table and its client information names the ticket's
client and time of authentication. The crate checks both itself and calls no PAC routine of the library, so
every MIT release gives the same answer. `truenas_pac`'s `Signed::check` holds the layout, the signatures and
the client information to [MS-PAC]. The client is the ticket's name without its realm and with nothing
escaped, as `krb5_unparse_name_flags` gives it, which is the form that MIT's and Heimdal's acceptors compare
too. The form `name@realm` of [MS-SFU] 3.2.5.1.1 is that of a referral TGT, and a service ticket does not
carry it. `krb5_c_verify_checksum` from `libk5crypto` then verifies the server signature under each key of the
table whose enctype the signature's type names. A signature of HMAC-MD5 under a key of another enctype would
verify, so the enctype must match. A ticket without a PAC and one whose PAC does not verify both give `None`.
The PAC must also carry MIT's own mark that it authenticated the attribute, so a PAC passes only where both
MIT's check and the crate's pass. Where MIT's mark is set wrongly, the crate's check still decides.
`truenas_pac` decodes the bytes. A user of a directory is identified by the PAC, since `localname` gives the
account that `auth_to_local` names, which for a directory user of the same name as a local account is that
local account. An exported name in the composite form of RFC 6680 §7.8 is refused as `BAD_NAME`, since it
carries its attributes and their authenticated flags as its bytes claim them.

[`Error`](crates/truenas_gssapi/src/error.rs) carries the raw major and minor status
and renders both with `gss_display_status`, captured under the mechanism that
produced the minor status; the routine field classifies as `RoutineError`
with the C bindings' `GSS_S_` names. [`Oid`](crates/truenas_gssapi/src/oid.rs) holds
the BER arc octets, written out from the RFCs that assign them, and a test
pins each against the OID the linked library exports for the same identifier.

[`tests/gssapi.rs`](crates/truenas_gssapi/tests/gssapi.rs) is hermetic and exercises
the surface where the outcome is fixed without a KDC — names, OIDs, errors,
an empty credential store, a garbage token fed to an acceptor of a random
key in a key table of the suite's own, and a composite exported name refused. It holds a service's host of
one label to the domain that `qualify_shortname` gives, to the search domain that `LOCALDOMAIN` gives where
that is not set, and to no domain where it is empty.
[`tests/negotiate.rs`](crates/truenas_gssapi/tests/negotiate.rs)
runs the real exchange: `truenas_krb5` stands up a throwaway KDC and a
service key table, and a minimal initiator local to the test, a raw binding
of `gss_init_sec_context` apart from the crate's own, drives this crate's
acceptor to completion over both Kerberos and SPNEGO, then maps the result
to a local account. So the acceptor is held to the library's initiator and
not to the crate's. It skips without the MIT KDC tools;
`TRUENAS_GSSAPI_REQUIRE_KDC=1` makes the skip a failure.

The initiator of that test also binds its own per message calls. The context
taken out of each exchange signs, checks, seals and opens messages with that
initiator in both directions, and a checksum or a token damaged on the way
is held to be refused.

The crate's own `Initiator` is then driven against the acceptor so held.
It runs under both mechanisms, from the default cache and from one named,
with SPNEGO limited to Kerberos. It carries messages both ways and holds
`wrap_size_limit` to a token that fits. Matching channel bindings complete
with `CHANNEL_BOUND`, and other ones and none are refused with `BAD_BINDINGS`.
Under replay and sequence
detection, a token taken twice, one after a gap and one older than a token
already taken are each refused with the status that names them, in place as
well as copied. Under both mechanisms an initiator's empty token after its first step and a step of either
side once its context is established are refused, and the contexts still verify the PAC and carry messages.
Under a credential that claims only what is asked for, the acceptor reports confidentiality and integrity
only where the initiator asked for them.

[`InitiatorCred::impersonate`](crates/truenas_gssapi/src/cred.rs) gives a
credential that acts as another user through this one. It uses S4U2self and
S4U2proxy of [MS-SFU] through `gss_acquire_cred_impersonate_name`, and the
library makes both exchanges as the credential is used. The KDC decides
whether the credential's principal may delegate. The KDC suite holds a service
that acts as the user towards itself to a ticket that names the user and
whose PAC verifies, which needs S4U2self alone. The Active Directory suite
holds the delegation to another service, against Samba in CI and the Windows
lab.

The live suite also holds the PAC that MIT's KDC puts in a ticket, which carries
the client information and signatures and no SIDs, and a service whose principal
carries `+no_auth_data_required`, whose tickets carry no PAC. A unit test signs
PACs with `krb5_pac_sign` and holds one to verifying only under the key that
signed it, for the client and the time that it names, and not once its server
checksum is changed. It holds a PAC of each of the seven signature types to
verifying under a key of its own enctype and not under the same bytes as a key
of another, and a client's name to its form without realm or escapes. It also
holds a PAC whose KDC signature is cmac-camellia256 to verifying, as FreeIPA's
KDC signs one under a Camellia key of its own.

The crate knows GSSAPI and nothing above it. The HTTP `Negotiate` framing,
the SASL exchange, the account lookup, and what a mapped identity is allowed
to do belong to the consumer.

## `truenas_ipa`

FreeIPA's client side over LDAP and its JSON API: a host's enrollment, keys for it and its services, the
services themselves, the domain's CA certificates and a host's own certificate, and its SMB domain. The
directory is `truenas_ldap`'s, keys go into a key table through `truenas_krb5`, the API's SPNEGO context is
`truenas_gssapi`'s, and the crate links no C of its own and forbids `unsafe`.

The crate is split as `truenas_ldap` is.
[`Domain`](crates/truenas_ipa/src/domain.rs) gives, without I/O, the DNs, the
entries and the changes that IPA's own commands write, and `Host`, `Service`,
`SmbDomain` and `Keys` read the entries and the responses that come back.
The `client` feature, on by default, adds
[`client::Ipa`](crates/truenas_ipa/src/client/ipa.rs), which works through one
connection on a loop of `truenas_rds_common`, bound as whoever acts. Each
request takes a callback that the loop runs once the request ends, never
before the call that started it returns, and a request of several operations
runs them one after another and ends at the first failure. It writes entries
as IPA's own commands write them: their
object classes, `ipaUniqueID: autogenerate`, `-1` for the DNA plugin, and
`managedBy`. The directory's plugins and access control then treat them as
those commands' own, so what may be done is the domain's to say: an
administrator joins a host, and a host adds, keys and deletes its own
services and keys itself. A refusal is the domain's
`insufficientAccessRights`. 389-ds answers the deletion of an entry hidden
from the caller with that too, so a service is looked up before it is
deleted and one not found is `Error::NotFound`, as `service_del` has it.
Nothing asks the DNS or the CA: `host_add`'s check that a name resolves and
the certificate revocation of `host_disable` and `service_del` are not done,
and a leaving host keeps its entry.
`disable_host` refuses one of the domain's IPA servers, as `host_disable`
does, by its entry under `cn=masters,cn=ipa,cn=etc`.

Keys come from IPA's keytab extended operation,
`2.16.840.1.113730.3.8.10.5`. [`getkeytab`](crates/truenas_ipa/src/getkeytab.rs)
encodes its request and decodes its reply without I/O, in DER with the
explicit tags of FreeIPA's `KeytabModule`, whose header sets no default,
through `truenas_ldap`'s codec, whose shortest lengths and integers are
DER's for these types.
The reply comes back as a response control of the operation's own OID on an
otherwise empty response, which is why `truenas_ldap`'s extended
operation returns controls. The server makes the keys, random or from a
password, at the next key version, and returns every key the principal has;
it gives RC4 to a `cifs/` service alone, and answers only over a connection
whose security factor is above 1, Kerberos's or TLS's. Key bytes are held
as `truenas_krb5::KeyInfo` and scrubbed when dropped; the request's copy of
a password and the reply's bytes are burned with `truenas_ros`'s
`scrub_vec`, which `truenas_ipa` takes by git at the pin of `truenas_ldap`.

Names are checked before they reach a DN, a filter or a principal: host
names fully qualified, of letters, digits and hyphens, and lower-cased;
realms upper case; services of letters, digits, hyphens and underscores,
and not `host` where one is added; NetBIOS names of one to fifteen letters,
digits, hyphens, underscores and dots, not all digits. What passes needs no
escaping. CA certificates are DER; PEM is the consumer's.

[`api`](crates/truenas_ipa/src/api.rs) is FreeIPA's JSON API without I/O. A call is a POST of `{"method",
"params": [args, options], "id"}` to `/ipa/json`, whose Referer is FreeIPA's own API page as the server
requires, and its answer gives `result`, or `error` as `Error::Api`. Negotiate (RFC 4559) carries the SPNEGO
token in the Authorization field, and a challenge's token, which must be canonical base64, continues or
completes the context. `CertificateRequest` makes an RSA key of 2048 bits and a request whose CN and subject
alternative name are the host's name, as FreeIPA's `caIPAserviceCert` profile takes them, and burns the key's
PEM when it is dropped. `Issued` takes the serial number from the certificate itself, since FreeIPA's may be
past what a JSON number holds. `cert_request` asks for the chain of CAs, which FreeIPA gives only when asked,
as `{"__base64__": text}` for each certificate, the issued one first. `Reason` is the CRLReason of RFC 5280
§5.3.1.

[`client::Api`](crates/truenas_ipa/src/client/api.rs) makes each call over a connection of its own on the
loop, under kernel TLS through the caller's `Connector`, which must trust the domain's CA. The first token
goes with the request. The answer is trusted only once the context is complete, so a server that does not
prove itself is refused, and so is a 401 whose token completes the context. FreeIPA reaches its directory on
the caller's behalf through constrained delegation, so the caller's ticket-granting ticket must be
forwardable, and the server refuses a call made with one that is not as `ACIError`. A call ends within its
timeout, thirty seconds unless set. Host and Referer leave out the port that `with_port` sets, since FreeIPA
redirects a request whose Host is anything but the server's plain name. A name's addresses are tried in order,
each where the last could not be reached, and each address but the last has an equal share of what is left of
the timeout to connect in. A call dials through `dial` of `truenas_rds_common` with its timeout as the
deadline, so one that finds the loop's connections all in use waits for a place within its timeout, behind
the dials of the loop that came before it.
[`tests/api.rs`](crates/truenas_ipa/tests/api.rs) holds the envelope, the request and Negotiate's fields to
RFC 4559 §4 and the field of its §5 example, the reasons to RFC 5280 §5.3.1, and a request to what OpenSSL
reads back from it. [`tests/negotiate.rs`](crates/truenas_ipa/tests/negotiate.rs) runs calls against a
scripted server under TLS that accepts the context with a key of a throwaway KDC, and answers each way a call
can end. A call whose connect is refused, and one that ends while it connects, leave no handshake waiting on
the loop. A late handshake error of one address does not end the call at the next, and a call waits for a
place on a loop whose connections are in use. It needs the MIT KDC tools and kernel TLS, and
`TRUENAS_IPA_REQUIRE_HTTPS=1` turns their skip into a failure.

[`schema`](crates/truenas_ipa/src/schema.rs) is the table of the attributes that the crate reads, each with
the syntax of RFC 4517 that FreeIPA 4.13's schema gives it. A SID and a principal are IA5 Strings, and the CA
certificates are an Octet String asked for with the `;binary` option.

[`tests/getkeytab.rs`](crates/truenas_ipa/tests/getkeytab.rs) holds the request and
the reply to bytes written out by hand from the ASN.1 module, and runs the
decoder over a hostile corpus. [`tests/domain.rs`](crates/truenas_ipa/tests/domain.rs)
holds the entries and changes to what IPA's commands write, and reads hosts,
services, the SMB domain and keys from entries written out by hand.
[`tests/ipa.rs`](crates/truenas_ipa/tests/ipa.rs)
holds every refusal to a connection whose connect fails, where anything sent
would fail for the connection, and holds each refusal's callback to after the
call. It needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip
into a failure.

[`tests/freeipa.rs`](crates/truenas_ipa/tests/freeipa.rs) runs against a FreeIPA
server the environment names, and nothing of one is in the repository:
`TRUENAS_IPA_SERVER`, `TRUENAS_IPA_PASSWORD` for the administrator
`TRUENAS_IPA_ADMIN`, `admin` unless set, `TRUENAS_IPA_ADDRESS` where the
server's name does not resolve here, and `TRUENAS_IPA_DOMAIN`,
`TRUENAS_IPA_REALM` and `TRUENAS_IPA_BASE` where they are not the server's
domain's. As the administrator it verifies the server's TLS against the CA
certificates it read, holds each row of the schema table to the syntax that
the server's subschema gives it through its supertypes, all of whose descriptions parse, except under
memcheck, adds users in each state an account can be in, and
joins and keys a host. As that host it has the domain's CA issue its certificate through the JSON API, and
holds the certificate to the host's name, to the request's key and to the CA that signed it, which the chain
begins with. The administrator revokes it, and `cert_show` reports the reason. As that host it adds, keys and
deletes its NFS and
SMB services, holds the SMB service's entry to what IPA 4.13's
`service_add_smb` writes and its keys to libkrb5's string-to-key of the
same password, AES-SHA2's of RFC 8009 among them, gets the NFS service a
ticket with its AES-SHA2 keys alone, reads the SMB domain and the service's ids and SID against
it, and asks the KDC for S4U2Self tickets. It asks to disable the IPA
server over the host's own connection, which the domain would not let
change the server's keys, and is refused. IPA's KDB marks a disabled account
`DISALLOW_ALL_TIX` and refuses a locked-out one in `check_policy_as`, which
MIT runs for S4U2Self too, so both are `KRB5KDC_ERR_CLIENT_REVOKED`; an
expired account is `KRB5KDC_ERR_NAME_EXP`; and an account whose password
has expired gets its ticket, since MIT clears password expiry for
S4U2Self. An administrator's password is expired as it is set, so the users
that need a live one are given a `krbPasswordExpiration` a day ahead, which
an administrator may write.

sssd with IPA's provider then runs from `/` or the root file system
`TRUENAS_IPA_SSSD_ROOT` names, chrooted in an overlay over it so nothing is
written there, with the host's key table and the CA certificates, and is
asked through `truenas_ds_client`. A `truenas_ds_cache` built from the
domain as the host is held to sssd's answer for every user and group. Its account check holds `nsAccountLock`
and the domain's HBAC rules and nothing else, so the disabled user alone is
denied. An unpacked TrueNAS image carries the provider; Debian's sssd needs
`sssd-ipa`.

The schema is one message of more than 64 KiB, which the client reads into a buffer of its own on the
heap. Memcheck does not see what the kernel writes there through io_uring, so it would report the bytes as
uninitialised.

Before sssd starts, the suite gives the joined host an ID view through IPA's
JSON API. The view overrides the ids, home, shell and GECOS of one user and the
name and gid of a group that the suite makes. The cache that the host builds
holds those values and agrees with sssd, apart from sssd's lookup of an id by
SID, which gives the ids from before the view. The view and its group are
deleted once the host leaves.

Every entry the suite writes is named `tnipa-` and the run's tag that `truenas_testkit` makes, and it
touches no entry not so named. When the suite ends it removes what it
wrote, whatever failed, with a ticket and a connection of its own. That takes in the DNS records of the
update step, which IPA keeps in its directory. A run that is killed leaves its entries, so when the suite
starts it removes any of another run's that is an hour old. A younger one may be a run still going. The
passwords it sets are made when it runs.
Without a server it skips, and without an
sssd with IPA's provider it runs the rest; `TRUENAS_IPA_REQUIRE_SERVER=1`
makes either a failure. CI's `ipa` job installs a FreeIPA 4.13.7 server in a container, with the AD
trust setup that writes the domain's SMB settings and with its own DNS, and runs the suite against it from
a Debian trixie container whose sssd has IPA's provider. Where `TRUENAS_IPA_DNS=1` says that the server
serves the domain's DNS, as that job sets it, the joined host adds an A record and an AAAA record of its
own name with an update signed under its own ticket (RFC 3007, RFC 3645), which IPA's BIND takes under its
`krb5-self` policy, reads both back and deletes both RRsets. The suite then gives the zone an SOA mailbox
with a dot in its local part, as the address `dns.admin@<zone>` is written (RFC 1035 §8). It reads that
mailbox back from the SOA, reads a negative answer whose authority section carries it, and puts the zone's
own mailbox back. Without `TRUENAS_IPA_DNS=1` both steps are ignored.

The crate knows FreeIPA's directory and nothing above it. Which server, who
acts, and where keys and certificates go are the consumer's.

## `truenas_ldap`

LDAP's client protocol of RFC 4511 without I/O, with the SASL binds that Active Directory and FreeIPA
take. The crate forbids `unsafe` and links no C of its own. GSS-API is `truenas_gssapi`'s. The burn of a
buffer that held a secret and the io_uring client are `truenas_ros`'s, and kernel TLS is `truenas_ktls`'s,
and it takes both by git at pinned commits.

[`message`](crates/truenas_ldap/src/message.rs) encodes and decodes every operation of §4 in both directions,
in BER as §5.1 restricts it ([`ber`](crates/truenas_ldap/src/ber.rs)). An encoding is measured and then
written once into a buffer of exactly its length, so a password goes into a bind request without a copy that a
growing buffer leaves behind. A decoder borrows from its input. It takes a length in up to four bytes, since
some servers write every constructed length in four, and it ignores the trailing components of a SEQUENCE that
it does not know, as §4 requires. A Notice of Disconnection whose `responseName` follows the ExtendedResponse
in the message, as [MS-ADTS] 5.1.1.6 has Active Directory send it, is read with the name in the response, so
it closes the session as RFC 4511 §4.4.1 has a notice do. A continuation reference holds at least one URI, as
§4.5.3 has it, except beside a Sync State Control, since RFC 4533 §3.3.2 and §3.4.2 send one with none for a
reference that is unchanged or gone. `Lengths::Four` writes each constructed element's length in four bytes
instead, as the LDAP ping of [MS-ADTS] 6.3.3 takes them. [`filter`](crates/truenas_ldap/src/filter.rs) and
[`dn`](crates/truenas_ldap/src/dn.rs) read and write the string forms of RFC 4515 and RFC 4514 as their
grammars give them, and escape a value from a caller's input. `Dn::parse_received` reads a DN that a server
sent, in which a backslash may also stand before a character other than NUL that needs no escape, since RFC
4514 §3 lets a reader take other forms and Samba writes `?` as `\?`. The DN syntax of `syntax` reads its
values that way, and `Dn::parse` holds a DN to the grammar.
[`extended`](crates/truenas_ldap/src/extended.rs) holds paged results (RFC 2696), StartTLS, "Who am I?" (RFC
4532) and Password Modify (RFC 3062), whose generated password is a `Secret` that burns itself.
[`controls`](crates/truenas_ldap/src/controls.rs) holds the requests of server-side sorting (RFC 2891),
virtual list views (draft-ietf-ldapext-ldapv3-vlv-09), dereferencing (draft-masarati-ldap-deref-00) and
content synchronization (RFC 4533), and the values that come back. A request that a server could not take is
refused before the wire, such as a sort of no keys, a view whose counts are below 0 or whose offset is below
1, and a dereference that names an attribute twice or names no attributes to give, which a server refuses
although the draft's grammar admits it. It also holds the password policy control of
draft-behera-ldap-password-policy-11 §6. The request has no value, and `PasswordPolicy` reads the response's
warning and error. The CHOICE of the warning is tagged `[0]` explicitly, as a CHOICE must be, and the rest
implicitly, as RFC 4511's IMPLICIT TAGS make them, and an error that the draft does not name is kept as its
number.

The owned values that the client's operations take and return, `Query`, `Entry`, `Modification` and the
others ([`owned`](crates/truenas_ldap/src/owned.rs)), carry no I/O, so a crate that builds requests and
reads replies has them without the `client` feature. [`syntax`](crates/truenas_ldap/src/syntax.rs) decodes
an attribute's values by the syntax of RFC 4517 §3.3 that a schema gives it, and `attribute_types!`
declares a table of attributes with their syntaxes, which a schema of its own extends with syntaxes of its
own. [`tests/syntax.rs`](crates/truenas_ldap/tests/syntax.rs) holds each syntax to its grammar.

[`schema`](crates/truenas_ldap/src/schema.rs) reads the root DSE of RFC 4512 §5.1 by the syntax of each of its
attributes, and the descriptions of attribute types, object classes, matching rules and syntaxes of §4.1 that
a subschema entry holds. A description is read as §4.1's ABNF writes it, with its fields in that order and its
keywords without regard to case. The SYNTAX of an attribute type may also be in single quotes, or the word
`OctetString` in place of the Octet String syntax, as [MS-ADTS] 3.1.1.3.1.1.1 has Active Directory write it.
That grammar marks NO-USER-MODIFICATION and has no USAGE, so the rules that §4.1.2 sets between the fields are
not held, except that an attribute type must have SUP or SYNTAX. 389 Directory Server, which FreeIPA runs,
names the OID of many of its descriptions with a short name such as `nsHost-oid`, writes an empty DESC, and
writes a backslash in a DESC that begins no escape. So an OID may be a short name, by which a lookup finds it,
a quoted string may be empty, and a backslash before anything but `27` or `5C` stands for itself. The suites
parse the whole subschemas of slapd, Samba, Windows and FreeIPA. `Subschema::inherited` takes the SYNTAX,
EQUALITY, ORDERING and SUBSTR that an attribute type leaves out from the nearest supertype that has them. A
supertype that the subschema does not hold is an error, and so is a chain that comes back to itself. A short
name that two attribute types share names neither, as §1.4 has an ambiguous name treated.

[`ldif`](crates/truenas_ldap/src/ldif.rs) reads and writes the entries and the changes of RFC 2849, with
`ldap-oid` as erratum 4377 corrects it. A reader takes a file without its version line, a last line without
its separator and a plain value with bytes past ASCII, which notes 1 and 7 leave to it. A writer puts a value
or a DN in base64 where note 4 requires it or where it ends with a space, and folds its lines at 76 columns.
It refuses an entry whose first attribute is `changetype` or `control`, which a reader would take for the
start of a change record. A
value that a URL names is read only through a resolver that the caller gives, and a reader without one refuses
it.

[`Connection`](crates/truenas_ldap/src/conn.rs) is one session. A request queues bytes and returns its
message ID, and a frame received becomes events. Nothing is sent during a bind or StartTLS (RFC 4511
§4.2.1, RFC 4513 §3.1.1), a bind waits for nothing in flight, and an empty simple-bind password is
refused, since a server may take it as an anonymous bind. A frame that does not decode, a response to
nothing and a failed SASL step close the session. An abandoned operation's message ID is kept, so that what
the server still sends for it is dropped, until its final response comes or a later bind is answered, since a
server ends every operation before it answers a bind (RFC 4511 §4.2.1). An abandoned search ends with no
response (§4.11), so a session keeps the IDs of the last `ABANDONED_KEPT` operations abandoned and no more.

[`sasl`](crates/truenas_ldap/src/sasl.rs) runs EXTERNAL, GSSAPI and GSS-SPNEGO. GSSAPI negotiates its
layer after the context as RFC 4752 §3 has it. GSS-SPNEGO negotiates nothing after the context. [MS-ADTS]
5.1.2.1 says only that a layer processes data into buffers as RFC 2222 has it, so the layer is the
protection that the context asked for, which the server reads from the context. The context claims that
protection and no more, through `claim_only_requested_protection`, and a context that reports more or less
is refused. The client offers Kerberos alone. Over TLS no layer is asked for, since [MS-ADTS] refuses one
there, and a bind of either mechanism carries the TLS channel bindings, which RFC 4752 §3.1 leaves null
for GSSAPI and which a directory may require of a bind over TLS. A
layer's buffers are a four-byte length and a token. The client sends none larger than the server takes,
64 KiB under GSS-SPNEGO, which negotiates no size, and takes up to 16 MiB. No bind follows a layer. Every
plaintext the layer wraps or unwraps is burned once it is used, and so are the bytes a session drops
unsent.

[`tests/message.rs`](crates/truenas_ldap/tests/message.rs) holds every operation to bytes written out by hand
from the ASN.1 module, and the examples of RFC 4532 byte for byte.
[`tests/filter.rs`](crates/truenas_ldap/tests/filter.rs) and [`tests/dn.rs`](crates/truenas_ldap/tests/dn.rs)
hold the examples and the grammars of RFC 4515 and RFC 4514, and
[`tests/extended.rs`](crates/truenas_ldap/tests/extended.rs) the values of the controls and operations.
[`tests/controls.rs`](crates/truenas_ldap/tests/controls.rs) holds each control of `controls` to bytes written
out by hand from its ASN.1, [`tests/schema.rs`](crates/truenas_ldap/tests/schema.rs) the descriptions to the
definitions that RFC 4512, RFC 4517, RFC 4519 and [MS-ADA3] write in that form, and
[`tests/ldif.rs`](crates/truenas_ldap/tests/ldif.rs) LDIF to every example of RFC 2849. Example 3 is as
erratum 2258 corrects it. Example 4 wraps a comment over two lines, which the suite folds, and Examples 5 and
6 each print an empty line inside a record, which the suite leaves out. The `client` feature, on by default,
runs sessions on a loop of the io_uring client of `truenas_ros`
([`client`](crates/truenas_ldap/src/client/mod.rs)). `Loop` is that client's callback loop, which the crate
re-exports from `truenas_rds_common`. Each of its connections brings its own framer, so a loop carries
connections of more than one protocol. A connection's frames are messages delimited by their BER headers until
a SASL layer is in, and buffers after it. A message of up to `MESSAGE_MAX`, 256 MiB, is taken with or without
a layer, so a group whose members a server gives in one entry is taken whole, and a header past it ends the
connection before its body is held. The client pairs no reply with a request, since LDAP pairs them by message
ID, and it burns its buffers. A request goes to the loop in parts of 64 KiB at most, and a part that the
loop's send backlog has no room for waits until it has, so a request larger than the backlog goes out whole
and no operation fails for want of room. An unbind waits for what is before it, and the timeouts of the
operations bound the wait. A connect takes its resolver from the caller, a `truenas_dns` resolver on the same
loop, so that a test or a domain can give its own. An address stands for itself. A host's name is looked up
through that resolver, and its addresses are tried in the order that it gives them, each where the last could
not be reached. A name that it gives no address ends the connect with `Error::Resolve`. A server that was
reached and failed the TLS handshake ends the connect with that error. TLS runs through the caller's
`truenas_ktls` `Connector` on the loop's pool, for `ldaps://` and after StartTLS, through the one handshake
hook that `truenas_rds_common` keeps for every client of a loop. The `tls-server-end-point` binding that the
handshake reports is what a GSS-API bind over TLS carries. A connect dials through `dial` of
`truenas_rds_common`, whose hook registers the connect's handshake. A connect that finds the loop's
connections all in use waits for a place behind the dials of the loop that came before it, and so does one
that finds other dials waiting. The connection's timeout bounds that wait from the first time that the
connect found no place. A `set_timeout` during the wait changes the bound. While it waits, the loop's
evictor is asked for a place through `make_room` of `truenas_rds_common`. A loop that a pool has taken a
request on has `pool::evict` as its evictor, which unbinds the connection that has been idle longest in any
pool of the loop, whenever no connection that an eviction let go is still closing.
Every client of the workspace asks the same evictor while it waits for a place, so the loop's `pool_size` is
the ceiling over every directory and every client, and idle pooled connections cannot starve another directory
or another client. An idle connection that is no longer open leaves its pool on the way, since it frees no
place once it has closed.

[`Pool`](crates/truenas_ldap/src/client/pool.rs) lends the connections to one directory, which the caller's
function opens and binds, ten at most unless it is made with another size. A request takes the idle connection
given back last, or a new one while the pool is under its size, or else the next one given back after the
requests before it, and it waits thirty seconds at most. A connection idle for 300 seconds, well under the 900
of Active Directory's MaxConnIdleTime, is unbound. A connection given back that is no longer open is closed,
and one on which a bind began after the pool's function opened it is unbound, so the next lessee has the
identity that the function bound. A lease dropped without a release has its connection closed at the loop's
next turn. A pool whose last handle is dropped closes at the loop's next turn, as `Pool::close` closes one, so
its idle connections are unbound, its waiting requests fail and a connection lent from it goes when it comes
back. The pool knows nothing of domains, so a caller keeps one for each.

[`tests/connection.rs`](crates/truenas_ldap/tests/connection.rs) runs the session against a scripted
GSS-API context whose tokens are written out by hand, and
[`tests/robustness.rs`](crates/truenas_ldap/tests/robustness.rs) runs every decoder over a hostile corpus, and
writes and reads back as itself every record of LDIF that reads.
[`tests/gss.rs`](crates/truenas_ldap/tests/gss.rs) binds with GSSAPI and GSS-SPNEGO against a throwaway
KDC and an acceptor that the test runs as RFC 4752 §3.2 has a server run it, then carries a request and
its response through the layer each way. The acceptor reports the protection that a GSS-SPNEGO bind asked
for and no more, and a bind of either mechanism completes with `CHANNEL_BOUND` under the acceptor's
channel bindings and is refused under others. It needs the MIT KDC tools, and `TRUENAS_LDAP_REQUIRE_KDC=1`
turns its skip into a failure. [`tests/client.rs`](crates/truenas_ldap/tests/client.rs) runs the client on a
loop against scripted servers over TCP, a Unix socket, a SASL layer, TLS and StartTLS, and reads every request
byte for byte. It checks that no callback runs before the call that started its operation returns, that a
walk's `done` runs after the `more` or `stop` that ends the walk has returned, that a walk asks for no page
before the last is handed back, and that a message of 17 MiB is taken and one past
`MESSAGE_MAX` refused at its header. Memcheck does not see what the kernel writes through io_uring into the
buffer of a frame of 64 KiB or more, so the 17 MiB case returns at once under it. It needs io_uring, and its
TLS cases need kernel TLS. `TRUENAS_REQUIRE_IO_URING=1` and
`TRUENAS_LDAP_REQUIRE_KTLS=1` turn those skips into failures.
[`tests/pool.rs`](crates/truenas_ldap/tests/pool.rs) runs pools and connects on loops of few connections
against servers on loopback ports that count the connections they accept and see close. A loop that a pool has
taken a request on makes room for another crate's client through `make_room` as it does for a connect. A
connect's wait for a place ends at the connection's timeout, whether that was set before the connect dialed or
while it waits, and a connect closed while it waits makes no connection once a place comes free.

[`Ldap`](crates/truenas_ldap/src/client/ldap.rs) is a handle to one connection whose state its loop keeps, and
whose operations take and return owned values. Each operation takes a callback, which the loop runs on its
thread with the loop once the operation ends, so the callback can start the next one. No callback runs before
the call that started its operation returns, so a failure found at once comes through the loop as well.
Operations on one connection overlap. A connect returns the handle at once, so the connection can be closed or
unbound before it is up, which fails the connect at once, though a dial that the loop has begun keeps its
place on the loop until it ends. An unbind during a bind or StartTLS closes the connection without its
request, since RFC 4511 §4.2.1 and §4.14.1 let no request go out then. An operation started before the
connection is up fails. An operation that does not end within the connection's timeout, thirty seconds unless
set, ends the connection, since a server that does not answer in time is taken as lost. A failure of the
transport, a response that does not decode, a notice of disconnection and an unbind end it too. Every
operation still waiting then fails, the first with the error that ended the connection and the rest with a
copy of it, and so does every later one. An error in a result leaves the connection as it was. A callback that
panics goes on to the loop's host, after the other callbacks that the same frame or the same close answers
have run, since no later event would answer them.

The caller's `Connector` decides what a TLS handshake checks and presents, and `Connector` is re-exported for
that. The binds are as no one, simple, EXTERNAL, GSSAPI and GSS-SPNEGO. A simple bind refuses an empty DN and
an empty password, since a server may take either as a bind as no one and answer success. A GSS-API bind is to
the `ldap` service of the URL's host, as the principal of the credential cache it names or of the default one.
Its first step, which may ask the KDC for a ticket, runs on the loop's pool, and the later steps are local and
run on the loop's thread. `bind_gssapi` asks for a layer that seals without TLS and for none over it, where
it carries the TLS channel binding.
`bind_simple_with` sends request controls with a simple bind and answers with the bind's whole response and
its controls, whatever the result, since the password policy answers a refused bind with a control that
says why, and `Error::Server` carries no controls.

[`search`](crates/truenas_ldap/src/client/ldap.rs) gives every entry or the server's error, so a search past
the size limit is one, and [`pages`](crates/truenas_ldap/src/client/walk.rs) is the answer to it. A search
gives its continuation references too, RFC 4511 §4.5.3, with the URIs of each, and follows none of them, so a
consumer knows when what it read is not whole. `pages` runs a callback with what each page found, its entries
and its references, in turn and the rest of the walk, a `Next`, and sends RFC 2696's control as
critical, so a server without it refuses rather than answering unpaged. A search whose size limit is no more
than a page may still be answered unpaged, since RFC 2696 §3 has a server ignore the control then, and that
answer is the walk's one page. The walk asks for no further page until the callback hands the `Next` back
through `more` or `stop`, which it may do in a later pass of the loop once it has dealt with the page, so a
walk holds one page at a time and its consumer sets the pace. Neither the callback nor the walk's `done` runs
inside `more` or `stop`, so a consumer may hold a borrow across either call. `stop` asks for a page of no
entries, which releases the server's place, where the page was not the last. A page of no entries that hands
back the cookie it was asked with ends the walk with an error, since the walk would not move on, and a last
page that holds neither entries nor references is given to no callback.

[`search_each`](crates/truenas_ldap/src/client/ldap.rs) gives each entry, continuation reference and
intermediate response of a search as it arrives, with its controls, and then the controls of the search's
done, so a search holds one response at a time. No timeout of the connection applies to it, since a persistent
search runs until the server ends it. `Stream::abandon` sends the AbandonRequest of RFC 4511 §4.11, ends the
search with an error and drops what the server still sends for it. `root_dse` and `subschema` read the root
DSE and a subschema entry with the searches that RFC 4512 §5.1 and §4.4 give, and a server that gives no entry
gives an empty one. An attribute of the subschema that the server gives in parts, as [MS-ADTS] 3.1.1.3.1.3.3
has Active Directory give one of more than `MaxValRange` values, is read whole as `rest_of_values` reads it.

[`values`](crates/truenas_ldap/src/client/walk.rs) reads every value of one attribute of one entry, where
the server gives them in parts as [MS-ADTS] 3.1.1.3.1.3.3 has it. Active Directory gives at most
`MaxValRange` values of an attribute at a time. Asked without a range, it gives the attribute with no
values beside a part named `attribute;range=low-high`, and the last part has `*` for `high`. The
attribute is asked for without a range first, so a server that does not give ranges, such as slapd,
gives it whole. The rest is asked for from the value after each part. A part that does not follow the
last, a server that stops giving parts, an entry that a later part's search does not find and a part
whose values do not fill its range are `Error::Malformed`, so a read never returns values with a gap.
`values_in_steps` asks for parts of a size the caller chooses, from the first value. `Entry::range` says that
a search gave only a part, and `rest_of_values` reads the rest from the value after that part, so a walk that
asked for the attribute does not ask for its first part again. Its searches carry the controls that the
caller gives, which are those of the search that gave the part, so a part that a control such as the extended
DN of [MS-ADTS] 3.1.1.3.4.1.5 shapes comes back in the same form as the first. The parts are read by
[`range`](crates/truenas_ldap/src/client/range.rs) without I/O, and each is one search. `modify_dn` renames
or moves an entry, RFC 4511 §4.9.

[`tests/slapd.rs`](crates/truenas_ldap/tests/slapd.rs) loads a small directory into a throwaway `slapd` and
drives the client in a re-executed child against it, its connections on one loop, over TCP, TLS, StartTLS and
a Unix socket, with a certificate that `openssl` makes and, for the GSSAPI binds, a key in a throwaway
Kerberos realm. It adds, modifies and deletes entries, and sends RFC 4532's and RFC 3062's extended operations
with values written out by hand. It binds EXTERNAL as the peer of the Unix socket and with a client
certificate, which the server asks for with `TLSVerifyClient try` so the cases that send none are as they
were. slapd logs each result, which shows a stopped walk's page of no entries reaching it. The GSSAPI bind
seals without TLS and sets up no layer over it. That realm's `krb5.conf` turns `qualify_shortname` off, or the
Kerberos library appends the host's DNS search domain to `localhost` and asks for a service the realm does not
have. The suite skips without `slapd` or io_uring, and runs what it can without `openssl`, kernel TLS, the KDC
tools or slapd's GSSAPI mechanism. `TRUENAS_LDAP_REQUIRE_SLAPD=1` makes any of that a failure, and
`TRUENAS_LDAP_SLAPD_ROOT` takes `slapd` from another root file system. The server loads the `syncprov`,
`deref` and `sssvlv` overlays. The suite sorts, reads a window of a virtual list view, dereferences a group's
members, and synchronizes refresh-only and then refresh-and-persist. While it persists, an entry changes and a
referral object joins the content and leaves it, each reported as RFC 4533 §3.4.2 has it, and the suite then
abandons the search. It reads the root DSE and parses slapd's whole subschema. A second database holds users
under the `ppolicy` overlay, one in each state of the draft's §8.1, and the suite binds as each with the
request control and holds the result and the response control to the draft's section for that state. A bind
without the control gets none back. The overlay's schema makes slapd's subschema one message of more than
64 KiB, so the step that reads it skips under memcheck, as the FreeIPA suite's does.

The crate knows LDAP and SASL and nothing above them. Which server, which identity, and what an attribute
means are the consumer's.

## `truenas_netlogon`

The secure channel of the Netlogon Remote Protocol to a DC, [MS-NRPC], and the PAC check that runs over it,
[MS-APDS] 3.2.5.5. The crate is GPL and forbids `unsafe`. It is written from [MS-NRPC], [MS-APDS], [MS-RPCE]
and the chapters of C706 on PDUs (12) and NDR (14). OpenSSL gives AES-128 in CFB8 mode, HMAC-SHA256 and,
through its legacy provider, MD4.
- [`ndr`](crates/truenas_netlogon/src/ndr.rs) writes and reads little-endian NDR 2.0. A union's discriminant
  and its arm each align to their own size, since NDR 2.0 does not align the union itself.
- [`pdu`](crates/truenas_netlogon/src/pdu.rs) builds and reads the connection-oriented PDUs of one fragment. A
  sealed request pads its stub to a multiple of 16 bytes before the sec_trailer, and a response's stub is what
  comes before the padding that its sec_trailer gives. A bind or a request longer than the 5840 bytes that the
  client offers is refused before it is built. A sealed request is held to the `max_recv_frag` of the server's
  bind_ack, as C706 §12.6.2 has it.
- [`epm`](crates/truenas_netlogon/src/epm.rs) asks the endpoint mapper for Netlogon's TCP port with a tower of
  five floors.
- [`nrpc`](crates/truenas_netlogon/src/nrpc.rs) holds the stubs of NetrServerReqChallenge,
  NetrServerAuthenticate3 and NetrLogonSamLogonEx at the generic level, the NL_AUTH_MESSAGE of the bind and
  the KERB_VERIFY_PAC_REQUEST of [MS-APDS] 2.2.4.1.
- [`schannel`](crates/truenas_netlogon/src/schannel.rs) holds the AES session key, the credentials and the
  NL_AUTH_SHA2_SIGNATURE that seals each PDU. Each end keeps one sequence number, which every message in
  either direction advances. A seal that fails leaves the message and the sequence number as they were. A
  token's sequence number and checksum are checked before its message is unsealed into the caller's buffer.

The client asks for AES, secure RPC and generic pass-through, options W, Y and K of [MS-NRPC] 3.1.4.2, and it
refuses a server that does not take all three or whose credential does not prove the session key. It offers
AES alone, and the RC4 and DES of older DCs are not implemented.
[`client::Channel`](crates/truenas_netlogon/src/client.rs) runs on a loop of `truenas_rds_common`. It maps the
port, negotiates the session key on one connection and binds Netlogon's own security provider at the privacy
level on a second, with header signing where the server offers it. The first connection goes to the addresses
of the DC's name in their order until one takes it, and the others go to that address. Each address but the
last has an equal share of what is left of the timeout to connect in. A connection dials through `dial` of
`truenas_rds_common` with the opening's deadline, so it waits for one of the loop's to come free behind the
dials of the loop that came before it. The client challenge and the confounder of each sealed request are
random bytes from OpenSSL. The client challenge has a byte among its first five that none of the others
repeats, which [MS-NRPC] 3.1.4.1 has a server require. The bind_ack of the sealed connection must carry
Netlogon's provider at the privacy level under the bind's context, with a negotiate response of at least 12
bytes ([MS-NRPC] 3.3.4.1.4). One call runs at a time. The opening ends within the DC's timeout with the lookup
of the DC's name, and each call ends within it as well. An opening that ends closes the connection that it was
using and sends nothing more. A call longer than the DC's `max_recv_frag` is refused before it is sealed, and
the channel goes on. A channel whose connection closed, whose call could not be sealed, or whose call ended
without an answer that checks takes no more calls. Each call names the DC by its NetBIOS name, which
NetrLogonSamLogonEx compares with the server's own, and a consumer takes it from the DC's ping. The data of
the PAC check is encrypted under the session key, as [MS-NRPC] 3.4.5.3.2 requires once AES is negotiated.
`Channel::verify_pac` takes a PAC that `truenas_pac`'s `Signed::check` held and whose server signature the
caller verified. It gives whether the DC holds the PAC's KDC signature to be its own. STATUS_LOGON_FAILURE is
the DC's refusal, and any other status is an error. An answer whose Authoritative is FALSE is
`Error::NotAuthoritative` whatever its status, because [MS-NRPC] 3.4.5.3.2 has the check made again later or
at another DC. The channel goes on after it. The caller gives the machine account's NT hash, which the join
knows.

[`tests/schannel.rs`](crates/truenas_netlogon/tests/schannel.rs) reproduces the sealed message of [MS-NRPC]
4.3 and its form with the header signed of 4.3.1 byte for byte, and the NT hash of 4.2. The AES session key
has no vector in the document, so its test uses the formula as Python's `hashlib` computes it, and the
expected credential and data come from `openssl enc`.
[`tests/nrpc.rs`](crates/truenas_netlogon/tests/nrpc.rs),
[`tests/pdu.rs`](crates/truenas_netlogon/tests/pdu.rs) and
[`tests/epm.rs`](crates/truenas_netlogon/tests/epm.rs) hold each stub, PDU and tower written out by hand from
the IDL and C706. [`tests/client.rs`](crates/truenas_netlogon/tests/client.rs) runs the channel against a
scripted DC over loopback, which checks every byte that the client sends but the padding of a sealed stub,
whose value [MS-RPCE] 2.2.2.11 leaves open. The DC holds the opnums and the endpoint mapper's interface to
values written out by hand from [MS-NRPC] 3.5.4, [MS-RPCE] 2.2.1.2.5 and C706 Appendix O, and it builds the
rest of what it expects with the encoders that those suites hold. The suite holds the client to each of its
refusals: a credential that does not prove the key, an option that the server did not take, a status from
NetrServerAuthenticate3, a bind without Netlogon's answer, a bind_ack under another provider, level or
context, a call longer than the DC's fragment, a closed connection, a DC that does not answer, a second call
while one runs, a seal that does not check and an answer that is not authoritative. It holds the opening to
its timeout against a DC that does not answer, a DC that answers late, a lookup that does not end and a loop
with no connection free. It holds the opening to the order of the name's addresses and to a loop of one
connection. A seal that fails is shown in a child process whose OpenSSL has its null provider alone, where it
changes nothing and closes the channel. The Active Directory suite of `truenas_ds_client` opens a channel for
a computer of its own and has the DC check alice's PAC, against Samba in CI and the Windows lab. The DC holds
the PAC's KDC signature to be its own, and it refuses the KDC signature of a PAC whose server signature
changed.

## `truenas_pac`

The PAC of a Kerberos ticket, [MS-PAC], decoded with no I/O. The crate forbids `unsafe` and links nothing, and
it is written from [MS-PAC], [MS-DTYP] and [MS-RPCE]. [`Pac::decode`](crates/truenas_pac/src/lib.rs) reads the
buffers of 2.4. Each offset is a multiple of eight past the array, each buffer lies within the PAC, a type
that it does not read is passed by, and a type that it reads appears once at most.
[`logon`](crates/truenas_pac/src/logon.rs) reads the logon information of 2.5, which is NDR under type
serialization version 1 of [MS-RPCE] 2.2.6. It gives the token's SIDs in order: the user, the primary group,
`GroupIds`, the extra SIDs under the D bit of `UserFlags`, and the resource groups under the H bit, each with
its attributes and the field that it came from. A `UserId` of 0 makes the first extra SID the user. A count
that disagrees with its array, a field that the flags say is empty, and a count past what remains are refused.
Its names are held to the lengths of [MS-DTYP] 2.3.10 and are not decoded, so a name need not be UTF-16.
The UPN and DNS information of 2.10 and the client information of 2.7 decode too. `Sid` is the SID of
`truenas_rds_common`, which the crate re-exports. Decoding checks no signature, so a PAC is decoded only once
it has been verified. `Pac::member_sids` gives the SIDs that the member boundary of [MS-PAC] 4.1.2.2 keeps in
the token of a member whose own account domain is given: it drops each SID of the AlwaysFilter class and each
SID of the member's domain, and keeps the rest. A member grants nothing on `Pac::sids` without it.

`Pac::logon_times` gives the `LogoffTime` and `KickOffTime` of the logon information, where
0x7FFFFFFFFFFFFFFF is a time that never comes. [`delegation`](crates/truenas_pac/src/delegation.rs) reads the
S4U_DELEGATION_INFO of 2.9. [`device`](crates/truenas_pac/src/device.rs) reads the PAC_DEVICE_INFO of 2.12,
whose groups of other domains come last as `Origin::DomainGroup`, and `Pac::member_device_sids` holds them to
the boundary that the user's SIDs meet. [`claims`](crates/truenas_pac/src/claims.rs) reads the client and
device claims of 2.11 and 2.13, each a CLAIMS_SET_METADATA of [MS-ADTS] 2.2.18.8 whose claims set is
compressed as 2.2.18.4 says. [`xca`](crates/truenas_pac/src/xca.rs) decompresses LZ77+Huffman, plain LZ77 and
LZNT1 as [MS-XCA] 2.2, 2.4 and 2.5 give them.
- A claims buffer is decoded when it is asked for, so one that does not decode leaves the rest of the PAC
  usable.
- An empty claims buffer holds no claims, as a Windows KDC sends one.
- A compressed claims set may declare 16 MiB at most, and a larger one is refused before anything is
  decompressed. [MS-ADTS] 2.2.18.8 sets no bound on that size.
- A union's discriminant is on the wire as its 16-bit type.
- A Huffman block after the first begins at the byte after the last that the block before it read.
- The data must end with the end-of-data symbol, and no byte may follow it.
- A Huffman match length of 65536 or more once 3 is taken off follows its 255 as a two-byte 0 and four bytes,
  as [MS-XCA] 2.1.4.3 writes it.
- Every LZNT1 chunk before the last must hold 4096 bytes, as [MS-XCA] 2.5.3 has a compressor write them.

[`Signed::check`](crates/truenas_pac/src/signed.rs) holds a PAC to what a server checks before it verifies the
server signature of 2.8.4.
- It requires one server signature, one KDC signature and one client information, and no two buffers may
  overlap.
- The server signature is of a type of 2.8, RFC 8009 or RFC 6803, and of that type's length.
- The KDC signature is made under the KDC's own key, of whatever type that key takes. A type of 2.8, RFC 8009
  or RFC 6803 holds it to that type's length, and an RODC adds its two-byte identifier after the signature.
  FreeIPA's KDC signs with cmac-camellia256.
- It gives the KDC signature and its type without an RODC's identifier, for the DC's check of [MS-APDS]
  3.2.5.5.
- The client information must give the ticket's client name and its time of authentication to the second.
- It gives the bytes that the server signature covers, with every byte after each signature's type zeroed.
- The keyed checksum is the Kerberos library's, under the server's key, so the crate stays free of crypto and
  of FFI.

[`tests/pac.rs`](crates/truenas_pac/tests/pac.rs) holds a logon information written out byte by byte, and
builds the rest from the layouts of the sections that it names.
[`tests/signed.rs`](crates/truenas_pac/tests/signed.rs) builds on the client information and server signature
of the examples in 3.2 and 3.3. It holds each signature type to its RFC's number, enctype and length, and
holds each refusal to its message. [`tests/claims.rs`](crates/truenas_pac/tests/claims.rs) holds a claims set
written out byte by byte, with a claim of each type, a type that 2.2.18.2 does not define and both sources. It
decodes the set under each compression, written by encoders of literals alone that follow [MS-XCA] 2.1, 2.3
and 2.5. A compressed set that declares more than 16 MiB is refused before its match of 4 GiB is written. The
unit tests of `xca` reproduce every example of [MS-XCA] 3 byte for byte, with a second Huffman
block, a four-byte Huffman length, a shared length byte and a displacement that widens.
[`tests/robustness.rs`](crates/truenas_pac/tests/robustness.rs) holds every truncation and byte flip of its
corpus to `Ok` or `Err`, for both the decoder and the signed check, with the delegation and device information
and claims in each compression among them, and counts past the input to a refusal.
The Active Directory suite gets a ticket as alice for the suite's service and
accepts it, against Samba in CI and the Windows lab. It holds the PAC's token to the DC's `tokenGroups`, with
a group that holds alice through another and a domain-local group. The FreeIPA suite holds the PAC's user to
alice's `ipaNTSecurityIdentifier`. A front end with protocol transition and constrained delegation to the
suite's service then gets a ticket to it in alice's name. Its PAC verifies, names alice and carries
SERVICE_ASSERTED_IDENTITY (S-1-18-2) in place of S-1-18-1, as [MS-SFU] 3.2.5.1.2 has it. Its delegation
information names the suite's service as the target and the front end as the one service transited. The
Active Directory suite of `truenas_ds_client` also adds a user named by a UPN of another name and a user with
no UPN, holds `user_salt` to the salt that the KDC gives each, and gets each a ticket with a key under it.

## `truenas_rds_common`

MIT infrastructure that the crates share. [`event_loop`](crates/truenas_rds_common/src/event_loop.rs) is the
loop of `truenas_ros`'s io_uring client and its one constructor. `new_loop` makes a loop that pairs no reply
with a request, burns its buffers and takes a frame of up to `MESSAGE_MAX`, 256 MiB, which every protocol of
the workspace needs. `truenas_ldap` asserts at compile time that its own `MESSAGE_MAX` fits within the loop's.
`later` runs a callback on a later turn, so that no callback runs before the call that started it returns.
`tcp` gives the address of a TCP connection. `random` gives bytes of `/dev/urandom`, which the loop reads a
chunk at a time and keeps until they are given out. The loop is under the default `event_loop` feature, so a
crate that needs only the SID takes no part of `truenas_ros`.

[`base64`](crates/truenas_rds_common/src/base64.rs) is the base64 of RFC 4648 §4, which LDIF carries. It
decodes only the canonical encoding, padded to a multiple of four characters, with nothing outside the
alphabet and the pad bits zero, as §3.3 and §3.5 let a decoder require.

A loop has one hook for its TLS handshakes, so the module keeps it for every client of the loop.
`install_tls_handshakes` installs it before a connect with TLS, and `on_tls_handshake` registers the handshake
that a connection runs on the pool and gives the `Handshake` through which its `Outcome` comes. The loop
refuses a connection for which no handshake waits. The outcome is what the handshake gave, or
`Outcome::Refused` with the error that says why no thread of the pool took it. The module keeps each handshake
with its outcome until the outcome is taken, which forgets a handshake that still waits, or until `dial`
forgets it as the connect that registered it ends. No client forgets a handshake itself.
`tls_handshakes_waiting` counts the handshakes that are kept.

A loop has one evictor as well, which frees a place for a connect that finds every connection of the loop in
use. `set_evictor` sets it, and a later call replaces it. `truenas_ldap` sets its pools' eviction on each loop
that a pool takes a request on. `make_room` asks the evictor and gives whether a place is being freed, or
false where none is set.

`dial` is the connect loop of every client but the resolver's TCP fallback. It tries a server's addresses in
turn and gives the connection with the index of the address that took it, or the error of the last connect. A
deadline gives each address but the last an equal share of what is left of it, and no more than the connect
timeout, as `connect_share` gives it. A connect whose handshake gave an error or was refused ends the dial,
and any other failure moves on to the next address. The dial's hook runs with each connect's id as the connect
starts, and a client registers its handshake there. The dials of every client of a loop that find no place
wait in one queue in the order that they came, and a dial that comes while others wait waits behind them. One
timer tries the first again every 5 ms, since the loop of `truenas_ros` gives no notice when a place frees.
`make_room` is asked as a dial begins to wait and each time that the first finds no place, so idle pooled
connections cannot hold the loop's places past the budget of any client's wait. A wait that outlasts the
dial's bound ends it with an error of kind `TimedOut`. `Dialing::set_wait` changes the bound.
`Dialing::abandon` ends a dial without its callback. It takes the dial out of the queue, forgets the handshake
of its connect in flight and closes the connection that the connect makes.

[`http`](crates/truenas_rds_common/src/http.rs) writes HTTP/1.1 requests and reads their responses as RFC 9112
has them, without I/O. A request refuses what would split it (§11.1), and the codec writes Host and
Content-Length itself. `frame` delimits a response by the rules of §6.3 in their order, and refuses one whose
length would be ambiguous or known only from the close, where one message could be read as two. It gives a
response's length as soon as the Content-Length has come, so that a framer can have the loop read the rest at
once. An HTTP/1.0 response with Transfer-Encoding is refused too, as §6.1 has its framing taken as faulty. The
one transfer coding taken is chunked alone, which the codec removes, as §7.4 has a server send to a request
without TE. A response's header section is held to 64 KiB, whether its end has come or not. A bare CR in any
line but the content, a NUL in a field value (RFC 9110 §5.5), whitespace before the first field or before a
colon, and a chunk size past what can be held are refused, and an obs-fold becomes a space.

[`sid`](crates/truenas_rds_common/src/sid.rs) is the security identifier of [MS-DTYP] 2.4.2, the one SID type
of the workspace, which `truenas_ad`, `truenas_ds_client` and `truenas_pac` re-export. It reads and writes the
packet representation of 2.4.2.2 and the string format of 2.4.2.1. The grammar's quoted strings match in
either case, as RFC 5234 §2.3 has every ABNF string do. A SID of no sub-authorities is taken, because the
well-known SIDs of 2.4.2.4 include `S-1-5`. A number in a form that the grammar's notes rule out is refused,
such as a leading zero or an authority below 2^32 in hexadecimal, so the strings of one SID differ only in
case, and SIDs are compared as `Sid` values.

The unit tests hold the settings of a loop, and
[`tests/event_loop.rs`](crates/truenas_rds_common/tests/event_loop.rs) runs `later`, `random`, the evictor and
`dial` on a loop. It needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure. Its
handshake tests need kernel TLS as well, and `TRUENAS_REQUIRE_KTLS=1` turns their skip into a failure.
[`tests/sid.rs`](crates/truenas_rds_common/tests/sid.rs) follows [MS-DTYP] 2.4.2 section by section, and
decodes every SID that one changed byte of the longest leaves.
[`tests/base64.rs`](crates/truenas_rds_common/tests/base64.rs) holds base64 to the test vectors of RFC 4648
§10, and [`tests/http.rs`](crates/truenas_rds_common/tests/http.rs) the codec to RFC 9112 clause by clause.
The loop's suite holds each connection to the handshake registered for it on its own socket. A connection
whose handshake engages kernel TLS and gives `Ok` is kept, one whose handshake gives an error with the
kernel's keys in place is refused, and the suite counts the handshakes that are kept. It holds `dial` to the
asks of `make_room` at each wait, to the share of each address but the last, to the order of the dials that
wait, of one client and of two, to the bound of a wait, to what an abandoned dial leaves and to a refused
handshake that ends the walk.

## `truenas_testkit`

A test-only crate, which is not published. `check!` runs a step of a live suite and prints `test
<package>::<target>::<step> ... ok`, or `FAILED` with the panic resumed, as libtest prints a test. `ignored!`
prints a step or a suite that cannot run, with the reason, and `skipped` prints the test that the calling
thread runs, under the name that libtest gives the thread. The lines go to stderr past libtest's capture, so a
log shows them whether or not the test passes. `truenas_rds_common`'s loop suite prints its skips the same way
itself, since `truenas_testkit` as its dev-dependency would turn on its `event_loop` feature in every build of
its tests.

The crate also holds what more than one suite needs, so that no suite keeps a copy of its own.
- `skip!` skips a suite that cannot run, and fails it instead where its gate is `1`.
- Under the `event_loop` feature, `event_loop` makes the loops of `truenas_rds_common` for the tests of the
  clients and turns them until an answer comes. Where io_uring is unavailable it prints the test as skipped,
  and `TRUENAS_REQUIRE_IO_URING=1` turns the skip into a failure. `wait` waits two minutes for an answer, and
  `wait_within` as long as it is given. `turn_until` turns a loop until a test's condition holds, and
  `turn_until_with` until a condition on the loop does. `turn_for` turns a loop for a time. `held_loop` makes
  a loop of one place that a connection holds, for the tests of a client's wait for a place.
  `free_on_second_ask` sets an evictor on a loop that frees a place only when it is asked again, so a client's
  test shows that it asks at each wait.
- `kdc` runs a realm of MIT Kerberos of a test's own. Its KDC and kadmind listen on free ports of 127.0.0.1
  alone, each on its own port, and each start checks that a daemon refuses 127.0.0.2 over TCP and UDP. Each
  suite adds the principals that it needs. `Realm::run_child` runs the calling test again in a child under
  the realm, and the child must succeed. `Realm::silent_conf` writes a copy of the realm's configuration whose
  KDC refuses every request.
- `samba` provisions and runs a Samba AD DC in network, mount and PID namespaces of its own, and runs the
  suite's child inside them. Each suite fills the domain with the accounts that it needs.
- Under the `live` feature, `live` holds the run's tag, the test of a run's name, GeneralizedTime, random
  passwords from OpenSSL and the client certificates of the live suites. `compared` takes the entries that a
  suite holds to winbindd or sssd. Up to `TRUENAS_DS_COMPARE_LIMIT` entries, 5000 unless set, it takes all of
  them. Past it, it takes the run's own and an even sample of the rest, so a lab domain of many accounts stays
  quick, and `0` takes every entry for a run at scale. `verify_count` is the `verify` that has a build check
  as many users against the domain's daemon. A build or a refresh of the cache takes longer the larger the
  domain, so a suite waits `TRUENAS_DS_BUILD_LIMIT` seconds for one, 120 unless set, which the lab runs raise.
  A group of many members can take a DC longer than winbindd's own limits allow, so the Active Directory suite
  waits that long for an answer of winbindd and sets its member's `winbind request timeout` and `ldap timeout`
  to it. A page of a large domain can take a busy DC longer than the 60 seconds that a domain of the cache
  waits for an LDAP operation, so the suite gives its domains that limit as their `timeout` too. The tag is
  eight random digits from OpenSSL that the process makes once, so that runs at once against one server name
  nothing alike, even where their processes have the same id in pid namespaces of their own. It is short
  enough that every computer's name that a suite builds from it stays within the 15 characters of a NetBIOS
  name.
- Under the `tls` feature, `tls` makes the P-256 keys, the certificate builder, the CA and the certificates
  that it issues for the suites' TLS servers. The acceptors and the probes of kernel TLS stay in their suites,
  so the crate takes no `truenas_ktls`.
- `xorshift` makes a corpus from a seed, and `under_memcheck` says whether valgrind runs the process, which
  panics under `NATIVE`'s gate. `hex` reads bytes written in hexadecimal, and `dns_name` writes a name as the
  labels of RFC 1035 §3.1.
- `ber_message` reads a message of X.690 off the stream of a scripted server, and a stream that ends before a
  message does gives none. `tlv` writes an element of X.690 around contents written out by hand.
- `http_request` reads a request of HTTP/1.1 off the stream of a scripted server, with the body that its
  Content-Length gives. `hole` fills the accept queue of a listener, so that a connect there goes unanswered.

Nothing in the crate draws on the design of a GPL source, and it depends on no GPL crate. A helper that needs
`truenas_ldap` or `truenas_ds_cache` stays in its suite. The scrubbing allocators of `truenas_krb5`,
`truenas_ds_cache` and `truenas_ad` stay in their suites as well, because each checks a different thing and an
allocator needs `unsafe`, which the crate forbids.

## Verification

Everything below must pass before a change lands. CI runs all of it.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
TRUENAS_KRB5_REQUIRE_KDC=1 TRUENAS_KRB5_REQUIRE_PLUGINS=1 TRUENAS_GSSAPI_REQUIRE_KDC=1 \
    TRUENAS_LDAP_REQUIRE_KDC=1 TRUENAS_REQUIRE_IO_URING=1 TRUENAS_REQUIRE_KTLS=1 TRUENAS_LDAP_REQUIRE_KTLS=1 \
    TRUENAS_DS_REQUIRE_KDC=1 TRUENAS_DS_REQUIRE_WINBINDD=1 TRUENAS_DS_REQUIRE_SSSD=1 \
    TRUENAS_DS_REQUIRE_SAMBA_AD=1 TRUENAS_DS_REQUIRE_AD=1 TRUENAS_DS_REQUIRE_AD_TRUST=1 \
    TRUENAS_REQUIRE_NATIVE=1 \
    TRUENAS_AD_REQUIRE_SAMBA_AD=1 TRUENAS_AD_REQUIRE_AD=1 TRUENAS_AD_REQUIRE_KDC=1 \
    TRUENAS_LDAP_REQUIRE_SLAPD=1 TRUENAS_IPA_REQUIRE_SERVER=1 TRUENAS_IPA_REQUIRE_HTTPS=1 \
    cargo test --workspace
# Each crate alone, so that no other crate's features unify in.
for crate in truenas_rds_common truenas_dns truenas_ldap truenas_ad truenas_ipa truenas_netlogon; do
    cargo clippy -p $crate --no-default-features --lib --tests -- -D warnings
done
cargo doc --workspace --no-deps          # must be warning-free
memcheck="valgrind --error-exitcode=99 \
    --leak-check=full --errors-for-leak-kinds=definite --quiet --fair-sched=yes \
    --suppressions=$PWD/valgrind.supp \
    --trace-children=yes \
    --trace-children-skip=*/krb5kdc,*/kadmind,*/kadmin.local,*/kdb5_util,*/kinit,*/slapd,*/slapadd,\
*/openssl,*/unshare,*/setpriv,*/net,*/pdbedit,*/ldbmodify"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$memcheck" \
    TRUENAS_KRB5_REQUIRE_KDC=1 TRUENAS_KRB5_REQUIRE_PLUGINS=1 TRUENAS_GSSAPI_REQUIRE_KDC=1 \
    TRUENAS_LDAP_REQUIRE_KDC=1 TRUENAS_REQUIRE_IO_URING=1 TRUENAS_REQUIRE_KTLS=1 TRUENAS_LDAP_REQUIRE_KTLS=1 \
    TRUENAS_DS_REQUIRE_KDC=1 TRUENAS_DS_REQUIRE_WINBINDD=1 TRUENAS_DS_REQUIRE_SSSD=1 \
    TRUENAS_DS_REQUIRE_AD=1 TRUENAS_DS_REQUIRE_AD_TRUST=1 TRUENAS_AD_REQUIRE_AD=1 TRUENAS_AD_REQUIRE_KDC=1 \
    TRUENAS_LDAP_REQUIRE_SLAPD=1 TRUENAS_IPA_REQUIRE_SERVER=1 TRUENAS_IPA_REQUIRE_HTTPS=1 \
    cargo test --workspace -- --skip samba_ad
```

[`valgrind.supp`](valgrind.supp) suppresses leaks *inside* a bound system
library on a path the binding cannot release — currently three. MIT
libgssapi_krb5 abandons the principal it builds while acquiring a credential
that then fails. OpenSSL allocates the error state of the thread that loads
its configuration on the process's first use, which is reported as lost on
some runs where that thread is a worker of a loop's pool, as it is when
`truenas_ds_cache`'s store hashes a name. MIT's PKINIT client plugin abandons
the store context and the certificate stack with which it failed to verify a
KDC's certificate, which `truenas_krb5`'s refused PKINIT step meets. Each entry is scoped to the
allocating library frame, so a leak in this workspace's own code cannot
match one. A leak in a bound library on a path the crate *can* release is
the crate's to fix, not to suppress.

Build needs `libkrb5-dev`, `liblmdb-dev`, `libssl-dev` and `pkg-config`, and reaches GitHub for the git
dependencies of `truenas_ds_cache` and `truenas_ldap` unless they are fetched already. `truenas_ldap`'s client
suite needs io_uring, and its TLS cases need the kernel's `tls` module loaded and OpenSSL 3.2 or later, which
`truenas_ipa`'s Negotiate suite needs too, beside the MIT KDC tools. The kernel loads the module on demand
only for a caller with `CAP_NET_ADMIN`. The Kerberos KDC-backed suites need the MIT KDC tools (`krb5-kdc`,
`krb5-admin-server`, `krb5-user`), the PKINIT and KDC proxy steps of `truenas_krb5`'s need the library's
plugins (`krb5-pkinit`, `krb5-k5tls`), the LDAP directory-backed suite needs `slapd`, `openssl`, those KDC
tools and `libsasl2-modules-gssapi-mit` for slapd's side of the GSSAPI binds, the Samba AD suites need
`samba-ad-dc`, `samba-ad-provision` and `iproute2`, and the live IPA suite needs a FreeIPA server and
`openssl`, and for its sssd part an sssd with IPA's provider and `libsasl2-modules-gssapi-mit`, with which
that sssd binds; the memcheck run needs `valgrind`. `truenas_ds_client`'s Active Directory suite needs
`ldb-tools` where `TRUENAS_DS_AD_SAM_LDB` names a Samba DC's database, as in CI's Samba job. The re-executed
KDC tools, `slapd`, `slapadd` and `openssl` are skipped under memcheck: they are not under test and are not
memcheck-clean, and the crates under test drive them only as child processes. So are `net`, `pdbedit` and
`ldbmodify`, and the `unshare` and `setpriv` that the directory suites start their daemons under. The memcheck
run leaves out the two Samba AD suites, which run their clients under `unshare`, which memcheck does not
follow. The Active Directory suites make the same calls in a child that it follows.

The Kerberos suites re-execute the test binary as a child, so
`--trace-children=yes` already covers the in-crate code that runs there;
only the KDC daemon and its admin tools are excluded.

The directory-service gates are set in CI's `directory` job, a privileged
Debian trixie container that carries the daemons; in the other jobs those
suites skip. `TRUENAS_DS_REQUIRE_AD` and `TRUENAS_AD_REQUIRE_AD` need a
domain controller the environment names: the job provisions a Samba one on a
loopback address before its tests, and a local run of the battery
provisions one the same way or names another. `TRUENAS_DS_REQUIRE_AD_TRUST`
needs a controller of a second domain that trusts the first. The job
provisions one beside the first, makes a two-way forest trust between them,
and points its nameserver at the second DC, which forwards what it does not
hold to the first.

`TRUENAS_IPA_REQUIRE_SERVER` needs a FreeIPA server and its administrator's password. CI's `ipa`
job installs one from `quay.io/freeipa/freeipa-server` under rootful podman, as FreeIPA's own CI runs
its servers, and runs the suite from a Debian trixie container beside it. A local run of the battery
starts one the same way or names another, with an sssd that has IPA's provider:

```sh
TRUENAS_IPA_SERVER=server.ipa.example TRUENAS_IPA_PASSWORD=... \
    TRUENAS_IPA_SSSD_ROOT=/path/to/an/unpacked/truenas/image \
    TRUENAS_IPA_REQUIRE_SERVER=1 cargo test -p truenas_ipa --test freeipa
```
