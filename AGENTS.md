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

Edition 2024 and `rust-version = "1.100.1"` are set once in
`[workspace.package]`; members inherit both. Lints come from
`[workspace.lints.rust]`, with `lints.workspace = true` in each member.
`Cargo.lock` is committed. rustfmt uses `max_width = 110`.

`unsafe_code` is `deny`, not `forbid`, so an FFI crate can lift it per module
with `#![allow(unsafe_code)]`. Every `unsafe` block carries a `// SAFETY:` note
naming the invariant it relies on. A crate with no FFI sets
`#![forbid(unsafe_code)]` at its own root instead.

## Licensing

`truenas_ad`, `truenas_ds_cache`, `truenas_ds_client`, `truenas_ipa` and
`truenas_ldap` are GPL-3.0-or-later, and each sets `license` in its own
manifest. [`COPYING`](COPYING) holds the text. Their design draws on the
sources of Samba and sssd, which are GPLv3. A file that takes code from either
keeps that code's copyright lines.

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
(`README.md`, `AGENTS.md`, `CLAUDE.md`), `LICENSE` and `COPYING` do not carry one.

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
failed or could not run. A step or a suite that cannot run prints as `ignored` with its reason.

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
not place the client in another site. A DC of that round that was pinged and sent no reply is forgotten from
every entry that names it. What the locator keeps and forgets is written on the loop's pool, and the search
goes on once it is written. Otherwise the search goes on from the SRV records, and the DC that it finds is
kept. A DC that the cache gave is not kept again, so its entry runs out and a later search reads the records
anew. `rediscover` passes the cache by and keeps what it finds.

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
the first. A
password that must be changed at the next logon is one set to zero or never
set, except for an account that logs on with a smartcard, whose password
never expires, or that is a trust account, as 3.1.1.4.5.17 exempts them. A
name goes into a filter escaped as RFC 4515 §3 has it.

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

[`computer`](crates/truenas_ad/src/computer.rs) is a computer's account, without I/O.
- `Computer` names the account. Its name is 1 to 15 letters, digits and hyphens. Its DNS name is in the
  domain, and its container is given.
- Its entry holds:
  - `objectClass` computer;
  - `userAccountControl` WORKSTATION_TRUST_ACCOUNT;
  - `dNSHostName`;
  - the `HOST/` and `RestrictedKrbHost/` SPNs of both names;
  - `msDS-SupportedEncryptionTypes` with the AES bits of [MS-KILE] 2.2.7;
  - the password;
  - where asked, the UPN `host/<DNS name>@<realm>` and the operating system.
- `unicode_pwd` is the password in quotation marks as UTF-16LE, [MS-ADTS] 3.1.1.3.1.5.1.
  - A change by the account is a delete of the old value and an add of the new.
  - A reset by an administrator is a replace.
  - A DC takes either only over a sealed connection or TLS.
- `Computer::salt` is the salt of [MS-KILE] 3.1.1.2. `Computer::principals` are the principals of the
  account's key table: the account, and `host/` with each name.
- The domain's Computers container is the well-known object of [MS-ADTS] 6.1.1.4.
- `ComputerAccount` reads an account back with `msDS-KeyVersionNumber`, the version of its keys, which the DC
  works out as it answers.

`client::Directory` also creates, changes and deletes a computer's account: `join`, `rejoin`, `set_enctypes`,
`add_spns`, `remove_spns`, `reset_password`, `change_password`, `disable` and `leave`. `join` adds the account
with the six attributes alone that [MS-ADTS] 3.1.1.5.2.2 lets a requester give that creates it through its
quota of machine accounts, and then sets the UPN and the operating system with a modify where they are given.
A refused modify fails the join and leaves the account for the caller to keep or remove. `set_enctypes` sets
the account's enctypes on a connection bound as the machine once it holds its keys, since a DC lets an account
write its own enctypes and refuses them to the creator of an account that a quota made. A computer's DNS name
may differ from its name, as `Computer::set_dns_host_name` gives it, and its SPNs and UPN follow it. `rejoin`
takes over an account that exists, and it requires one that the caller or a principal it trusts made, since
the creator of an account keeps the rights to change it. It takes the account as read, and of its
`userAccountControl` it changes only the disabled bit and the bits of the account's type, so its delegation
and key credentials stay as they are, [MS-ADTS] 2.2.16. `leave` deletes with the tree delete control of
[MS-ADTS] 3.1.1.3.4.1.15, so an account that holds other entries goes with them. A password in a request is
burned once the request is sent.

[`tests/samba_ad.rs`](crates/truenas_ad/tests/samba_ad.rs) provisions a Samba AD
domain controller as `truenas_ds_client`'s suite does, with a user in each
state an account can be in. It finds the DC through its DNS and the LDAP
ping, and reads the users back over LDAP bound with Kerberos. It needs
root, `unshare`, `mount`, `ip`, and Samba's AD DC with its provisioning
data; `TRUENAS_AD_REQUIRE_SAMBA_AD=1` turns its skip into a failure.
[`tests/active_directory.rs`](crates/truenas_ad/tests/active_directory.rs) runs
against the domain controller that `TRUENAS_DS_AD_SERVER` and the variables
beside it name, as `truenas_ds_client`'s suite takes them. The only thing it writes is a computer
account of the run's own, which it deletes. It pings the controller, locates a DC through the controller's
DNS, and reads what [MS-ADTS] 6.1.1.6 puts in every domain. It holds each
row of the schema table to the `attributeSyntax` of the DC's own schema.
Without a
controller it skips, and `TRUENAS_AD_REQUIRE_AD=1` turns that skip into a
failure. CI's `directory` job runs both with their gates set, the second
against its Samba DC. A change to what the second covers also runs it
against a Windows one.

[`tests/join`](crates/truenas_ad/tests/join/mod.rs) is the `join` step of both suites. It finds the
Computers container and joins an account, then gets tickets at that DC, named as the KDC, as the account and
as its UPN. The tickets come from a key table that `Keytab::rotate` writes at the DC's kvno under the salt of
[MS-KILE] 3.1.1.2. The step adds and removes an SPN and rotates the password. It holds the kvno to the next,
gets a ticket from the new key and is refused one from the old. It disables the account, is refused a ticket,
and leaves.
- The Samba suite changes the password as the machine, because its rig sets no minimum password age.
- The Active Directory suite resets it as the administrator, because a domain's minimum age refuses a fresh
  account's own change.
- The Active Directory suite names its account `TN` and the process id. It first deletes the accounts of
  that form that are an hour or more old, which an earlier run left.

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
- A query waits ten seconds in all.
- A reply counts only if it matches the query's id, opcode and question. A reply that reports a failure may
  leave the question out, RFC 7766 §7.
- A success, or a name that does not exist, is the answer if its aliases can be followed. Any other response
  code fails that nameserver alone, and the next is asked at once.
- A truncated reply is asked again of the same nameserver over TCP, and a reply cut short there too fails it.
- A nameserver that answers FORMERR is asked once more at once without the OPT record, as RFC 6891 §6.2.2
  allows, unless the query sets the DO bit, whose records need it. A second FORMERR fails it.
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
- A fallback that finds the loop's pool of connections full waits for one.
- `resolve` asks a name as given. `resolve_name` takes an address as it stands, then reads the hosts file
  first, and reads it again whenever its time of change moves. Then it asks for the AAAA and the A records
  of each name of the search list in turn, both at once, until a name exists. IPv6 addresses come first
  where the host has a global IPv6 address that it may send from.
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
`nameserver`, `search`, `domain` and `options` lines of `resolv.conf` as resolv.conf(5) describes them. The
last `search` or `domain` line wins, a domain of `.` adds nothing, and without either line the search list is
the domain of the host's own name. `ndots` is held to 15. `options rotate`, `timeout:n` and `attempts:n` are
read as well. The timeout is held to 30 seconds and sets the stagger, and the attempts are held to 1 to 5 and
cap the rounds. Under `rotate` the queries of a loop start at each nameserver in turn.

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
- The context is for `DNS@<server>` under Kerberos, with mutual authentication, integrity and replay
  detection. Its steps run on the loop's pool because a step may ask the KDC.
- Each token goes to the server in a TKEY query under a key name of 32 random hexadecimal digits.
- The last TKEY answer must be signed where the client finished its side first, RFC 3645 §3.1.3.1, and it
  is verified wherever it is signed.
- The update is signed with the context's MIC. Its answer must carry a TSIG under the same key and
  algorithm, whose MIC verifies over the request's MAC and whose time lies within its fudge of the clock,
  RFC 8945 §5.4.
- A refusal is `Error::Rejected` with the response code, or `Error::Refused` with the TSIG or TKEY error. An
  answer that does not verify is `Error::Unverified`.

[`tests/message.rs`](crates/truenas_dns/tests/message.rs) holds a query and a reply with compression pointers
to bytes written out by hand, the DNSSEC bits of a query and the header bits of a reply, and runs the decoder
over a hostile corpus. [`tests/walk.rs`](crates/truenas_dns/tests/walk.rs) drives the walk with replies made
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
adds an A record for a name of the run's own, which the DC must answer, and deletes the name, which it must
then deny.

The crate knows DNS lookups and signed updates and nothing above them. Which names to ask or to change, and
what a service's hosts are for, belong to the consumer.

## `truenas_ds_cache`

The users and groups of Active Directory, FreeIPA and generic LDAP domains, read whole over LDAP and kept
in LMDB, so that a lookup or a listing asks neither the directory nor winbindd or sssd. A domain's entries
are what the daemon that serves it gives on a TrueNAS host: winbindd for Active Directory, sssd for the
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
86400 unless set, and `refresh` is at least 1. `[domain NAME]` gives a domain by its DNS
name, its `kind` (`ad`, `ipa` or `ldap`) and the settings of that kind. `[trusted NETBIOS]` gives a domain
that the joined Active Directory domain trusts, by its NetBIOS name as middleware's `trusted_domains` does,
with its idmap and whether a build reads it whole. The joined domain sets `trusted_domains`, which is
winbindd's `allow trusted domains`. A trusted domain needs one such domain, may not be that domain or be given
twice, and its range may not overlap another. The options are the settings TrueNAS gives winbindd and sssd,
and a setting TrueNAS leaves to the daemon has the daemon's default. An option the cache does not know, or one
of another kind, bind or idmap backend, is an error, and so are an option set twice and any default.

- An Active Directory domain carries the default domain, the home directory template, and the idmap
  backend with its range and options. The template is `/var/empty` or a share's path followed by `/%D/%U`,
  which are the two that TrueNAS writes. The separator is `\` and the shell `/bin/sh`. The ranges of Active
  Directory domains may not overlap.
- A FreeIPA domain carries its realm, servers and base. Names are as the directory holds them.
- A generic LDAP domain carries its servers, which are `ldap://` and `ldaps://` URIs, its base, search
  bases and schema, and the object classes and attributes of users and groups. It binds as no one, with a
  DN and password, with SASL EXTERNAL as the subject of a client certificate, or with Kerberos. A client
  certificate needs TLS to every server. TLS checks a server against the system's authorities unless
  `validate_certificates` is off. sssd serves no user whose uid or primary gid is below `min_id`, 1000
  unless set, and no group whose gid is.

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
server's name must be a DNS name and nothing more before it goes into an LDAP URI. No read holds the
directory. Searches are paged, and each page is made into records on the loop and put into the build on the
loop's pool in batches of up to 10,000 records or about 8 MiB, one transaction each. The walk asks for the
next page while a batch is put, and waits where the next batch is full first, so a read holds no more than two
batches and a page. A group whose members a server gives in parts, as Active Directory gives those of a group
past `MaxValRange` ([MS-ADTS] 3.1.1.3.1.3.3), is read for the rest from the value after the part that the
search gave, before its page is put, in every kind of domain, with the controls of the search that gave the
part. A domain's users are read first and indexed by DN, or in Active Directory by `objectGUID`, so that a
group's members that are users are found as its batch is put. Under `idmap_ad` the gids of Domain Users and
Domain Guests, which users' primary gids come from, are found by their SIDs before the users are read.

[`read/ad.rs`](crates/truenas_ds_cache/src/read/ad.rs) gives entries as winbindd on a TrueNAS member gives
them. Account names are lowered and qualified unless the default domain holds. A user's GECOS is empty and the
primary group is Domain Users, or Guests for the guest account, as winbindd gives them with no logon cached.
The home directory is the template with `%D` and `%U` filled in, and a name goes in with `$`, `` ` ``, `"`,
`'`, `;`, `%` and line breaks turned to `_`, as winbindd puts it in. A home or a shell from the directory is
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
in. winbindd as TrueNAS runs it, with `winbind expand groups` at 0, lists no members. Under `idmap_rid` an id
is the range's first plus the RID. Under `idmap_ad` it is the directory's, read from the attributes that the
schema names for the OIDs of `schema_mode`. `unix_primary_group` takes a user's gid as it stands and the
primary group's otherwise, and `unix_nss_info` takes home, shell and GECOS where the directory sets them. The
`rfc2307` and `ldap` backends are configured and refused by a build as `Error::Unsupported`. Each entry keeps
its `objectSid` and its `objectGUID`, and an entry of the domain without a GUID of 16 bytes is an error.

[`read/ipa.rs`](crates/truenas_ds_cache/src/read/ipa.rs) and
[`read/openldap.rs`](crates/truenas_ds_cache/src/read/openldap.rs) give entries as sssd's IPA and LDAP
providers give them. GECOS falls back to `cn`, as sssd's does. sssd's responder serves no user whose uid or
primary gid is 0 and no group whose gid is 0, whatever `min_id` says, so the FreeIPA reader serves neither,
and a group with a gid of 0 is kept only for the groups nested in it. FreeIPA's groups are the entries of the
classes `ipaUserGroup` and `posixGroup`, so each user's private group is one. A group under RFC 2307bis or
FreeIPA holds the users of every group nested in it at any depth. sssd itself follows
`ldap_group_nesting_level` levels below a group it looks up and goes deeper only through groups it has read,
so the cache gives what sssd gives once it has read every group. ID views are not applied. A FreeIPA entry
keeps its `ipaUniqueID` as IPA writes it, and its `ipaNTSecurityIdentifier` where it has one. A generic LDAP
entry keeps its `entryUUID`, RFC 4530, where the server keeps one, which is asked for by name since it is
operational. A SID or a UUID that does not parse is an error.

[`build`](crates/truenas_ds_cache/src/build.rs) runs on the caller's loop and answers through a callback,
never before the call that started it returns. The store holds two generations of its databases, and `meta`
names the one that readers use. A build fills the other: it reads each domain whose `enumerate` holds, one
after another, and each batch goes into a staging database as one run of each database that it fills, sorted
by key. At the end of a domain each kept group is given its members, its own and those of every group nested
in it at any depth, from what the domain staged, a group at a time. Once every domain is read the runs of each
database are merged in the order of their keys into the generation, which is so written once and in order
whatever order the directory gave its entries in, and with no more held than a chunk of the merge. The build
then checks `verify` of each domain's users against its daemon through `truenas_nss`, and names the new
generation in `meta` and clears the last in one transaction. A reader sees the last build or this one whole,
and nothing is kept unless every domain was read and checked.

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
winbindd reaches it with a trust account's password that the cache does not hold. A domain that the file
configures in a `[domain NAME]` section of its own is read once. Every step that touches the store runs on the
loop's pool. Entries that share a name, an id, a SID or a UUID are refused, within a batch or as the runs
merge, and so is a text that holds a NUL. A build holds a file of the store's directory locked, and a second
build of the same store is `Error::Building`. What a build that did not end left behind is cleared by the
next.

The store keeps each domain's accounts and groups as its directory gave them, in a mirror beside the
generations ([`mirror`](crates/truenas_ds_cache/src/mirror.rs)), which a build does not clear. A build reads
each domain into the mirror and then derives the generation from it a batch at a time, through the readers'
own conversions and the staging above. `refresh` reads a domain whole where the mirror holds no mark of it,
where its server cannot go on from the mark, or once `rebuild` seconds have passed since it was last read
whole. Otherwise it reads what changed since the mark. In Active Directory that is by the DC's update sequence
numbers, on the same DC and under the same `invocationId`. In FreeIPA it is by `entryUSN` against the server's
`lastusn`, and in a generic LDAP domain by `entryCSN`, from ten minutes before the last read began. Once
`presence` seconds have passed, a refresh walks the keys of each domain's entries into a stage database and
takes out of the mirror what the directory no longer holds. An account deleted and made again under its name
before that leaves the mirror two entries of one name, and the derivation refuses them as `Error::Shared`. A
refresh that meets that without having checked for removals runs once more with the check, which takes out
the deleted entry. A refresh derives the cache again only where the
mirror changed, which an entry read again the same does not, and otherwise keeps the last and reports the last
derivation's counts. In FreeIPA and generic LDAP domains, an entry put under its key with another DN leaves
its old DN pointing to the new one, and a derivation follows a group's member DNs through them, since a server
need not change a group whose member it renames. A whole read forgets them, and so does a DN that an entry has
now. Active Directory's members are found by GUID and need neither.

A read that meets a continuation reference fails as `Error::Referred`, since the entries that it stands for
would be missed and the cache follows no reference. A read of Active Directory carries the domain scope
control of [MS-ADTS] 3.1.1.3.4.1.4, so a DC sends no reference for the naming contexts below the domain's,
which hold none of its accounts.

A domain whose section sets `certificates = yes` lets a TLS server find the user of a client certificate
([`certificate`](crates/truenas_ds_cache/src/certificate.rs)). Its read adds each user's published
certificates, `userCertificate` or `userCertificate;binary`, and in Active Directory its
`altSecurityIdentities` and the CAs of the forest's NTAuth store. In FreeIPA it adds the CAs that its
certificate store trusts for client authentication, which a host may read. The generation keys each strong
mapping to its user: a published certificate, and in Active Directory the issuer and serial number and the
subject key identifier of KB5014754, written with the serial's bytes reversed and the issuer's RDNs in the
order of its DER. `Cache::user_by_certificate` parses a certificate with OpenSSL, refuses one that does not
allow digital signatures and client authentication as sssd's default rule does, and also maps by the SID that
Active Directory's CAs write into a certificate. A certificate on two users, whatever the mappings, maps to no
one, and so does one that carries two SIDs, in its SAN URIs and the SID extension that its CA writes, and one
whose SID is another user's. The weak forms and SHA-1 of the public key are not used. It does not check the
chain, which the server checks against the `Cache::trusted_cas` of the domain of the user that it maps to. A
member cannot read Active Directory's account state, so `Confirm` asks the domain's KDC by S4U2Self, as
Windows' own TLS server maps a certificate. It counts `KDC_ERR_CLIENT_REVOKED`, `KDC_ERR_POLICY`,
`KDC_ERR_NAME_EXP` and `KDC_ERR_C_PRINCIPAL_UNKNOWN` as refusals, keeps each answer for `refresh` seconds, and
fails closed on any other error.

[`Cache`](crates/truenas_ds_cache/src/store.rs) answers by name, id, SID and UUID, and lists users or groups a
page at a time: those after the last name of the page before, within a prefix. Records are XDR, RFC 4506,
whose definition is in the module's documentation. An entry's identifiers are a union on the kind of its
directory, around the fields NSS gives, which every kind has. A SID is kept in the binary form of [MS-DTYP]
2.4.2.2, and is a key in that form. An entry's UUID, `Identity::uuid`, is its Active Directory `objectGUID`,
its FreeIPA `ipaUniqueID` where that is the text of a UUID, or its `entryUUID`, and it is a key in the byte
order of RFC 4122 §4.1.2. A DC gives a GUID with its first three fields little-endian, [MS-DTYP] 2.3.4.2, so
the key holds them reversed, which is the order of the GUID's string, 2.3.4.3. Records are read strictly, with
zero padding and no NUL in a text, and a record is decoded where the read transaction maps it. The store holds
the version of its layout, and another version is refused. A path where no build was kept, missing or an empty
directory, is refused and left as it was. A name longer than 506 bytes, which leaves room in the 511 bytes of
an LMDB key for the five before it in a run, is keyed by its start and its SHA-256, and a lookup of an empty
name finds no entry. Each read looks the live generation up in its own snapshot.

A lookup by name takes a `Case`, and an entry of exactly the name asked for is the answer under each.
`Case::Daemon` then matches as the daemon of the entry's domain does. winbindd finds an Active Directory
name whatever its case. sssd matches a FreeIPA or LDAP name exactly, since TrueNAS leaves sssd's
`case_sensitive` at its default, which is off for its AD provider alone. FreeIPA lowers names as it
writes them, but sssd still matches them exactly. `Case::Sensitive` matches exactly, and
`Case::Insensitive` disregards case in every domain. A name is folded by lowering each character alone,
as winbindd lowers its names, and two indexes keep each name behind the SHA-256 of its folded form. Several
names that differ from the one asked for in case alone, where none is exact, are `Error::Ambiguous`.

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
key, the matching of case and the folded keys, the forms of a name that the daemons take, and the naming and
nesting rules. They hold the Active Directory mapping of groups, members, homes and shells, the search for the
primary groups by SID, `min_id`, FreeIPA's entries with an id of 0, a certificate that names two users, and
the servers whose names go into a URI. They hold an Active Directory member to the entry of its GUID whatever
DN its value gives, a member without its GUID refused, a domain's SID held to its trust's and to one domain,
and an extended DN read as its DN with the rest of a value asked for with the search's controls, against a
scripted directory. They hold the staging to members found by DN through nesting and a loop, runs merged in
order a record at a time, an id that two entries share refused in a batch and across batches, and so is a
UUID, a reader that sees the last build while one is under way, a second build refused, and domains staged
apart. One holds a walk to batches that wait for the one being put, against a scripted directory whose pages
come faster than a batch is put. [`tests/build.rs`](crates/truenas_ds_cache/tests/build.rs) builds on a loop
of its own a generic LDAP domain from a scripted directory, which takes a simple bind with the password of a
secrets file and gives users a page at a time and a group's members in parts. A second domain that is not read
whole names a server that is not there. [`tests/memory.rs`](crates/truenas_ds_cache/tests/memory.rs) builds
120,000 users and their groups from a scripted directory that makes each page as it is asked for, and holds
what the build adds to the process's anonymous memory to 120 MiB, which the users alone would pass. It is a
binary of its own, so that no other test shares the memory it measures, and it skips under memcheck, which
keeps its own. Both need io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns their skip into a failure.
[`tests/scrub.rs`](crates/truenas_ds_cache/tests/scrub.rs) watches the allocator for a copy of a password
freed with its bytes. The live suites of `truenas_ds_client` and `truenas_ipa` build the cache from their
directories, with the settings their daemons run under, and compare every user and group with the daemon's
answer. These are winbindd as an Active Directory member under `idmap_rid` and then under `idmap_ad`, for
which the suite gives its own entries RFC 2307 attributes, sssd over the sssd suite's `slapd` under RFC 2307,
and sssd with IPA's provider. The member runs with `winbind expand groups` deep enough to expand every nesting
of its domain, so an Active Directory group's members are held to winbindd's, apart from computers, which the
cache does not hold as users. sssd can give one member twice, so members are compared as sets. Each cached SID
is held to winbindd's mapping or sssd's SID. The Active Directory suite holds its own entries' SIDs and GUIDs
to the directory's, the FreeIPA suite its users' `ipaUniqueID` and SID, and the sssd suite the `entryUUID`
that its LDIF gives each entry. Each suite finds those entries by their UUID, and the Active Directory suite
has the DC find each by its UUID's text as the string of a GUID, [MS-ADTS] 3.1.1.3.1.2.4. The FreeIPA suite
builds from the joined host's key table, and holds the process's default credential cache to the ticket it
held before the build. The sssd suite builds again over TLS with a client certificate, whose subject alone may
read the directory there. Each suite asks its daemon and the cache for a name in another case: winbindd and
`Case::Daemon` find it, and sssd and `Case::Daemon` do not. The builds there set `verify = 0`, since those
daemons answer at sockets of their own and NSS asks the system's. The Active Directory and FreeIPA suites then
run one build with `verify` in a child that enters a mount namespace with the daemon's sockets at the system's
path. That child runs outside memcheck, which does not follow `unshare`. The build passes, and it fails where
the homes differ from winbindd's or where no sssd answers. Each of those suites also finds every cached user
and group again by its id and its SID, and the daemon gives the same name for each id. The sssd suite and the
Active Directory suite then change their directories and refresh. A refresh after no change keeps the last
cache, a refresh holds a removed entry until it checks for removals, and the refreshed cache equals a new
build entry for entry. The Active Directory suite also renames the RDN of a member of its group, which Samba
records on the member alone, and changes an account's name. It then makes new accounts at the renamed member's
old DN and at a deleted member's DN, which the group still does not take in. Each suite then publishes a
certificate it makes on a user and maps it. The Active Directory suite also maps by issuer and serial, by
subject key identifier and by SID, refuses a weak mapping, holds the CAs to NTAuth's, and has `Confirm` refuse
a disabled and an expired user, against Samba and Windows. The FreeIPA suite holds that the host reads the CAs
of the certificate store.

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
responder reads no more than 1024 bytes of request. No result is
`Ok(None)`, an errno in the header is `Error::Status`, and a reply to
another command drops the connection. A group list is as many ids as the
responder counts, not as many as the body holds: it sizes the body for more
than it counts, and counts none for a user in no group as for a name it
does not know.

`sss::Pam` asks the PAM responder, protocol version 3, whether an account
may be used: the account phase of a login and nothing else of one. sssd
2.9.9 keeps a socket for root alone, in `private` under its socket
directory, and that one is used where it exists; 2.10.1 has one socket for
every caller. The request is items between two
marker words — the user, the service, and the caller's process id, which
version 3 requires — and the reply is a PAM result and a list of items, of
which the domain's name is kept. What the result rests on is the domain's
access provider: `permit`, sssd's default, passes any account it finds.

[`Client`](crates/truenas_ds_client/src/client.rs) at the crate's root is
one handle over either daemon for the questions both answer, and it is where
their answers are made the same. Neither daemon's list of a user's groups
need hold the user's primary group: sssd lists the groups a user is a member
of, and winbindd the groups of the user's token, which under idmap_ad may
leave out the group that `gidNumber` names. So the handle adds the primary
group where it is missing. sssd maps one SID or id a request, and refuses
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
its end. A connect waits no longer than the client's timeout, which it sets
as the socket's send timeout first, since a connect to a full backlog
otherwise waits without limit. A child after `fork` drops the connection it
inherited and opens one of its own, and its requests carry its own process
id, since the daemon answers in order and either process could read the
other's reply.

winbindd answers a lookup of a name it does not know and one whose domain
it could not ask the same way, so both are `Ok(None)`. An entry's names
must be UTF-8 and present, its descriptive fields decode lossily, and its
password fields are dropped.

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
against both daemons scripted, and each live suite asks it once more.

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
directory takes over the sealed connection. It reads each state back, asks
the KDC for each user's own ticket and, as the service, for one in each
user's name. It adds a computer account and gets a ticket with keys derived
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
finds the controller through it and keeps it in its cache of lookups.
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
the locator was bound to must be kept as the domain's last used. Under `idmap_rid` each other
form of a name that winbindd takes gives what winbindd gives. These are a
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

Every entry the suite writes is named `tnad` and its process id, and it
touches no entry not so named: a name the directory matches to the prefix
must be the prefix and digits exactly. When the suite ends it removes what
it wrote, whatever failed, over a connection of its own. A run that is
killed leaves its entries, so when the suite starts it removes any of its
own name and any of another run's that is an hour old. A younger one may be
a run still going. The passwords it sets are made when it runs. The member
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
the copy of a password that a call makes for the library, on every path. A
`memfd` table's name names the descriptor that its `Keytab` holds, so it is
valid only while the `Keytab` lives. A `MEMORY` table is refused, since the
library frees an entry that a removal takes while an iteration stands on it.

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
whatever name type it was written with. libkrb5 refuses an iteration count below the enctype's default with
`KRB5_ERR_BAD_S2K_PARAMS`. It refuses any count for an enctype that takes none. No published vector has a
count above the default, so the suite holds such a count's key apart from the default's.

`kinit_keytab_with` and `kinit_password_with` take [`InitOptions`](crates/truenas_krb5/src/init.rs), which
asks for a ticket lifetime in whole seconds. `InitOptions::forwardable` asks for a forwardable ticket-granting
ticket, which a service needs for constrained delegation. `InitOptions::kdc` names the KDC to ask in place of
the realm's. The call's context takes a configuration whose subsection for the realm names that KDC as its
KDC, and its host without the port as the password server and the admin server, which keep their own ports. A
unit test holds that host to a name, a bracketed IPv6 address and a bare one. The subsection is marked final,
so the host's files add nothing to it. The context reads the configuration from a memfd that it holds, so
nothing is written to disk. `tests/kdc.rs` gets a ticket from the KDC named. It is refused at a port where
nothing listens, though the realm's own configuration names the KDC that answers. The client asks for an end
time on its estimate of the KDC's clock. The KDC caps that time at the principal's and the realm's limits. A
lifetime that the library cannot take is `EINVAL` before anything is resolved.
[`tests/kdc.rs`](crates/truenas_krb5/tests/kdc.rs) checks that a half-hour request ends half an hour after
some moment of the call. It also checks that a two-day request ends at the realm's one-day limit, counted from
the ticket's issue. `Ccache::principal` reads the client that a cache's credentials belong to.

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

[`OwningAcceptor`](crates/truenas_gssapi/src/accept.rs) runs the same loop over a
credential of its own, so it is `Send`, moves to the thread that accepts,
and can be kept for a second leg.

[`InitiatorCred`](crates/truenas_gssapi/src/cred.rs) acquires the tickets of the default credential cache, or
of one the store's `ccache` element names, and `set_negotiable` limits what SPNEGO offers under it.
[`Initiator`](crates/truenas_gssapi/src/initiate.rs) is the initiating side as the same step loop, from an
empty first token, toward a service that [`Name::service`](crates/truenas_gssapi/src/name.rs) names as the
principal `ldap/host@realm`. The host keeps the form it was given, in lower case, and is never canonicalized
through DNS, [MS-KILE] 3.1.5.11, and the realm is the one that `domain_realm` maps the host to, or the
referral realm. It asks by default for mutual authentication, replay and sequence detection, confidentiality
and integrity, which a SASL security layer needs. It can bind the context to a channel: bindings of
application data alone, as RFC 5056 binds a context to TLS, which an acceptor holds an initiator to with
`set_channel_bindings`. The mechanism completes a context whose initiator sent no bindings and reports it
without `CHANNEL_BOUND`, so an acceptor that set bindings refuses a context without that flag as
`BAD_BINDINGS` and leaves it unestablished.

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
in place or copied.

Every buffer the library allocates is burned before it is released, with
volatile stores and a fence the optimizer cannot drop, since an unwrapped
message and an integrity-only token hold a message in the clear. What the
calls give back is the caller's to burn, and the in place calls let a
caller keep a message in memory of its own choosing.

The calls that give a buffer back copy once. Beside them, `get_mic_into`
appends a checksum to a buffer of the caller's, `get_mic_within` appends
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
key in a key table of the suite's own, and a composite exported name refused.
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
well as copied.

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

FreeIPA's client side over LDAP alone: a host's enrollment, keys for it and
its services, the services themselves, the domain's CA certificates, and its
SMB domain. No HTTP, no JSON-RPC API and no GSSAPI initiator: the directory
is `truenas_ldap`'s, keys go into a key table through `truenas_krb5`, and
the crate links no C of its own and forbids `unsafe`.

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
and a leaving host keeps its entry, as with `ipa-join --unenroll`.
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
certificates it read, holds each row of the schema table to the server's
schema except under memcheck, adds users in each state an account can be in, and
joins and keys a host. As that host it adds, keys and deletes its NFS and
SMB services, holds the SMB service's entry to what IPA 4.13's
`service_add_smb` writes and its keys to libkrb5's string-to-key of the
same password, reads the SMB domain and the service's ids and SID against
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

Every entry the suite writes is named `tnipa-` and its process id, and it
touches no entry not so named. When the suite ends it removes what it
wrote, whatever failed, with a ticket and a connection of its own. A run
that is killed leaves its entries, so when the suite starts it removes any
of its own name and any of another run's that is an hour old. A younger
one may be a run still going. The passwords it sets are made when it runs.
Without a server it skips, and without an
sssd with IPA's provider it runs the rest; `TRUENAS_IPA_REQUIRE_SERVER=1`
makes either a failure. CI's `ipa` job installs a FreeIPA 4.13.7 server in a container, with the AD
trust setup that writes the domain's SMB settings, and runs the suite against it from a Debian trixie
container whose sssd has IPA's provider.

The crate knows FreeIPA's directory and nothing above it. Which server, who
acts, and where keys and certificates go are the consumer's.

## `truenas_ldap`

LDAP's client protocol of RFC 4511 without I/O, with the SASL binds that Active Directory and FreeIPA
take. The crate forbids `unsafe` and links no C of its own. GSS-API is `truenas_gssapi`'s. The burn of a
buffer that held a secret and the io_uring client are `truenas_ros`'s, and kernel TLS is `truenas_ktls`'s,
and it takes both by git at pinned commits.

[`message`](crates/truenas_ldap/src/message.rs) encodes and decodes every operation of §4 in both
directions, in BER as §5.1 restricts it ([`ber`](crates/truenas_ldap/src/ber.rs)). An encoding is
measured and then written once into a buffer of exactly its length, so a password goes into a bind
request without a copy that a growing buffer leaves behind. A decoder borrows from its input. It takes a
length in up to four bytes, since some servers write every constructed length in four, and it ignores
the trailing components of a SEQUENCE that it does not know, as §4 requires. `Lengths::Four` writes each
constructed element's length in four bytes instead, as the LDAP ping of [MS-ADTS] 6.3.3 takes them.
[`filter`](crates/truenas_ldap/src/filter.rs) and [`dn`](crates/truenas_ldap/src/dn.rs) read and write
the string forms of RFC 4515 and RFC 4514 as their grammars give them, and escape a value from a caller's
input. [`extended`](crates/truenas_ldap/src/extended.rs) holds paged results (RFC 2696), StartTLS, "Who
am I?" (RFC 4532) and Password Modify (RFC 3062), whose generated password is a `Secret` that burns
itself.

The owned values that the client's operations take and return, `Query`, `Entry`, `Modification` and the
others ([`owned`](crates/truenas_ldap/src/owned.rs)), carry no I/O, so a crate that builds requests and
reads replies has them without the `client` feature. [`syntax`](crates/truenas_ldap/src/syntax.rs) decodes
an attribute's values by the syntax of RFC 4517 §3.3 that a schema gives it, and `attribute_types!`
declares a table of attributes with their syntaxes, which a schema of its own extends with syntaxes of its
own. [`tests/syntax.rs`](crates/truenas_ldap/tests/syntax.rs) holds each syntax to its grammar.

[`Connection`](crates/truenas_ldap/src/conn.rs) is one session. A request queues bytes and returns its
message ID, and a frame received becomes events. Nothing is sent during a bind or StartTLS (RFC 4511
§4.2.1, RFC 4513 §3.1.1), a bind waits for nothing in flight, and an empty simple-bind password is
refused, since a server may take it as an anonymous bind. A frame that does not decode, a response to
nothing and a failed SASL step close the session.

[`sasl`](crates/truenas_ldap/src/sasl.rs) runs EXTERNAL, GSSAPI and GSS-SPNEGO. GSSAPI negotiates its
layer after the context as RFC 4752 §3 has it, with null channel bindings (§5). GSS-SPNEGO negotiates
nothing after the context. [MS-ADTS] 5.1.2.1 says only that a layer processes data into buffers as RFC
2222 has it, so the layer is the protection that the context asked for, which the server reads from the
context and which the context must report available. The client offers Kerberos alone. Over TLS no layer
is asked for, since [MS-ADTS] refuses one there, and GSS-SPNEGO may carry the TLS channel bindings. A
layer's buffers are a four-byte length and a token. The client sends none larger than the server takes,
64 KiB under GSS-SPNEGO, which negotiates no size, and takes up to 16 MiB. No bind follows a layer. Every
plaintext the layer wraps or unwraps is burned once it is used, and so are the bytes a session drops
unsent.

[`tests/message.rs`](crates/truenas_ldap/tests/message.rs) holds every operation to bytes written out by hand
from the ASN.1 module, and the examples of RFC 4532 byte for byte.
[`tests/filter.rs`](crates/truenas_ldap/tests/filter.rs) and [`tests/dn.rs`](crates/truenas_ldap/tests/dn.rs)
hold the examples and the grammars of RFC 4515 and RFC 4514, and
[`tests/extended.rs`](crates/truenas_ldap/tests/extended.rs) the values of the controls and operations. The
`client` feature, on by default, runs sessions on a loop of the io_uring client of `truenas_ros`
([`client`](crates/truenas_ldap/src/client/mod.rs)). `Loop` is that client's callback loop, which the crate
re-exports from `truenas_rds_common`. Each of its connections brings its own framer, so a loop carries
connections of more than one protocol. A connection's
frames are messages delimited by their BER headers until a SASL layer is in, and buffers after it. A message
of up to `MESSAGE_MAX`, 256 MiB, is taken with or without a layer, so a group whose members a server gives in
one entry is taken whole, and a header past it ends the connection before its body is held. The client pairs
no reply with a request, since LDAP pairs them by message ID, and it burns its buffers. A connect takes its
resolver from the caller, a `truenas_dns` resolver on the same loop, so that a test or a domain can give its
own. An address stands for itself. A host's name is looked up through that resolver, and its addresses are
tried in the order that it gives them, each where the last could not be reached. A name that it gives no
address ends the connect with `Error::Resolve`. A server that was reached and failed the TLS handshake ends
the connect with that error. TLS runs through the caller's `truenas_ktls` `Connector` on the loop's pool, for
`ldaps://` and after StartTLS, and the first connection on a loop installs the loop's handshake hook. The
`tls-server-end-point` binding that the handshake reports is what a GSS-SPNEGO bind over TLS carries. A
connect that finds the loop's connections all in use waits for a place, in the order that the connects came,
until the connection's timeout runs out. At its first wait the connection that has been idle longest in any
pool of the loop is unbound to make one, so the loop's `pool_size` is the ceiling over every directory and one
directory's idle connections cannot starve another's.

[`Pool`](crates/truenas_ldap/src/client/pool.rs) lends the connections to one directory, which the caller's
function opens and binds, ten at most unless it is made with another size. A request takes the idle connection
given back last, or a new one while the pool is under its size, or else the next one given back after the
requests before it, and it waits thirty seconds at most. A connection idle for 300 seconds, well under the 900
of Active Directory's MaxConnIdleTime, is unbound. A connection given back that is no longer open is closed,
and a lease dropped without a release has its connection closed at the pool's next call. The pool knows
nothing of domains, so a caller keeps one for each.

[`tests/connection.rs`](crates/truenas_ldap/tests/connection.rs) runs the session against a scripted
GSS-API context whose tokens are written out by hand, and
[`tests/robustness.rs`](crates/truenas_ldap/tests/robustness.rs) runs every decoder over a hostile corpus.
[`tests/gss.rs`](crates/truenas_ldap/tests/gss.rs) binds with GSSAPI and GSS-SPNEGO against a throwaway
KDC and an acceptor that the test runs as RFC 4752 §3.2 has a server run it, then carries a request and
its response through the layer each way. It needs the MIT KDC tools, and `TRUENAS_LDAP_REQUIRE_KDC=1`
turns its skip into a failure. [`tests/client.rs`](crates/truenas_ldap/tests/client.rs) runs the client on a
loop against scripted servers over TCP, a Unix socket, a SASL layer, TLS and StartTLS, and reads every request
byte for byte. It checks that no callback runs before the call that started its operation returns, that a
walk asks for no page before the last is handed back, and that a message of 17 MiB is taken and one past
`MESSAGE_MAX` refused at its header. Memcheck does not see what the kernel writes through io_uring into the
buffer of a frame of 64 KiB or more, so the 17 MiB case returns at once under it. It needs io_uring, and its
TLS cases need kernel TLS. `TRUENAS_REQUIRE_IO_URING=1` and
`TRUENAS_LDAP_REQUIRE_KTLS=1` turn those skips into failures.
[`tests/pool.rs`](crates/truenas_ldap/tests/pool.rs) runs pools and connects on loops of few connections
against servers on loopback ports that count the connections they accept and see close.

[`Ldap`](crates/truenas_ldap/src/client/ldap.rs) is a handle to one connection whose state its loop keeps, and
whose operations take and return owned values. Each operation takes a callback, which the loop runs on its
thread with the loop once the operation ends, so the callback can start the next one. No callback runs before
the call that started its operation returns, so a failure found at once comes through the loop as well.
Operations on one connection overlap. A connect returns the handle at once, so the connection can be closed
before it is up, which fails the connect. An operation started before the connection is up fails. An operation
that does not end within the connection's timeout, thirty seconds unless set, ends the connection, since a
server that does not answer in time is taken as lost. A failure of the transport, a response that does not
decode, a notice of disconnection and an unbind end it too. Every operation still waiting then fails, the
first with the error that ended the connection and the rest with a copy of it, and so does every later one. An
error in a result leaves the connection as it was. A callback that panics goes on to the loop's host, after
the other callbacks that the same frame or the same close answers have run, since no later event would answer
them.

The caller's `Connector` decides what a TLS handshake checks and presents, and `Connector` is re-exported for
that. The binds are as no one, simple, EXTERNAL, GSSAPI and GSS-SPNEGO. A simple bind refuses an empty DN and
an empty password, since a server may take either as a bind as no one and answer success. A GSS-API bind is to
the `ldap` service of the URL's host, as the principal of the credential cache it names or of the default one.
Its first step, which may ask the KDC for a ticket, runs on the loop's pool, and the later steps are local and
run on the loop's thread. `bind_gssapi` asks for a layer that seals without TLS and for none over it.

[`search`](crates/truenas_ldap/src/client/ldap.rs) gives every entry or the server's error, so a search past
the size limit is one, and [`pages`](crates/truenas_ldap/src/client/walk.rs) is the answer to it. A search
gives its continuation references too, RFC 4511 §4.5.3, with the URIs of each, and follows none of them, so a
consumer knows when what it read is not whole. `pages` runs a callback with what each page found, its entries
and its references, in turn and the rest of the walk, a `Next`, and sends RFC 2696's control as
critical, so a server without it refuses rather than answering unpaged. The walk asks for no further page
until the callback hands the `Next` back through `more` or `stop`, which it may do in a later pass of the loop
once it has dealt with the page, so a walk holds one page at a time and its consumer sets the pace. `stop`
asks for a page of no entries, which releases the server's place, where the page was not the last. A page of
no entries that hands back the cookie it was asked with ends the walk with an error, since the walk would not
move on, and a last page that holds neither entries nor references is given to no callback.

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
[`range`](crates/truenas_ldap/src/client/range.rs) without I/O, and each is one search.

[`tests/slapd.rs`](crates/truenas_ldap/tests/slapd.rs) loads a small directory into a throwaway `slapd`
and drives the client in a re-executed child against it, its connections on one loop, over TCP, TLS,
StartTLS and a Unix socket, with a
certificate that `openssl` makes and, for the GSSAPI binds, a key in a throwaway Kerberos realm. It adds,
modifies and deletes entries, and sends RFC 4532's and RFC 3062's extended operations with values written
out by hand. It binds EXTERNAL as the peer of the Unix socket and with a client certificate, which the
server asks for with `TLSVerifyClient try` so the cases that send none are as they were. slapd logs each
result, which shows a stopped walk's page of no entries reaching it. The GSSAPI bind seals without TLS
and sets up no layer over it. That realm's `krb5.conf` turns `qualify_shortname` off, or the Kerberos
library appends the host's DNS search domain to `localhost` and asks for a service the realm does not
have. The suite skips without `slapd` or io_uring, and runs what it can without `openssl`, kernel TLS, the
KDC tools or slapd's GSSAPI mechanism. `TRUENAS_LDAP_REQUIRE_SLAPD=1` makes any of that a failure, and
`TRUENAS_LDAP_SLAPD_ROOT` takes `slapd` from another root file system.

The crate knows LDAP and SASL and nothing above them. Which server, which identity, and what an attribute
means are the consumer's.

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
The UPN and DNS information of 2.10 and the client information of 2.7 decode too. `Sid` is the SID of
`truenas_rds_common`, which the crate re-exports. Decoding checks no signature, so a PAC is decoded only once
it has been verified. `Pac::member_sids` gives the SIDs that the member boundary of [MS-PAC] 4.1.2.2 keeps in
the token of a member whose own account domain is given: it drops each SID of the AlwaysFilter class and each
SID of the member's domain, and keeps the rest. A member grants nothing on `Pac::sids` without it.

[`Signed::check`](crates/truenas_pac/src/signed.rs) holds a PAC to what a server checks before it verifies the
server signature of 2.8.4.
- It requires one server signature, one KDC signature and one client information, and no two buffers may
  overlap.
- The server signature is of a type of 2.8, RFC 8009 or RFC 6803, and of that type's length.
- The KDC signature is made under the KDC's own key, of whatever type that key takes, so only its type must
  be there. FreeIPA's KDC signs with cmac-camellia256, and an RODC adds its identifier after the signature.
- The client information must give the ticket's client name and its time of authentication to the second.
- It gives the bytes that the server signature covers, with every byte after each signature's type zeroed.
- The keyed checksum is the Kerberos library's, under the server's key, so the crate stays free of crypto and
  of FFI.

[`tests/pac.rs`](crates/truenas_pac/tests/pac.rs) holds a logon information written out byte by byte, and
builds the rest from the layouts of the sections that it names.
[`tests/signed.rs`](crates/truenas_pac/tests/signed.rs) builds on the client information and server signature
of the examples in 3.2 and 3.3. It holds each signature type to its RFC's number, enctype and length, and
holds each refusal to its message. [`tests/robustness.rs`](crates/truenas_pac/tests/robustness.rs) holds every
truncation and byte flip of its corpus to `Ok` or `Err`, for both the decoder and the signed check, and counts
past the input to a refusal. The Active Directory suite gets a ticket as alice for the suite's service and
accepts it, against Samba in CI and the Windows lab. It holds the PAC's token to the DC's `tokenGroups`, with
a group that holds alice through another and a domain-local group. The FreeIPA suite holds the PAC's user to
alice's `ipaNTSecurityIdentifier`. A front end with protocol transition and constrained delegation to the
suite's service then gets a ticket to it in alice's name. Its PAC verifies, names alice and carries
SERVICE_ASSERTED_IDENTITY (S-1-18-2) in place of S-1-18-1, as [MS-SFU] 3.2.5.1.2 has it.

## `truenas_rds_common`

MIT infrastructure that the crates share. [`event_loop`](crates/truenas_rds_common/src/event_loop.rs) is the
loop of `truenas_ros`'s io_uring client and its one constructor. `new_loop` makes a loop that pairs no reply
with a request, burns its buffers and takes a frame of up to `MESSAGE_MAX`, 256 MiB, which every protocol of
the workspace needs. `truenas_ldap` asserts at compile time that its own `MESSAGE_MAX` fits within the loop's.
`later` runs a callback on a later turn, so that no callback runs before the call that started it returns.
`tcp` gives the address of a TCP connection. `random` gives bytes of `/dev/urandom`, which the loop reads a
chunk at a time and keeps until they are given out. The loop is under the default `event_loop` feature, so a
crate that needs only the SID takes no part of `truenas_ros`.

[`sid`](crates/truenas_rds_common/src/sid.rs) is the security identifier of [MS-DTYP] 2.4.2, the one SID type
of the workspace, which `truenas_ad`, `truenas_ds_client` and `truenas_pac` re-export. It reads and writes the
packet representation of 2.4.2.2 and the string format of 2.4.2.1. The grammar's quoted strings match in
either case, as RFC 5234 §2.3 has every ABNF string do. A SID of no sub-authorities is taken, because the
well-known SIDs of 2.4.2.4 include `S-1-5`. A number in a form that the grammar's notes rule out is refused,
such as a leading zero or an authority below 2^32 in hexadecimal, so the strings of one SID differ only in
case, and SIDs are compared as `Sid` values.

The unit tests hold the settings of a loop, and
[`tests/event_loop.rs`](crates/truenas_rds_common/tests/event_loop.rs) runs `later` and `random` on a loop. It
needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure.
[`tests/sid.rs`](crates/truenas_rds_common/tests/sid.rs) follows [MS-DTYP] 2.4.2 section by section, and
decodes every SID that one changed byte of the longest leaves.

## `truenas_testkit`

A test-only crate, which is not published. `check!` runs a step of a live suite and prints `test
<package>::<target>::<step> ... ok`, or `FAILED` with the panic resumed, as libtest prints a test. `ignored!`
prints a step or a suite that cannot run, with the reason. The lines go to stderr past libtest's capture, so a
log shows them whether or not the test passes.

The crate also holds what more than one suite needs, so that no suite keeps a copy of its own.
- `skip!` skips a suite that cannot run, and fails it instead where its gate is `1`.
- Under the `event_loop` feature, `event_loop` makes the loops of `truenas_rds_common` for the tests of the
  clients and turns them until an answer comes. Where io_uring is unavailable it skips, and
  `TRUENAS_REQUIRE_IO_URING=1` turns the skip into a failure.
- `kdc` runs a realm of MIT Kerberos of a test's own. Its KDC and kadmind listen on free ports of 127.0.0.1,
  and each suite adds the principals that it needs.
- `samba` provisions and runs a Samba AD DC in network, mount and PID namespaces of its own, and runs the
  suite's child inside them. Each suite fills the domain with the accounts that it needs.
- Under the `live` feature, `live` holds the run names, GeneralizedTime, random passwords from OpenSSL and the
  client certificates of the live suites.
- `xorshift` makes a corpus from a seed, and `under_memcheck` says whether valgrind runs the process.

Nothing in the crate draws on the design of a GPL source, and it depends on no GPL crate. A helper that needs
`truenas_ldap` or `truenas_ds_cache` stays in its suite. The scrubbing allocators of `truenas_krb5` and
`truenas_ds_cache` stay in their suites as well, because each checks a different thing and an allocator needs
`unsafe`, which the crate forbids.

## Verification

Everything below must pass before a change lands. CI runs all of it.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
TRUENAS_KRB5_REQUIRE_KDC=1 TRUENAS_GSSAPI_REQUIRE_KDC=1 TRUENAS_LDAP_REQUIRE_KDC=1 \
    TRUENAS_REQUIRE_IO_URING=1 TRUENAS_LDAP_REQUIRE_KTLS=1 \
    TRUENAS_DS_REQUIRE_WINBINDD=1 TRUENAS_DS_REQUIRE_SSSD=1 \
    TRUENAS_DS_REQUIRE_SAMBA_AD=1 TRUENAS_DS_REQUIRE_AD=1 TRUENAS_DS_REQUIRE_AD_TRUST=1 \
    TRUENAS_AD_REQUIRE_SAMBA_AD=1 TRUENAS_AD_REQUIRE_AD=1 \
    TRUENAS_LDAP_REQUIRE_SLAPD=1 TRUENAS_IPA_REQUIRE_SERVER=1 \
    cargo test --workspace
# Each crate alone, so that no other crate's features unify in.
for crate in truenas_dns truenas_ldap truenas_ad truenas_ipa; do
    cargo clippy -p $crate --no-default-features --lib --tests -- -D warnings
done
cargo doc --workspace --no-deps          # must be warning-free
memcheck="valgrind --error-exitcode=99 \
    --leak-check=full --errors-for-leak-kinds=definite --quiet --fair-sched=yes \
    --suppressions=$PWD/valgrind.supp \
    --trace-children=yes \
    --trace-children-skip=*/krb5kdc,*/kadmind,*/kadmin.local,*/kdb5_util,*/kinit,*/slapd,*/slapadd,*/openssl,*/unshare,*/setpriv,*/net,*/pdbedit"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$memcheck" \
    TRUENAS_KRB5_REQUIRE_KDC=1 TRUENAS_GSSAPI_REQUIRE_KDC=1 TRUENAS_LDAP_REQUIRE_KDC=1 \
    TRUENAS_REQUIRE_IO_URING=1 TRUENAS_LDAP_REQUIRE_KTLS=1 \
    TRUENAS_DS_REQUIRE_WINBINDD=1 TRUENAS_DS_REQUIRE_SSSD=1 \
    TRUENAS_DS_REQUIRE_AD=1 TRUENAS_DS_REQUIRE_AD_TRUST=1 TRUENAS_AD_REQUIRE_AD=1 \
    TRUENAS_LDAP_REQUIRE_SLAPD=1 TRUENAS_IPA_REQUIRE_SERVER=1 \
    cargo test --workspace -- --skip samba_ad
```

[`valgrind.supp`](valgrind.supp) suppresses leaks *inside* a bound system
library on a path the binding cannot release — currently two. MIT
libgssapi_krb5 abandons the principal it builds while acquiring a credential
that then fails. OpenSSL allocates the error state of the thread that loads
its configuration on the process's first use, which is reported as lost on
some runs where that thread is a worker of a loop's pool, as it is when
`truenas_ds_cache`'s store hashes a name. Each entry is scoped to the
allocating library frame, so a leak in this workspace's own code cannot
match one. A leak in a bound library on a path the crate *can* release is
the crate's to fix, not to suppress.

Build needs `libkrb5-dev`, `liblmdb-dev`, `libssl-dev` and `pkg-config`, and reaches GitHub
for the git dependencies of `truenas_ds_cache` and `truenas_ldap` unless they are fetched already.
`truenas_ldap`'s client suite needs io_uring, and its TLS cases need the kernel's `tls` module loaded and
OpenSSL 3.2 or later. The kernel loads the module on demand only for a caller with `CAP_NET_ADMIN`. The
Kerberos KDC-backed suites
need the MIT KDC tools (`krb5-kdc`, `krb5-admin-server`, `krb5-user`), the
LDAP directory-backed suite needs `slapd`, `openssl`, those KDC tools and
`libsasl2-modules-gssapi-mit` for slapd's side of the GSSAPI binds, the
Samba AD suites need `samba-ad-dc`, `samba-ad-provision` and `iproute2`, and
the live IPA suite needs a FreeIPA server and `openssl`, and for its sssd part
an sssd with IPA's provider and `libsasl2-modules-gssapi-mit`, with which that
sssd binds; the memcheck run needs `valgrind`. The
re-executed KDC tools, `slapd`, `slapadd` and `openssl` are skipped under
memcheck: they are not under test and are not memcheck-clean, and the crates
under test drive them only as child processes. So are `net` and `pdbedit`,
and the `unshare` and `setpriv` that the directory suites start their
daemons under. The memcheck run leaves out the two Samba AD suites, which
run their clients under `unshare`, which memcheck does not follow. The
Active Directory suites make the same calls in a child that it follows.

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
