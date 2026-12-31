# `truenas_dns`

DNS queries of RFC 1035 and the SRV records of RFC 2782, which the domain controller locator of `truenas_ad`
starts from, and the addresses of a host. The crate links no C of its own and forbids `unsafe`. A lookup's
logic is without I/O, and a driver runs it on the io_uring loop through callbacks. No lookup blocks a thread,
so the crate has no blocking resolver and does not call the C library's.

The crate knows DNS lookups and signed updates and nothing above them. Which names to ask or to change, and
what a service's hosts are for, belong to the consumer.

## Messages and names

- [`message`](src/message.rs) encodes a query and decodes a reply without I/O.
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
- [`name`](src/name.rs) says whether a label or a name is plain, which is labels of 1 to 63 letters, digits,
  hyphens and underscores in a name of at most 253 characters. A plain name goes into a query, an SRV name or
  a URI with nothing to escape. `truenas_ad` holds the names of a ping's reply to the rule, and
  `truenas_ds_cache` the name of a server before it goes into an LDAP URI.

## One lookup

- [`Walk`](src/walk.rs) is one name's walk over the nameservers, without I/O.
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
  allows, unless the query sets the DO bit, whose records need it. A second FORMERR fails it, unless it comes
  over UDP while a sending with the record has had no FORMERR, since it may answer that sending.
- `Config::attempts` caps the rounds, after which the walk waits for its deadline.
- A nameserver named twice is asked once.
- A walk that fails reports each nameserver's failure in [`ServerError`](src/error.rs).
- [`Resolution`](src/resolution.rs) is one lookup over the names that it asks in turn, without I/O. A name
  that does not exist gives way to the next. The first that exists ends the lookup with an
  [`Answer`](src/answer.rs), or with `Error::NoAnswer` where it has no records of the type, and a walk that
  fails ends the lookup with its failure.
- An answer follows the reply's aliases from the name asked, RFC 1034 §3.6.2. It takes the records at the end
  of the chain, keeps the lowest TTL on the way, and refuses a chain of 16 aliases and an answer to a name
  that the reply says does not exist.

## The resolver on a loop

- [`client::Resolver`](src/client.rs), under the default `client` feature, runs a lookup on a loop of
  `truenas_ros`'s io_uring client through callbacks.
- `client::Loop` is the loop of `truenas_rds_common`, which `truenas_ldap` re-exports too, so one loop carries
  both.
- No callback runs before the call that started it returns.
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
- `srv` gives the targets of `Answer::targets`, and none for a name that does not exist or has no SRV records.
- With a cache, `resolve_name` reads each name of the search list from it before it asks DNS for that name, so
  a name later in the list is read only once those before it are known not to exist. The hosts file comes
  first. What DNS answers is kept, and a lookup where one family failed is not.

## DNSSEC

- [`dnssec`](src/dnssec.rs) holds what a lookup asks of DNSSEC and the terms that a validator works in.
- Validation is not implemented, and `dnssec::validate` fails with `Error::Unsupported`.
- `Dnssec::dnssec_ok` sets the DO bit of RFC 3225, so that a reply carries the records that DNSSEC adds. An
  answer keeps them in its reply as bytes.
- `Dnssec::trust_ad` sets the AD bit of RFC 6840 §5.7, and an answer is `authenticated` only where it is set
  and the reply's AD bit is too, since a stub may rely on a nameserver's validation only over a trusted
  channel, RFC 4035 §4.9.3. `options trust-ad` of `resolv.conf` sets it for the loop's resolver.
- `Dnssec::checking_disabled` sets the CD bit of RFC 4035 §3.2.2, for a lookup that validates for itself.

## The hosts file and `resolv.conf`

- [`Hosts`](src/hosts.rs) reads a hosts file as hosts(5) lays it out. A `#` begins a comment wherever it
  stands. A name matches whatever its case, with or without a trailing dot, and a name on several lines has
  the address of each in the file's order.
- [`ResolvConf`](src/conf.rs) reads the `nameserver`, `search`, `domain` and `options` lines of `resolv.conf`
  as resolv.conf(5) describes them. A nameserver's IPv6 address may carry its zone after a `%`, RFC 4007 §11,
  as the index or the name of one of the host's interfaces, and the nameserver is asked within that zone.
- The last `search` or `domain` line wins, a domain of `.` adds nothing, and without either line the search
  list is the domain of the host's own name.
- `ndots` is held to 15.
- `options rotate`, `timeout:n` and `attempts:n` are read as well. The timeout is held to 30 seconds and sets
  the stagger, and the attempts are held to 1 to 5 and cap the rounds.
- A resolver made from the file waits until each nameserver has had its rounds, two where `attempts` is not
  set, and ten seconds at least.
- Under `rotate` the queries of a loop start at each nameserver in turn.

## The cache of lookups

- [`cache::Cache`](src/cache.rs), under the `cache` feature, is an LMDB environment of `truenas_mdb` that the
  processes of a host share.
- `Cache::system` opens `/var/lib/truenas_resolve`, whose entries outlast a reboot until they expire, and
  `Cache::open` takes another directory. LMDB trusts the pages that it maps, so the directory must be one that
  only the processes which share the cache can modify.
- The environment holds tables of entries that expire, and other crates keep tables of their own beside the
  hosts' through `Cache::table`.
- An entry is a version byte, the second it was stored and the second it expires, eight bytes each, big-endian
  and from the Unix epoch, then its payload. It counts from the second it was stored until the second it
  expires, so a clock that is set back cannot stretch it. A host's entry holds its canonical name and its
  addresses. It is kept for 660 seconds or the lowest TTL of its answers, whichever is shorter, and an answer
  whose TTL is zero, or that did not come from DNS, is not kept.
- A store is a commit that waits for the disk, so the resolver runs it on the loop's pool, and a lookup
  answers once its store is done, so that the cache holds what a lookup found by the time it answers.
- A store that finds the environment full removes what has expired and tries once more.

## Dynamic updates

- [`update`](src/update.rs) is the dynamic update of RFC 2136, signed with the TSIG of RFC 8945 under a key
  that TKEY of RFC 2930 sets up through GSS-API as RFC 3645 has it, without I/O.
- `message` builds an update. It holds a zone section of the zone's SOA, the prerequisites of §2.4.1 and
  §2.4.3 to §2.4.5, which carry no data, and the changes of §2.5.1 to §2.5.4. No name is compressed.
- The message codec reads PTR and SOA records too, so a zone's primary is the MNAME of its SOA, as RFC 2136 §1
  names it.
- `tkey_query` carries a GSS-API token in a TKEY record of the additional section, RFC 3645 §3.1.2, and
  `Tkey::decode` reads the token that comes back.
- `mac_input` is what a MAC covers, RFC 8945 §4.3. That is a response's request MAC with its size, the message
  as it was signed and the TSIG variables, with names lower-cased and uncompressed. `signed` appends the TSIG
  record.
- `answer` reads an answer's header and its TSIG record without decoding the data of the other records, so an
  answer that copies an update's sections, as RFC 2136 §3.8 allows, is read whole. A TSIG record that is not
  the last record is refused, RFC 8945 §5.2.
- The algorithm is `gss-tsig` alone. The older `gss.microsoft.com` leaves the request MAC's size out of a
  response's MAC, and it is not offered.

### Sending an update

- [`updater::update`](src/updater.rs), under the `update` feature, runs a signed update on the loop over one
  TCP connection to the server.
- The context is for the principal `DNS/<server>`, which `truenas_gssapi`'s `Name::service` gives without DNS
  canonicalizing the server's name.
- The context is under Kerberos, with mutual authentication, integrity and replay detection. Its steps run on
  the loop's pool because a step may ask the KDC.
- Each token goes to the server in a TKEY query under a key name of 32 random hexadecimal digits.
- The last TKEY answer must be signed where the client finished its side first, RFC 3645 §3.1.3.1, and it is
  verified wherever it is signed.
- The update is signed with the context's MIC. Its answer must carry a TSIG under the same key and algorithm,
  whose MIC verifies over the request's MAC and whose time lies within its fudge of the clock, RFC 8945 §5.4.
- A refusal is `Error::Rejected` with the response code, or `Error::Refused` with the TSIG or TKEY error. An
  answer that does not verify is `Error::Unverified`.
- The update connects through `dial` of `truenas_rds_common`, so a connect that finds every connection of the
  loop in use waits for one within the update's time, behind the dials of the loop that came before it.
- A message longer than the two bytes of its length can count, RFC 1035 §4.2.2, is refused before it is sent.

## Tests

- [`tests/message.rs`](tests/message.rs) holds a query and a reply with compression pointers to bytes written
  out by hand, the DNSSEC bits of a query, the header bits of a reply and the mailbox of RFC 1035 §8's example
  in an answer and in a negative answer, and runs the decoder over a hostile corpus.
- [`tests/walk.rs`](tests/walk.rs) drives the walk with replies made from its own query, at times that each
  case sets.
- [`tests/resolution.rs`](tests/resolution.rs) runs lookups over replies written by hand.
- [`tests/hosts.rs`](tests/hosts.rs) reads hosts files written by hand.
- [`tests/conf.rs`](tests/conf.rs) reads `resolv.conf` text written by hand.
- [`tests/cache.rs`](tests/cache.rs) holds an entry's layout and a host's to bytes written out by hand, and
  each lifetime to its second.
- [`tests/client.rs`](tests/client.rs) runs the loop's resolver against scripted nameservers on 127.0.0.1 and
  ::1, and under the `cache` feature with a cache. It needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns
  its skip into a failure.
- [`tests/update.rs`](tests/update.rs) holds each message and record of an update to bytes written out from
  RFC 2136, RFC 2930 and RFC 8945, and reads every cut and every changed byte of a signed answer.
- The `dns_update` step of `truenas_ds_client`'s Active Directory suite runs an update against the DC's DNS,
  in CI's Samba domain and in the Windows lab. An unsigned update must be refused. Then a signed update adds
  an A record and an AAAA record for a name of the run's own, which the DC must answer for each type, and
  deletes the name, which it must then deny for both.
