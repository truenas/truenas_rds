# `truenas_krb5`

Links the system MIT `libkrb5` (and `libk5crypto`, where `krb5_c_string_to_key_with_params` lives). Kerberos
state is host state — `krb5.conf`, key tables, credential caches — shared with every other consumer, and one
implementation must interpret it, so there is nothing to vendor.

The crate knows MIT Kerberos and nothing above it. What a principal is allowed to do, and which key table or
cache a deployment uses, are the consumer's.

## Handles and errors

- Every handle owns its `krb5_context`. libkrb5 binds a handle to the context that produced it and forbids
  concurrent use, so [`src/context.rs`](src/context.rs) gives each `Keytab` and `Ccache` a context of its own:
  the types are `Send` and not `Sync`, handles never mix across values, and there is no context type in the
  API. The cost is one configuration read per value, which is why `kinit_keytab` takes names and resolves the
  handles itself rather than accepting them.
- Error messages are captured, not deferred. `krb5_get_error_message` can carry detail about the specific
  failing call and only until the next call on the context, so [`Error`](src/error.rs) records the message the
  moment a non-zero code is seen and owns it thereafter.
- `ErrCode` is the krb5 com_err table — variant names verbatim from `krb5.h`, values pinned to the linked
  library — and the table has retired slots, so it is `from_raw` over a match, not a range.
- System `errno` values pass through raw, and this crate's own refusals (interior NUL, non-UTF-8 identity) are
  `EINVAL`.

## Principals

- Principals parse and unparse through the library, whose quoting rules are the wire contract; realm and
  components must be UTF-8, because they are identity.

## Key tables and keys

- Key tables go through the library in every direction.
- [`Keytab::from_bytes`](src/keytab.rs) backs a `FILE` table with an anonymous `memfd` reached through
  `/proc/self/fd`, and `as_bytes` serializes by writing entries into a fresh one and reading the file back, so
  the on-disk format is always libkrb5's own — key material from a database column never touches a filesystem
  path. The `FILE` writer stamps its own write time, so a serialize round trip preserves principals, keys,
  versions, and enctypes but not timestamps, which [`tests/krb5.rs`](tests/krb5.rs) states.
- Key bytes are scrubbed before release and redacted in `Debug`, and so is the copy of a password that a call
  makes for the library, on every path.
- A `memfd` table and the one that `as_bytes` writes are zeroed before their descriptors close, which the
  hermetic suite holds through a descriptor of its own.
- A `memfd` table's name names the descriptor that its `Keytab` holds, so it is valid only while the `Keytab`
  lives.
- A `MEMORY` table is refused, since the library frees an entry that a removal takes while an iteration stands
  on it.
- [`string_to_key`](src/keytab.rs) derives a key from a password with a salt and an iteration count that the
  caller gives.
- `KeySpec::Salted` adds such a key to a key table. Both serve a principal whose KDC does not salt its keys
  with the principal's name, such as an Active Directory computer account.
- `Keytab::rotate` writes a set of principals' keys at a key version for each enctype. It keeps their entries
  of the version before and removes the older ones. A principal matches by its realm and components, whatever
  name type it was written with, and an entry whose principal is not UTF-8 belongs to another principal.
- Every key is derived before any entry is removed, so a key that the library refuses leaves the table as it
  was.
- The hermetic suite holds a refused RC4 key to a table left as it was, and a rotation to an entry that is not
  UTF-8, which it keeps.
- libkrb5 refuses an iteration count below the enctype's default with `KRB5_ERR_BAD_S2K_PARAMS`. It refuses
  any count for an enctype that takes none.
- No published vector has a count above the default, so the suite holds such a count's key apart from the
  default's.

## Initial tickets

- `kinit_keytab_with` and `kinit_password_with` take [`InitOptions`](src/init.rs), which asks for a ticket
  lifetime in whole seconds.
- `InitOptions::forwardable` asks for a forwardable ticket-granting ticket, which a service needs for
  constrained delegation.
- `InitOptions::kdc` names the KDC to ask in place of the realm's. The call's context takes a configuration
  whose subsection for the realm names that KDC as its KDC and its primary KDC, and its host without the port
  as the password server and the admin server, which keep their own ports. The library asks a realm's primary
  KDC again after a refusal from another, so the primary is the KDC named too. A unit test holds that host to
  a name, a bracketed IPv6 address and a bare one.
- The subsection is marked final, so the host's files add no server to it, and it holds every other relation
  that the host's configuration gives the realm.
- Each value is quoted so that the library reads it back as the host's file gives it, and a relation that a
  line of the file cannot hold refuses the pin with `EINVAL`. Unit tests hold the copied relations, a
  subsection and the anchors of a proxy among them, to their values.
- The context reads the configuration from a memfd that it holds, so nothing is written to disk, and it reads
  the realm's KDC and primary KDC back from the library.
- A configuration that the library did not read, as in a process without `/proc`, refuses the pin with
  `ENOENT`, which a unit test holds.
- A locate plugin of the library answers before any configuration, and no setting turns one off, so a pin
  holds only where no such plugin answers for the realm.
- `tests/kdc.rs` gets a ticket from the KDC named. It is refused at a port where nothing listens, though the
  realm's own configuration names the KDC that answers.
- The client asks for an end time on its estimate of the KDC's clock. The KDC caps that time at the
  principal's and the realm's limits.
- A lifetime that the library cannot take is `EINVAL` before anything is resolved.
- [`tests/kdc.rs`](tests/kdc.rs) checks that a half-hour request ends half an hour after some moment of the
  call. It also checks that a two-day request ends at the realm's one-day limit, counted from the ticket's
  issue.
- `Ccache::principal` reads the client that a cache's credentials belong to.
- A call that fails destroys a `MEMORY` cache that held no principal before it, since the library keeps every
  memory cache that a name made until it is destroyed, and it keeps any other cache. The hermetic suite holds
  a thousand such failures to no growth of the heap.
- [`etype_info`](src/init.rs) asks the KDC for the enctype, the salt and the string-to-key parameters that it
  holds for a principal, from the etype-info of RFC 4120 §5.2.7.5 in its answer to a first request for an
  initial ticket. The KDC suite holds them to the default salt of a principal and to the salt of one whose key
  has none of the realm, and gets a ticket with a key made under the latter.
- `InitOptions::enterprise` takes the principal as an enterprise name of RFC 6806 §5, such as a user principal
  name whose suffix is not the realm. It is parsed with `KRB5_PRINCIPAL_PARSE_ENTERPRISE`, which makes the
  name one component whose realm follows a second `@` or is the default one, and the request asks the KDC to
  canonicalize it, so the cache that the call writes holds the name that the KDC answers with.
- Under `InitOptions::kdc` the pinned profile is the enterprise name's realm and not a realm named after its
  suffix.
- [`Ccache::s4u2self_enterprise`](src/ccache.rs) asks S4U2self for such a name, and the ticket names the user
  as asked, [MS-SFU] 3.2.5.1.2.
- `InitOptions::armor` armours the request with the ticket-granting ticket of a credential cache, RFC 6113
  §5.4.1.1. `Armor::Try` armours it where the cache records that its KDC offers FAST. `Armor::Demand` armours
  it whatever the cache records and fails where the KDC does not take FAST. Both settings apply to
  `etype_info`, and with the KDC to ask to [`change_password_with`](src/password.rs), whose ticket for
  `kadmin/changepw` they get.
- The hermetic suite holds an enterprise name to one component of name type 10 and to its unparsed form, and
  an enterprise name asked at a pinned KDC to its own realm. It holds `Demand` armour from a cache that is not
  there to a refusal before any KDC is asked, where `Try` goes on without armour.
- The KDC suite runs a second child under a configuration that sets `disable_encrypted_timestamp`, which
  leaves encrypted challenge, RFC 6113 §5.4.6, as the only preauthentication. There a password ticket without
  armour is refused, and one with either armour and a password change with armour are had. Under a KDC named
  in place of the realm's, the realm keeps that setting, so a ticket without armour is refused there too and
  one with armour is had.

## Renewal, PKINIT and the KDC proxy

- `InitOptions::renewable` asks for a renewable ticket-granting ticket, and [`Ccache::renew`](src/ccache.rs)
  renews it (`kinit -R`) and puts the renewed ticket in place of every ticket that the cache held, keeping its
  configuration entries. It builds the new contents in a memory cache and moves that over the cache whole with
  `krb5_cc_move`, so a renewal that fails leaves the cache as it was.
- [`kinit_certificate`](src/init.rs) gets a ticket with PKINIT, RFC 4556. It gives the identity and the
  anchors to the library as `X509_user_identity` and `X509_anchors`, with no password and no prompter.
- `InitOptions::kdc` may be the `https://` URL of a KDC proxy of [MS-KKDCP], which the library speaks through
  its TLS plugin. The pinned profile then names the URL as the realm's KDC, primary KDC and password server,
  and `InitOptions::proxy_ca` becomes its `http_anchors`.
- A URL, a path or a realm that the profile cannot hold is refused with `EINVAL`.

## Service tickets

- [`service_ticket_at`](src/ccache.rs) gets a ticket to a service with the ticket-granting ticket of a cache,
  RFC 4120 §3.3, from a KDC that the caller names, under the pin of `InitOptions::kdc` for the realm of the
  cache's principal. It stores the ticket in the cache, so a GSS-API initiator that later asks for the service
  with the cache finds the ticket there and asks no KDC.
- A ticket that the cache holds already is given back without asking the KDC.
- `tests/kdc.rs` runs a child whose configuration names a port where nothing listens as the realm's KDC. There
  an initial ticket that is not pinned is refused, and an initial ticket and a service ticket from the KDC
  named are had. The service ticket then comes back from the cache under a pin to the port where nothing
  listens.

## S4U2Self

- [`Ccache::s4u2self`](src/ccache.rs) asks the KDC for a ticket to the cache's own principal in a user's name.
- No password is involved, and a KDC decides the request as it would the user's own, so its refusal is the
  account's state as the KDC holds it.
- [`tests/kdc.rs`](tests/kdc.rs) reads each from the throwaway KDC: unknown, expired, barred from tickets, and
  locked out by a failed password, and a ticket all the same for a principal whose password has expired.
- The ticket is not stored, so the next call asks the KDC again.
- `krb5_get_credentials_for_user` is exported by the library and declared in no installed header, so its
  prototype in [`src/ffi.rs`](src/ffi.rs) is the one there that is not `krb5.h`'s.

## Changing passwords

- [`change_password`](src/password.rs) and `change_password_keytab` change a principal's own password through
  the KDC's password service, RFC 3244's change.
- The initial ticket for `kadmin/changepw` that RFC 3244 asks for comes from the old password or a key table,
  and is not stored. A host changes its own password this way.
- `change_password_at` and `change_password_keytab_at` take the KDC to ask, whose host is the password server
  too, so a change and the key version that the caller reads next come from one DC.
- `Ccache::set_password` is RFC 3244's set, with a ticket that the cache's ticket-granting ticket gets. The
  KDC decides who may set whose password.
- A refusal is `PasswordError::Refused` with the result code of RFC 3244 §2, which the `KRB5_KPASSWD_`
  constants name, and the library's reading of the reply, which for Active Directory includes its password
  policy.
- [`tests/kdc.rs`](tests/kdc.rs) runs `kadmind` as the realm's password service and takes the result codes
  from its source. Those are `KRB5_KPASSWD_SOFTERROR` for a password the policy refuses,
  `KRB5_KPASSWD_ACCESSDENIED` for a set the principal may not make, and `KRB5_KPASSWD_INITIAL_FLAG_NEEDED` for
  a set of one's own password without an initial ticket.
- MIT's `kdb5_util` makes `kadmin/changepw` refuse tickets got with a ticket-granting ticket, so the realm
  there allows them, as Active Directory does.

## Tests

- [`tests/krb5.rs`](tests/krb5.rs) is hermetic because each case re-executes with a generated `KRB5_CONFIG`.
  It reproduces the DES3 vector of RFC 3961 Appendix A.4 and the AES-SHA2 vectors of RFC 8009 Appendix A byte
  for byte.
- The AES-SHA1 vectors of RFC 3962 use iteration counts below the 4096 that libkrb5 accepts.
  [`tests/kdc.rs`](tests/kdc.rs) pins that derivation instead, because a key table this crate derives from a
  password must pass a real AS exchange against a throwaway KDC there. That suite skips without the MIT KDC
  tools. `TRUENAS_KRB5_REQUIRE_KDC=1` makes the skip a failure.
- The KDC suite renews a ticket and is refused a renewal of one that is not renewable.
- A child whose files are held to 512 bytes fails to write a renewal and leaves the cache's ticket in place,
  and an armour cache keeps its `fast_avail` entry through a renewal.
- The KDC suite issues a CA, the KDC's certificate for `krbtgt` with id-pkinit-KPKdc and the client's with
  id-pkinit-KPClientAuth, each naming its principal in the SAN of RFC 4556 §3.2.2, and gets a ticket with
  them.
- The KDC suite runs a KDC proxy over TLS that relays each KDC-PROXY-MESSAGE of [MS-KKDCP] 2.2.2 to the rig's
  KDC and gets a ticket through it. Under a CA that issued neither certificate, both are refused. Those two
  steps skip without the library's PKINIT and TLS plugins (`krb5-pkinit`, `krb5-k5tls`), and
  `TRUENAS_KRB5_REQUIRE_PLUGINS=1` makes the skip a failure.
