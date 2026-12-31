# `truenas_ldap`

LDAP's client protocol of RFC 4511 without I/O, with the SASL binds that Active Directory and FreeIPA take.
The crate forbids `unsafe` and links no C of its own. GSS-API is `truenas_gssapi`'s. The burn of a buffer that
held a secret and the io_uring client are `truenas_ros`'s, and kernel TLS is `truenas_ktls`'s, and it takes
both by git at pinned commits.

The crate knows LDAP and SASL and nothing above them. Which server, which identity, and what an attribute
means are the consumer's.

## Messages, filters, DNs and controls

- [`message`](src/message.rs) encodes and decodes every operation of §4 in both directions, in BER as §5.1
  restricts it ([`ber`](src/ber.rs)). An encoding is measured and then written once into a buffer of exactly
  its length, so a password goes into a bind request without a copy that a growing buffer leaves behind. A
  decoder borrows from its input. It takes a length in up to four bytes, since some servers write every
  constructed length in four, and it ignores the trailing components of a SEQUENCE that it does not know, as
  §4 requires.
- A Notice of Disconnection whose `responseName` follows the ExtendedResponse in the message, as [MS-ADTS]
  5.1.1.6 has Active Directory send it, is read with the name in the response, so it closes the session as RFC
  4511 §4.4.1 has a notice do.
- A continuation reference holds at least one URI, as §4.5.3 has it, except beside a Sync State Control, since
  RFC 4533 §3.3.2 and §3.4.2 send one with none for a reference that is unchanged or gone.
- `Lengths::Four` writes each constructed element's length in four bytes instead, as the LDAP ping of
  [MS-ADTS] 6.3.3 takes them.
- [`filter`](src/filter.rs) and [`dn`](src/dn.rs) read and write the string forms of RFC 4515 and RFC 4514 as
  their grammars give them, and escape a value from a caller's input.
- `Dn::parse_received` reads a DN that a server sent, in which a backslash may also stand before a character
  other than NUL that needs no escape, since RFC 4514 §3 lets a reader take other forms and Samba writes `?`
  as `\?`. The DN syntax of `syntax` reads its values that way, and `Dn::parse` holds a DN to the grammar.
- [`extended`](src/extended.rs) holds paged results (RFC 2696), StartTLS, "Who am I?" (RFC 4532) and Password
  Modify (RFC 3062), whose generated password is a `Secret` that burns itself.
- [`controls`](src/controls.rs) holds the requests of server-side sorting (RFC 2891), virtual list views
  (draft-ietf-ldapext-ldapv3-vlv-09), dereferencing (draft-masarati-ldap-deref-00) and content synchronization
  (RFC 4533), and the values that come back.
- A request that a server could not take is refused before the wire, such as a sort of no keys, a view whose
  counts are below 0 or whose offset is below 1, and a dereference that names an attribute twice or names no
  attributes to give, which a server refuses although the draft's grammar admits it.
- [`controls`](src/controls.rs) also holds the password policy control of draft-behera-ldap-password-policy-11
  §6. The request has no value, and `PasswordPolicy` reads the response's warning and error. The CHOICE of the
  warning is tagged `[0]` explicitly, as a CHOICE must be, and the rest implicitly, as RFC 4511's IMPLICIT
  TAGS make them, and an error that the draft does not name is kept as its number.
- The owned values that the client's operations take and return, `Query`, `Entry`, `Modification` and the
  others ([`owned`](src/owned.rs)), carry no I/O, so a crate that builds requests and reads replies has them
  without the `client` feature.
- [`syntax`](src/syntax.rs) decodes an attribute's values by the syntax of RFC 4517 §3.3 that a schema gives
  it, and `attribute_types!` declares a table of attributes with their syntaxes, which a schema of its own
  extends with syntaxes of its own.

## The root DSE and the subschema

- [`schema`](src/schema.rs) reads the root DSE of RFC 4512 §5.1 by the syntax of each of its attributes, and
  the descriptions of attribute types, object classes, matching rules and syntaxes of §4.1 that a subschema
  entry holds.
- A description is read as §4.1's ABNF writes it, with its fields in that order and its keywords without
  regard to case.
- The SYNTAX of an attribute type may also be in single quotes, or the word `OctetString` in place of the
  Octet String syntax, as [MS-ADTS] 3.1.1.3.1.1.1 has Active Directory write it. That grammar marks
  NO-USER-MODIFICATION and has no USAGE, so the rules that §4.1.2 sets between the fields are not held, except
  that an attribute type must have SUP or SYNTAX.
- 389 Directory Server, which FreeIPA runs, names the OID of many of its descriptions with a short name such
  as `nsHost-oid`, writes an empty DESC, and writes a backslash in a DESC that begins no escape. So an OID may
  be a short name, by which a lookup finds it, a quoted string may be empty, and a backslash before anything
  but `27` or `5C` stands for itself.
- The suites parse the whole subschemas of slapd, Samba, Windows and FreeIPA.
- `Subschema::inherited` takes the SYNTAX, EQUALITY, ORDERING and SUBSTR that an attribute type leaves out
  from the nearest supertype that has them. A supertype that the subschema does not hold is an error, and so
  is a chain that comes back to itself.
- A short name that two attribute types share names neither, as §1.4 has an ambiguous name treated.

## LDIF

- [`ldif`](src/ldif.rs) reads and writes the entries and the changes of RFC 2849, with `ldap-oid` as erratum
  4377 corrects it. A reader takes a file without its version line, a last line without its separator and a
  plain value with bytes past ASCII, which notes 1 and 7 leave to it.
- A writer puts a value or a DN in base64 where note 4 requires it or where it ends with a space, and folds
  its lines at 76 columns. It refuses an entry whose first attribute is `changetype` or `control`, which a
  reader would take for the start of a change record.
- A value that a URL names is read only through a resolver that the caller gives, and a reader without one
  refuses it.

## A session, and SASL

- [`Connection`](src/conn.rs) is one session. A request queues bytes and returns its message ID, and a frame
  received becomes events.
- Nothing is sent during a bind or StartTLS (RFC 4511 §4.2.1, RFC 4513 §3.1.1), a bind waits for nothing in
  flight, and an empty simple-bind password is refused, since a server may take it as an anonymous bind.
- A frame that does not decode, a response to nothing and a failed SASL step close the session.
- An abandoned operation's message ID is kept, so that what the server still sends for it is dropped, until
  its final response comes or a later bind is answered, since a server ends every operation before it answers
  a bind (RFC 4511 §4.2.1). An abandoned search ends with no response (§4.11), so a session keeps the IDs of
  the last `ABANDONED_KEPT` operations abandoned and no more.
- [`sasl`](src/sasl.rs) runs EXTERNAL, GSSAPI and GSS-SPNEGO. GSSAPI negotiates its layer after the context as
  RFC 4752 §3 has it.
- GSS-SPNEGO negotiates nothing after the context. [MS-ADTS] 5.1.2.1 says only that a layer processes data
  into buffers as RFC 2222 has it, so the layer is the protection that the context asked for, which the server
  reads from the context. The context claims that protection and no more, through
  `claim_only_requested_protection`, and a context that reports more or less is refused.
- The client offers Kerberos alone.
- Over TLS no layer is asked for, since [MS-ADTS] refuses one there, and a bind of either mechanism carries
  the TLS channel bindings, which RFC 4752 §3.1 leaves null for GSSAPI and which a directory may require of a
  bind over TLS.
- A layer's buffers are a four-byte length and a token. The client sends none larger than the server takes, 64
  KiB under GSS-SPNEGO, which negotiates no size, and takes up to 16 MiB.
- No bind follows a layer.
- Every plaintext the layer wraps or unwraps is burned once it is used, and so are the bytes a session drops
  unsent.

## The client on a loop

- The `client` feature, on by default, runs sessions on a loop of the io_uring client of `truenas_ros`
  ([`client`](src/client/mod.rs)).
- `Loop` is that client's callback loop, which the crate re-exports from `truenas_rds_common`. Each of its
  connections brings its own framer, so a loop carries connections of more than one protocol.
- A connection's frames are messages delimited by their BER headers until a SASL layer is in, and buffers
  after it.
- A message of up to `MESSAGE_MAX`, 256 MiB, is taken with or without a layer, so a group whose members a
  server gives in one entry is taken whole, and a header past it ends the connection before its body is held.
- The client pairs no reply with a request, since LDAP pairs them by message ID, and it burns its buffers.
- A request goes to the loop in parts of 64 KiB at most, and a part that the loop's send backlog has no room
  for waits until it has, so a request larger than the backlog goes out whole and no operation fails for want
  of room.
- An unbind waits for what is before it, and the timeouts of the operations bound the wait.
- A connect takes its resolver from the caller, a `truenas_dns` resolver on the same loop, so that a test or a
  domain can give its own. An address stands for itself. A host's name is looked up through that resolver, and
  its addresses are tried in the order that it gives them, each where the last could not be reached. A name
  that it gives no address ends the connect with `Error::Resolve`.
- A server that was reached and failed the TLS handshake ends the connect with that error.
- TLS runs through the caller's `truenas_ktls` `Connector` on the loop's pool, for `ldaps://` and after
  StartTLS, through the one handshake hook that `truenas_rds_common` keeps for every client of a loop.
- The `tls-server-end-point` binding that the handshake reports is what a GSS-API bind over TLS carries.
- A connect dials through `dial` of `truenas_rds_common`, whose hook registers the connect's handshake.
- A connect that finds the loop's connections all in use waits for a place behind the dials of the loop that
  came before it, and so does one that finds other dials waiting.
- The connection's timeout bounds that wait from the first time that the connect found no place. A
  `set_timeout` during the wait changes the bound. While it waits, the loop's evictor is asked for a place
  through `make_room` of `truenas_rds_common`.
- A loop that a pool has taken a request on has `pool::evict` as its evictor, which unbinds the connection
  that has been idle longest in any pool of the loop, whenever no connection that an eviction let go is still
  closing.
- Every client of the workspace asks the same evictor while it waits for a place, so the loop's `pool_size` is
  the ceiling over every directory and every client, and idle pooled connections cannot starve another
  directory or another client.
- An idle connection that is no longer open leaves its pool on the way, since it frees no place once it has
  closed.
- [`Ldap`](src/client/ldap.rs) is a handle to one connection whose state its loop keeps, and whose operations
  take and return owned values.
- Each operation takes a callback, which the loop runs on its thread with the loop once the operation ends, so
  the callback can start the next one.
- No callback runs before the call that started its operation returns, so a failure found at once comes
  through the loop as well.
- Operations on one connection overlap.
- A connect returns the handle at once, so the connection can be closed or unbound before it is up, which
  fails the connect at once, though a dial that the loop has begun keeps its place on the loop until it ends.
- An unbind during a bind or StartTLS closes the connection without its request, since RFC 4511 §4.2.1 and
  §4.14.1 let no request go out then.
- An operation started before the connection is up fails.
- An operation that does not end within the connection's timeout, thirty seconds unless set, ends the
  connection, since a server that does not answer in time is taken as lost. A failure of the transport, a
  response that does not decode, a notice of disconnection and an unbind end it too. Every operation still
  waiting then fails, the first with the error that ended the connection and the rest with a copy of it, and
  so does every later one.
- An error in a result leaves the connection as it was.
- A callback that panics goes on to the loop's host, after the other callbacks that the same frame or the same
  close answers have run, since no later event would answer them.
- The caller's `Connector` decides what a TLS handshake checks and presents, and `Connector` is re-exported
  for that.
- The binds are as no one, simple, EXTERNAL, GSSAPI and GSS-SPNEGO.
- A simple bind refuses an empty DN and an empty password, since a server may take either as a bind as no one
  and answer success.
- A GSS-API bind is to the `ldap` service of the URL's host, as the principal of the credential cache it names
  or of the default one. Its first step, which may ask the KDC for a ticket, runs on the loop's pool, and the
  later steps are local and run on the loop's thread.
- `bind_gssapi` asks for a layer that seals without TLS and for none over it, where it carries the TLS channel
  binding.
- `bind_simple_with` sends request controls with a simple bind and answers with the bind's whole response and
  its controls, whatever the result, since the password policy answers a refused bind with a control that says
  why, and `Error::Server` carries no controls.

## Pools

- [`Pool`](src/client/pool.rs) lends the connections to one directory, which the caller's function opens and
  binds, ten at most unless it is made with another size.
- A request takes the idle connection given back last, or a new one while the pool is under its size, or else
  the next one given back after the requests before it, and it waits thirty seconds at most.
- A connection idle for 300 seconds, well under the 900 of Active Directory's MaxConnIdleTime, is unbound.
- A connection given back that is no longer open is closed, and one on which a bind began after the pool's
  function opened it is unbound, so the next lessee has the identity that the function bound.
- A lease dropped without a release has its connection closed at the loop's next turn.
- A pool whose last handle is dropped closes at the loop's next turn, as `Pool::close` closes one, so its idle
  connections are unbound, its waiting requests fail and a connection lent from it goes when it comes back.
- The pool knows nothing of domains, so a caller keeps one for each.

## Searches

- [`search`](src/client/ldap.rs) gives every entry or the server's error, so a search past the size limit is
  one, and [`pages`](src/client/walk.rs) is the answer to it. A search gives its continuation references too,
  RFC 4511 §4.5.3, with the URIs of each, and follows none of them, so a consumer knows when what it read is
  not whole.
- `pages` runs a callback with what each page found, its entries and its references, in turn and the rest of
  the walk, a `Next`, and sends RFC 2696's control as critical, so a server without it refuses rather than
  answering unpaged.
- A search whose size limit is no more than a page may still be answered unpaged, since RFC 2696 §3 has a
  server ignore the control then, and that answer is the walk's one page.
- The walk asks for no further page until the callback hands the `Next` back through `more` or `stop`, which
  it may do in a later pass of the loop once it has dealt with the page, so a walk holds one page at a time
  and its consumer sets the pace. Neither the callback nor the walk's `done` runs inside `more` or `stop`, so
  a consumer may hold a borrow across either call.
- `stop` asks for a page of no entries, which releases the server's place, where the page was not the last.
- A page of no entries that hands back the cookie it was asked with ends the walk with an error, since the
  walk would not move on, and a last page that holds neither entries nor references is given to no callback.
- [`search_each`](src/client/ldap.rs) gives each entry, continuation reference and intermediate response of a
  search as it arrives, with its controls, and then the controls of the search's done, so a search holds one
  response at a time. No timeout of the connection applies to it, since a persistent search runs until the
  server ends it.
- `Stream::abandon` sends the AbandonRequest of RFC 4511 §4.11, ends the search with an error and drops what
  the server still sends for it.
- `root_dse` and `subschema` read the root DSE and a subschema entry with the searches that RFC 4512 §5.1 and
  §4.4 give, and a server that gives no entry gives an empty one.
- An attribute of the subschema that the server gives in parts, as [MS-ADTS] 3.1.1.3.1.3.3 has Active
  Directory give one of more than `MaxValRange` values, is read whole as `rest_of_values` reads it.
- [`values`](src/client/walk.rs) reads every value of one attribute of one entry, where the server gives them
  in parts as [MS-ADTS] 3.1.1.3.1.3.3 has it.
- Active Directory gives at most `MaxValRange` values of an attribute at a time. Asked without a range, it
  gives the attribute with no values beside a part named `attribute;range=low-high`, and the last part has `*`
  for `high`.
- The attribute is asked for without a range first, so a server that does not give ranges, such as slapd,
  gives it whole. The rest is asked for from the value after each part.
- A part that does not follow the last, a server that stops giving parts, an entry that a later part's search
  does not find and a part whose values do not fill its range are `Error::Malformed`, so a read never returns
  values with a gap.
- `values_in_steps` asks for parts of a size the caller chooses, from the first value.
- `Entry::range` says that a search gave only a part, and `rest_of_values` reads the rest from the value after
  that part, so a walk that asked for the attribute does not ask for its first part again. Its searches carry
  the controls that the caller gives, which are those of the search that gave the part, so a part that a
  control such as the extended DN of [MS-ADTS] 3.1.1.3.4.1.5 shapes comes back in the same form as the first.
- The parts are read by [`range`](src/client/range.rs) without I/O, and each is one search.
- `modify_dn` renames or moves an entry, RFC 4511 §4.9.

## Tests

### Without a directory

- [`tests/message.rs`](tests/message.rs) holds every operation to bytes written out by hand from the ASN.1
  module, and the examples of RFC 4532 byte for byte.
- [`tests/filter.rs`](tests/filter.rs) and [`tests/dn.rs`](tests/dn.rs) hold the examples and the grammars of
  RFC 4515 and RFC 4514, and [`tests/extended.rs`](tests/extended.rs) the values of the controls and
  operations.
- [`tests/controls.rs`](tests/controls.rs) holds each control of `controls` to bytes written out by hand from
  its ASN.1, [`tests/schema.rs`](tests/schema.rs) the descriptions to the definitions that RFC 4512, RFC 4517,
  RFC 4519 and [MS-ADA3] write in that form, and [`tests/ldif.rs`](tests/ldif.rs) LDIF to every example of
  RFC 2849. Example 3 is as erratum 2258 corrects it. Example 4 wraps a comment over two lines, which the
  suite folds, and Examples 5 and 6 each print an empty line inside a record, which the suite leaves out.
- [`tests/syntax.rs`](tests/syntax.rs) holds each syntax to its grammar.
- [`tests/connection.rs`](tests/connection.rs) runs the session against a scripted GSS-API context whose
  tokens are written out by hand, and [`tests/robustness.rs`](tests/robustness.rs) runs every decoder over a
  hostile corpus, and writes and reads back as itself every record of LDIF that reads.
- [`tests/gss.rs`](tests/gss.rs) binds with GSSAPI and GSS-SPNEGO against a throwaway KDC and an acceptor that
  the test runs as RFC 4752 §3.2 has a server run it, then carries a request and its response through the
  layer each way. The acceptor reports the protection that a GSS-SPNEGO bind asked for and no more, and a bind
  of either mechanism completes with `CHANNEL_BOUND` under the acceptor's channel bindings and is refused
  under others. It needs the MIT KDC tools, and `TRUENAS_LDAP_REQUIRE_KDC=1` turns its skip into a failure.
- [`tests/client.rs`](tests/client.rs) runs the client on a loop against scripted servers over TCP, a Unix
  socket, a SASL layer, TLS and StartTLS, and reads every request byte for byte. It checks that no callback
  runs before the call that started its operation returns, that a walk's `done` runs after the `more` or
  `stop` that ends the walk has returned, that a walk asks for no page before the last is handed back, and
  that a message of 17 MiB is taken and one past `MESSAGE_MAX` refused at its header. Memcheck does not see
  what the kernel writes through io_uring into the buffer of a frame of 64 KiB or more, so the 17 MiB case
  returns at once under it. It needs io_uring, and its TLS cases need kernel TLS. `TRUENAS_REQUIRE_IO_URING=1`
  and `TRUENAS_LDAP_REQUIRE_KTLS=1` turn those skips into failures.
- [`tests/pool.rs`](tests/pool.rs) runs pools and connects on loops of few connections against servers on
  loopback ports that count the connections they accept and see close. A loop that a pool has taken a request
  on makes room for another crate's client through `make_room` as it does for a connect. A connect's wait for
  a place ends at the connection's timeout, whether that was set before the connect dialed or while it waits,
  and a connect closed while it waits makes no connection once a place comes free.

### Against slapd

- [`tests/slapd.rs`](tests/slapd.rs) loads a small directory into a throwaway `slapd` and drives the client in
  a re-executed child against it, its connections on one loop, over TCP, TLS, StartTLS and a Unix socket, with
  a certificate that `openssl` makes and, for the GSSAPI binds, a key in a throwaway Kerberos realm.
- The suite adds, modifies and deletes entries, and sends RFC 4532's and RFC 3062's extended operations with
  values written out by hand. It binds EXTERNAL as the peer of the Unix socket and with a client certificate,
  which the server asks for with `TLSVerifyClient try` so the cases that send none are as they were.
- slapd logs each result, which shows a stopped walk's page of no entries reaching it.
- The GSSAPI bind seals without TLS and sets up no layer over it.
- The throwaway realm's `krb5.conf` turns `qualify_shortname` off, or the Kerberos library appends the host's
  DNS search domain to `localhost` and asks for a service the realm does not have.
- The suite skips without `slapd` or io_uring, and runs what it can without `openssl`, kernel TLS, the KDC
  tools or slapd's GSSAPI mechanism. `TRUENAS_LDAP_REQUIRE_SLAPD=1` makes any of that a failure, and
  `TRUENAS_LDAP_SLAPD_ROOT` takes `slapd` from another root file system.
- The server loads the `syncprov`, `deref` and `sssvlv` overlays.
- The suite sorts, reads a window of a virtual list view, dereferences a group's members, and synchronizes
  refresh-only and then refresh-and-persist. While it persists, an entry changes and a referral object joins
  the content and leaves it, each reported as RFC 4533 §3.4.2 has it, and the suite then abandons the search.
  It reads the root DSE and parses slapd's whole subschema.
- A second database holds users under the `ppolicy` overlay, one in each state of the draft's §8.1, and the
  suite binds as each with the request control and holds the result and the response control to the draft's
  section for that state. A bind without the control gets none back.
- The overlay's schema makes slapd's subschema one message of more than 64 KiB, so the step that reads it
  skips under memcheck, as the FreeIPA suite's does.
