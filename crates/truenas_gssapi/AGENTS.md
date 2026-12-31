# `truenas_gssapi`

Links the system `libgssapi_krb5`. A GSSAPI exchange is only meaningful against the host's Kerberos state and
the mechanisms the mechglue carries, so there is nothing to vendor.

The crate has both sides of the exchange.

The crate knows GSSAPI and nothing above it. The HTTP `Negotiate` framing, the SASL exchange, the account
lookup, and what a mapped identity is allowed to do belong to the consumer.

## Accepting

- [`AcceptorCred`](src/cred.rs) acquires from a key table through the `gssapi_ext.h` credential store
  (`gss_acquire_cred_from` with a `keytab` element) for every mechanism the glue offers, so one credential
  serves a `Negotiate` endpoint whichever way a peer arrives.
- [`Acceptor`](src/accept.rs) is the accept-side context as a step loop: feed the initiator's token, send back
  any token the step yields, stop when it completes — Kerberos in one step, SPNEGO across an extra leg, the
  same loop either way.
- A step completes on `GSS_S_COMPLETE` alone and goes on on `GSS_S_CONTINUE_NEEDED` alone, and any other
  status fails it, as the mechglue takes it.
- A step of either side once its context is established is refused as `DEFECTIVE_TOKEN` before the library
  sees it, because the mechanism would fail it and leave a context that it has deleted.
- An initiator's empty token is passed to the library as no token only on the first step, and after it is
  refused the same way, because the SPNEGO mechanism reads the absent token of a later step.
- `Error::token` gives the token that a failed step of an acceptor owes the initiator. A Kerberos acceptor
  writes the KRB-ERROR of RFC 4121 §4.1 for an initiator that asked for mutual authentication, and it carries
  the server's time for an initiator whose clock is skewed. The negotiate suite gives an acceptor a key table
  of its principal's earlier key and holds the refusal's token to that KRB-ERROR, and the refusal of a token
  that is not GSS-API owes nothing.
- [`OwningAcceptor`](src/accept.rs) runs the same loop over a credential of its own, so it is `Send`, moves to
  the thread that accepts, and can be kept for a second leg.

## Initiating

- [`InitiatorCred`](src/cred.rs) acquires the tickets of the default credential cache, or of one the store's
  `ccache` element names, and `set_negotiable` limits what SPNEGO offers under it.
  `claim_only_requested_protection` sets the library's `GSS_KRB5_CRED_NO_CI_FLAGS_X` on it, so that a Kerberos
  initial token claims confidentiality and integrity only where the initiator asks for them, because the
  library otherwise claims both and the acceptor reports what the token claims.
- [`Initiator`](src/initiate.rs) is the initiating side as the same step loop, from an empty first token,
  toward a service that [`Name::service`](src/name.rs) names as the principal `ldap/host@realm`. The host
  keeps the form it was given, in lower case, and is never canonicalized through DNS, [MS-KILE] 3.1.5.11, and
  the realm is the one that `domain_realm` maps the host to, or the referral realm.
- A host of one label is first qualified as the library qualifies a host-based name that it does not
  canonicalize, with krb5.conf's `qualify_shortname` or else the resolver's first search domain, and an empty
  `qualify_shortname` leaves it as it is.
- An initiator asks by default for mutual authentication, replay and sequence detection, confidentiality and
  integrity, which a SASL security layer needs.
- An initiator can bind the context to a channel: bindings of application data alone, as RFC 5056 binds a
  context to TLS, which an acceptor holds an initiator to with `set_channel_bindings`.
- The mechanism completes a context whose initiator sent no bindings and reports it without `CHANNEL_BOUND`,
  so an acceptor that set bindings refuses a context without that flag as `BAD_BINDINGS` and leaves it
  unestablished.
- [`InitiatorCred::impersonate`](src/cred.rs) gives a credential that acts as another user through this one.
  It uses S4U2self and S4U2proxy of [MS-SFU] through `gss_acquire_cred_impersonate_name`, and the library
  makes both exchanges as the credential is used. The KDC decides whether the credential's principal may
  delegate.
- The KDC suite holds a service that acts as the user towards itself to a ticket that names the user and whose
  PAC verifies, which needs S4U2self alone.
- The Active Directory suite holds the delegation to another service, against Samba in CI and the Windows lab.

## An established context

- [`Context`](src/context.rs) is the established context taken out of either side once it completes. It owns
  itself, so it outlives the credential, and it binds `gss_get_mic`, `gss_verify_mic`, `gss_wrap`,
  `gss_unwrap`, `gss_wrap_size_limit` and `gss_context_time`, each under the mechanism's default quality of
  protection.
- The per message calls take `&mut self`, since the library advances the context's own sequence state in each,
  and the type is `Send` and not `Sync`, so one thread serves a context at a time.
- The lifetime a context reports is the one the initiator's ticket bounds.
- Where the context detects replay or keeps sequence, a token the detection flags as a duplicate, too old, out
  of order or after a gap is an error: over a stream each means a token was replayed, dropped or reordered.
- `Error::supplementary` says which, and no message of such a token is given, in place or copied.
- The library opens a sealed token in place before it checks its sequence or, for some enctypes, its checksum,
  so `unwrap_in_place` burns every token that it refuses.
- Every buffer the library allocates is burned before it is released, with volatile stores and a fence the
  optimizer cannot drop, since an unwrapped message and an integrity-only token hold a message in the clear.
  What the calls give back is the caller's to burn, and the in place calls let a caller keep a message in
  memory of its own choosing.
- The calls that give a buffer back copy once. `unwrap` also copies the token, because the library rewrites
  the token that it opens and the caller's token is borrowed shared, and it burns the copy. Beside them,
  `get_mic_into` appends a checksum to a buffer of the caller's, `get_mic_within` appends the checksum of
  bytes already in that buffer, `wrap_lengths` and `wrap_in_place` seal a message where it stands with the
  header, padding and trailer written around it, and `unwrap_in_place` opens a token inside itself and says
  where the message lies, through the library's IOV calls, so a consumer that protects large messages copies
  nothing.
- The tokens made in place are the tokens `gss_wrap` makes, and the live suite holds them to the initiator's
  plain calls in both directions.

## Names

- Identity comes from the mechanism, never a claim. The authenticated name is whatever the ticket proves;
  [`Name::localname`](src/name.rs) maps it to a Unix account through the mechanism's own rules
  (`gss_localname`, which for Kerberos honours `auth_to_local`), and an unmappable name is an error, not a
  guess, as is a mapped name that is not UTF-8.
- `Name` also imports, displays, canonicalizes, exports (RFC 2743 §3.2), and compares — comparison and mapping
  are the library's, so name equivalence is never reimplemented here. An import takes bytes, so an exported
  name, which is not text, imports again.

## The PAC of a ticket

- [`Name::attribute`](src/name.rs) gives an attribute of a name, RFC 6680 §7.5, with whether the mechanism
  authenticated each value.
- `source_pac` on either acceptor and on a context gives the whole PAC of a Kerberos initiator's ticket, MIT's
  `urn:mspac:` attribute, only where its server checksum verifies under a key of the accepting credential's
  key table and its client information names the ticket's client and time of authentication. The crate checks
  both itself and calls no PAC routine of the library, so every MIT release gives the same answer.
- `truenas_pac`'s `Signed::check` holds the layout, the signatures and the client information to [MS-PAC].
- The client is the ticket's name without its realm and with nothing escaped, as `krb5_unparse_name_flags`
  gives it, which is the form that MIT's and Heimdal's acceptors compare too.
- The form `name@realm` of [MS-SFU] 3.2.5.1.1 is that of a referral TGT, and a service ticket does not carry
  it.
- `krb5_c_verify_checksum` from `libk5crypto` then verifies the server signature under each key of the table
  whose enctype the signature's type names. A signature of HMAC-MD5 under a key of another enctype would
  verify, so the enctype must match.
- A ticket without a PAC and one whose PAC does not verify both give `None`. The PAC must also carry MIT's own
  mark that it authenticated the attribute, so a PAC passes only where both MIT's check and the crate's pass.
- Where MIT's mark is set wrongly, the crate's check still decides.
- `truenas_pac` decodes the bytes.
- A user of a directory is identified by the PAC, since `localname` gives the account that `auth_to_local`
  names, which for a directory user of the same name as a local account is that local account.
- An exported name in the composite form of RFC 6680 §7.8 is refused as `BAD_NAME`, since it carries its
  attributes and their authenticated flags as its bytes claim them.

## Errors and OIDs

- [`Error`](src/error.rs) carries the raw major and minor status and renders both with `gss_display_status`,
  captured under the mechanism that produced the minor status; the routine field classifies as `RoutineError`
  with the C bindings' `GSS_S_` names.
- [`Oid`](src/oid.rs) holds the BER arc octets, written out from the RFCs that assign them, and a test pins
  each against the OID the linked library exports for the same identifier.

## Tests

- [`tests/gssapi.rs`](tests/gssapi.rs) is hermetic and exercises the surface where the outcome is fixed
  without a KDC — names, OIDs, errors, an empty credential store, a garbage token fed to an acceptor of a
  random key in a key table of the suite's own, and a composite exported name refused. It holds a service's
  host of one label to the domain that `qualify_shortname` gives, to the search domain that `LOCALDOMAIN`
  gives where that is not set, and to no domain where it is empty.
- [`tests/negotiate.rs`](tests/negotiate.rs) runs the real exchange: `truenas_krb5` stands up a throwaway KDC
  and a service key table, and a minimal initiator local to the test, a raw binding of `gss_init_sec_context`
  apart from the crate's own, drives this crate's acceptor to completion over both Kerberos and SPNEGO, then
  maps the result to a local account. So the acceptor is held to the library's initiator and not to the
  crate's. It skips without the MIT KDC tools; `TRUENAS_GSSAPI_REQUIRE_KDC=1` makes the skip a failure.
- The initiator of that test also binds its own per message calls. The context taken out of each exchange
  signs, checks, seals and opens messages with that initiator in both directions, and a checksum or a token
  damaged on the way is held to be refused.
- The crate's own `Initiator` is then driven against the acceptor so held. It runs under both mechanisms, from
  the default cache and from one named, with SPNEGO limited to Kerberos. It carries messages both ways and
  holds `wrap_size_limit` to a token that fits.
- Matching channel bindings complete with `CHANNEL_BOUND`, and other ones and none are refused with
  `BAD_BINDINGS`.
- Under replay and sequence detection, a token taken twice, one after a gap and one older than a token already
  taken are each refused with the status that names them, in place as well as copied.
- Under both mechanisms an initiator's empty token after its first step and a step of either side once its
  context is established are refused, and the contexts still verify the PAC and carry messages.
- Under a credential that claims only what is asked for, the acceptor reports confidentiality and integrity
  only where the initiator asked for them.
- The live suite also holds the PAC that MIT's KDC puts in a ticket, which carries the client information and
  signatures and no SIDs, and a service whose principal carries `+no_auth_data_required`, whose tickets carry
  no PAC.
- A unit test signs PACs with `krb5_pac_sign` and holds one to verifying only under the key that signed it,
  for the client and the time that it names, and not once its server checksum is changed. It holds a PAC of
  each of the seven signature types to verifying under a key of its own enctype and not under the same bytes
  as a key of another, and a client's name to its form without realm or escapes. It also holds a PAC whose KDC
  signature is cmac-camellia256 to verifying, as FreeIPA's KDC signs one under a Camellia key of its own.
