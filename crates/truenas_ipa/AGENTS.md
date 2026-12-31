# `truenas_ipa`

FreeIPA's client side over LDAP and its JSON API: a host's enrollment, keys for it and its services, the
services themselves, the domain's CA certificates and a host's own certificate, and its SMB domain. The
directory is `truenas_ldap`'s, keys go into a key table through `truenas_krb5`, the API's SPNEGO context is
`truenas_gssapi`'s, and the crate links no C of its own and forbids `unsafe`.

The crate knows FreeIPA's directory and nothing above it. Which server, who acts, and where keys and
certificates go are the consumer's.

## The directory

- The crate is split as `truenas_ldap` is.
- [`Domain`](src/domain.rs) gives, without I/O, the DNs, the entries and the changes that IPA's own commands
  write, and `Host`, `Service`, `SmbDomain` and `Keys` read the entries and the responses that come back.
- The `client` feature, on by default, adds [`client::Ipa`](src/client/ipa.rs), which works through one
  connection on a loop of `truenas_rds_common`, bound as whoever acts.
- Each request takes a callback that the loop runs once the request ends, never before the call that started
  it returns, and a request of several operations runs them one after another and ends at the first failure.
- `client::Ipa` writes entries as IPA's own commands write them: their object classes,
  `ipaUniqueID: autogenerate`, `-1` for the DNA plugin, and `managedBy`. The directory's plugins and access
  control then treat them as those commands' own, so what may be done is the domain's to say: an administrator
  joins a host, and a host adds, keys and deletes its own services and keys itself.
- A refusal is the domain's `insufficientAccessRights`.
- 389-ds answers the deletion of an entry hidden from the caller with that too, so a service is looked up
  before it is deleted and one not found is `Error::NotFound`, as `service_del` has it.
- Nothing asks the DNS or the CA: `host_add`'s check that a name resolves and the certificate revocation of
  `host_disable` and `service_del` are not done, and a leaving host keeps its entry.
- `disable_host` refuses one of the domain's IPA servers, as `host_disable` does, by its entry under
  `cn=masters,cn=ipa,cn=etc`.
- Names are checked before they reach a DN, a filter or a principal: host names fully qualified, of letters,
  digits and hyphens, and lower-cased; realms upper case; services of letters, digits, hyphens and
  underscores, and not `host` where one is added; NetBIOS names of one to fifteen letters, digits, hyphens,
  underscores and dots, not all digits. What passes needs no escaping.
- CA certificates are DER; PEM is the consumer's.
- [`schema`](src/schema.rs) is the table of the attributes that the crate reads, each with the syntax of RFC
  4517 that FreeIPA 4.13's schema gives it. A SID and a principal are IA5 Strings, and the CA certificates are
  an Octet String asked for with the `;binary` option.

## Keys

- Keys come from IPA's keytab extended operation, `2.16.840.1.113730.3.8.10.5`.
  [`getkeytab`](src/getkeytab.rs) encodes its request and decodes its reply without I/O, in DER with the
  explicit tags of FreeIPA's `KeytabModule`, whose header sets no default, through `truenas_ldap`'s codec,
  whose shortest lengths and integers are DER's for these types.
- The reply comes back as a response control of the operation's own OID on an otherwise empty response, which
  is why `truenas_ldap`'s extended operation returns controls.
- The server makes the keys, random or from a password, at the next key version, and returns every key the
  principal has; it gives RC4 to a `cifs/` service alone, and answers only over a connection whose security
  factor is above 1, Kerberos's or TLS's.
- Key bytes are held as `truenas_krb5::KeyInfo` and scrubbed when dropped; the request's copy of a password
  and the reply's bytes are burned with `truenas_ros`'s `scrub_vec`, which `truenas_ipa` takes by git at the
  pin of `truenas_ldap`.

## The JSON API

- [`api`](src/api.rs) is FreeIPA's JSON API without I/O.
- A call is a POST of `{"method", "params": [args, options], "id"}` to `/ipa/json`, whose Referer is FreeIPA's
  own API page as the server requires, and its answer gives `result`, or `error` as `Error::Api`.
- Negotiate (RFC 4559) carries the SPNEGO token in the Authorization field, and a challenge's token, which
  must be canonical base64, continues or completes the context.
- `CertificateRequest` makes an RSA key of 2048 bits and a request whose CN and subject alternative name are
  the host's name, as FreeIPA's `caIPAserviceCert` profile takes them, and burns the key's PEM when it is
  dropped.
- `Issued` takes the serial number from the certificate itself, since FreeIPA's may be past what a JSON number
  holds.
- `cert_request` asks for the chain of CAs, which FreeIPA gives only when asked, as `{"__base64__": text}` for
  each certificate, the issued one first.
- `Reason` is the CRLReason of RFC 5280 §5.3.1.
- [`client::Api`](src/client/api.rs) makes each call over a connection of its own on the loop, under kernel
  TLS through the caller's `Connector`, which must trust the domain's CA.
- The first token goes with the request.
- The answer is trusted only once the context is complete, so a server that does not prove itself is refused,
  and so is a 401 whose token completes the context. FreeIPA reaches its directory on the caller's behalf
  through constrained delegation, so the caller's ticket-granting ticket must be forwardable, and the server
  refuses a call made with one that is not as `ACIError`. A call ends within its timeout, thirty seconds
  unless set.
- Host and Referer leave out the port that `with_port` sets, since FreeIPA redirects a request whose Host is
  anything but the server's plain name.
- A name's addresses are tried in order, each where the last could not be reached, and each address but the
  last has an equal share of what is left of the timeout to connect in.
- A call dials through `dial` of `truenas_rds_common` with its timeout as the deadline, so one that finds the
  loop's connections all in use waits for a place within its timeout, behind the dials of the loop that came
  before it.

## Tests

### Without a FreeIPA server

- [`tests/getkeytab.rs`](tests/getkeytab.rs) holds the request and the reply to bytes written out by hand from
  the ASN.1 module, and runs the decoder over a hostile corpus.
- [`tests/domain.rs`](tests/domain.rs) holds the entries and changes to what IPA's commands write, and reads
  hosts, services, the SMB domain and keys from entries written out by hand.
- [`tests/ipa.rs`](tests/ipa.rs) holds every refusal to a connection whose connect fails, where anything sent
  would fail for the connection, and holds each refusal's callback to after the call. It needs io_uring, and
  `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure.
- [`tests/api.rs`](tests/api.rs) holds the envelope, the request and Negotiate's fields to RFC 4559 §4 and the
  field of its §5 example, the reasons to RFC 5280 §5.3.1, and a request to what OpenSSL reads back from it.
- [`tests/negotiate.rs`](tests/negotiate.rs) runs calls against a scripted server under TLS that accepts the
  context with a key of a throwaway KDC, and answers each way a call can end. A call whose connect is refused,
  and one that ends while it connects, leave no handshake waiting on the loop. A late handshake error of one
  address does not end the call at the next, and a call waits for a place on a loop whose connections are in
  use. It needs the MIT KDC tools and kernel TLS, and `TRUENAS_IPA_REQUIRE_HTTPS=1` turns their skip into a
  failure.

### Against a FreeIPA server

- [`tests/freeipa.rs`](tests/freeipa.rs) runs against a FreeIPA server the environment names, and nothing of
  one is in the repository: `TRUENAS_IPA_SERVER`, `TRUENAS_IPA_PASSWORD` for the administrator
  `TRUENAS_IPA_ADMIN`, `admin` unless set, `TRUENAS_IPA_ADDRESS` where the server's name does not resolve
  here, and `TRUENAS_IPA_DOMAIN`, `TRUENAS_IPA_REALM` and `TRUENAS_IPA_BASE` where they are not the server's
  domain's.
- As the administrator the suite verifies the server's TLS against the CA certificates it read, holds each row
  of the schema table to the syntax that the server's subschema gives it through its supertypes, all of whose
  descriptions parse, except under memcheck, adds users in each state an account can be in, and joins and keys
  a host.
- As that host the suite has the domain's CA issue its certificate through the JSON API, and holds the
  certificate to the host's name, to the request's key and to the CA that signed it, which the chain begins
  with. The administrator revokes it, and `cert_show` reports the reason.
- As that host the suite adds, keys and deletes its NFS and SMB services, holds the SMB service's entry to
  what IPA 4.13's `service_add_smb` writes and its keys to libkrb5's string-to-key of the same password,
  AES-SHA2's of RFC 8009 among them, gets the NFS service a ticket with its AES-SHA2 keys alone, reads the SMB
  domain and the service's ids and SID against it, and asks the KDC for S4U2Self tickets.
- The suite asks to disable the IPA server over the host's own connection, which the domain would not let
  change the server's keys, and is refused.
- IPA's KDB marks a disabled account `DISALLOW_ALL_TIX` and refuses a locked-out one in `check_policy_as`,
  which MIT runs for S4U2Self too, so both are `KRB5KDC_ERR_CLIENT_REVOKED`; an expired account is
  `KRB5KDC_ERR_NAME_EXP`; and an account whose password has expired gets its ticket, since MIT clears password
  expiry for S4U2Self. An administrator's password is expired as it is set, so the users that need a live one
  are given a `krbPasswordExpiration` a day ahead, which an administrator may write.
- The schema is one message of more than 64 KiB, which the client reads into a buffer of its own on the heap.
  Memcheck does not see what the kernel writes there through io_uring, so it would report the bytes as
  uninitialised.
- Before sssd starts, the suite gives the joined host an ID view through IPA's JSON API. The view overrides
  the ids, home, shell and GECOS of one user and the name and gid of a group that the suite makes. The cache
  that the host builds holds those values and agrees with sssd, apart from sssd's lookup of an id by SID,
  which gives the ids from before the view. The view and its group are deleted once the host leaves.

### sssd with IPA's provider

- sssd with IPA's provider then runs from `/` or the root file system `TRUENAS_IPA_SSSD_ROOT` names, chrooted
  in an overlay over it so nothing is written there, with the host's key table and the CA certificates, and is
  asked through `truenas_ds_client`.
- A `truenas_ds_cache` built from the domain as the host is held to sssd's answer for every user and group.
- sssd's account check holds `nsAccountLock` and the domain's HBAC rules and nothing else, so the disabled
  user alone is denied.
- An unpacked TrueNAS image carries the provider; Debian's sssd needs `sssd-ipa`.

### What a run leaves, and CI

- Every entry the suite writes is named `tnipa-` and the run's tag that `truenas_testkit` makes, and it
  touches no entry not so named. When the suite ends it removes what it wrote, whatever failed, with a ticket
  and a connection of its own. That takes in the DNS records of the update step, which IPA keeps in its
  directory. A run that is killed leaves its entries, so when the suite starts it removes any of another run's
  that is an hour old. A younger one may be a run still going. The passwords it sets are made when it runs.
- Without a server the suite skips, and without an sssd with IPA's provider it runs the rest;
  `TRUENAS_IPA_REQUIRE_SERVER=1` makes either a failure.
- CI's `ipa` job installs a FreeIPA 4.13.7 server in a container, with the AD trust setup that writes the
  domain's SMB settings and with its own DNS, and runs the suite against it from a Debian trixie container
  whose sssd has IPA's provider.
- Where `TRUENAS_IPA_DNS=1` says that the server serves the domain's DNS, as that job sets it, the joined host
  adds an A record and an AAAA record of its own name with an update signed under its own ticket (RFC 3007,
  RFC 3645), which IPA's BIND takes under its `krb5-self` policy, reads both back and deletes both RRsets. The
  suite then gives the zone an SOA mailbox with a dot in its local part, as the address `dns.admin@<zone>` is
  written (RFC 1035 §8). It reads that mailbox back from the SOA, reads a negative answer whose authority
  section carries it, and puts the zone's own mailbox back. Without `TRUENAS_IPA_DNS=1` both steps are
  ignored.
