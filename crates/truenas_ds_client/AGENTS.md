# `truenas_ds_client`

The client protocols of winbindd and sssd over their Unix sockets — passwd and group entries, a user's groups,
SIDs and the ids they map to, and winbindd's domains. The crate speaks both wire formats itself and links no
C.

Each daemon has a module, [`winbind`](src/winbind/mod.rs) and [`sss`](src/sss/mod.rs), of the same three
parts: `Request` builds a request and `Reply` reads a reply without I/O, and `Client` sends over the socket.
Nothing is shared between the two but the entry types, the error, and the connection.

## winbindd's protocol

- winbindd's format is two fixed C structures, 2136 and 4008 bytes, in the host's byte order, each followed by
  variable data.
- The crate speaks interface version 33 alone. The client asks the version first, and another one is
  `Error::Version`.
- winbindd answers a lookup of a name it does not know and one whose domain it could not ask the same way, so
  both are `Ok(None)`.
- An entry's names must be UTF-8 and present, its descriptive fields decode lossily, and its password fields
  are dropped.
- The name of a SID must be present too, except for a domain's own SID, which winbindd names with an empty
  one.
- winbindd of interface version 33 sends no status with the failure of any request the crate makes, so a
  failed `ping_dc` is `Error::Failed`. It answers a step of a walk that failed as it answers the walk's end,
  so a walk that fails part way ends early and without an error. Its domain list counts every domain of its
  cache and leaves out one whose trust it cannot name, so the lines may be fewer than the count, and are never
  more.

## sssd's protocols

- sssd's format is a header of four words, which are the length, the command, an errno and one reserved, then
  a body per command, in the host's byte order.
- `sss::Client` speaks to the NSS responder, protocol version 1, which it offers first.
- A responder reads no more than 1024 bytes of request, and 10 times that for the users of a certificate,
  which `name_by_certificate` and `names_by_certificate` send in base64.
- No result is `Ok(None)`, an errno in the header is `Error::Status`, and a reply to another command drops the
  connection.
- A group list is as many ids as the responder counts, not as many as the body holds: it sizes the body for
  more than it counts, and counts none for a user in no group as for a name it does not know.
- `sss::Pam` asks the PAM responder, protocol version 3, whether an account may be used: the account phase of
  a login and nothing else of one.
- sssd 2.9.9 keeps a socket for root alone, in `private` under its socket directory, and that one is used
  where it exists.
- sssd 2.10.1 has one socket for every caller, and a private socket that refuses the connection, as one that
  an earlier sssd left behind does, gives way to it at each connect.
- The request is items between two marker words — the user, the service, and the caller's process id, which
  version 3 requires — and the reply is a PAM result and a list of items, of which the domain's name is kept.
- What the result rests on is the domain's access provider: `permit`, sssd's default, passes any account it
  finds.

## One handle over either daemon

- [`Client`](src/client.rs) at the crate's root is one handle over either daemon for the questions both
  answer, and it is where their answers are made the same. Neither daemon's list of a user's groups need hold
  the user's primary group: sssd lists the groups a user is a member of, and winbindd the groups of the user's
  token, which under idmap_ad may leave out the group that `gidNumber` names. So the handle adds the primary
  group where it is missing. It asks for a user's groups only once it has the user's entry, so a failure of
  winbindd to list them is `Error::Failed` and not `None`.
- sssd maps one SID or id a request, and refuses with `EINVAL` the SID of an entry that has none, a well-known
  SID among them, which the handle reads as no SID.
- winbindd asks each id as a uid or a gid, so the handle asks an id of both kinds as a uid and, where that
  gives no SID, as a gid.
- Names are not translated: each daemon takes and gives its own form.
- `domains` is winbindd's to answer and `account` sssd's, and each is `None` from the other.

## Sockets and connections

- A socket is trusted by who owns it. The directory and the socket must belong to the user the daemon runs as,
  root unless the caller says otherwise, and neither may be a symbolic link.
- The toolchain has no stable peer-credential call, and the crate has no `unsafe` to make one. The check and
  the connection each look the path up, so no other user may write to the directory unless it is sticky, and
  the directories above it must be ones only root can change.
- A client holds one connection and replaces it where the daemon has closed it: winbindd sheds idle clients
  once it has `winbind max clients` of them, and an sssd responder closes any that sat idle for
  `client_idle_timeout`, a minute unless configured.
- [`Link`](src/link.rs) sends the request that met the closed connection once more on a new one, after the
  version is asked again. A walk is not resumed, since its place is state of the connection it began on.
- Any other failure in a transfer drops the connection, so nothing is written behind a reply that was not read
  to its end.
- A connect waits no longer than the client's timeout, which it sets as the socket's send timeout first, since
  a connect to a full backlog otherwise waits without limit.
- A timeout of zero is refused whether or not a connection is open. The root handle opens its connection to
  the PAM responder under its own timeout.
- A child after `fork` drops the connection it inherited and opens one of its own, and its requests carry its
  own process id, since the daemon answers in order and either process could read the other's reply.
- Mapping requests are cut to 512 SIDs or ids, under the 128 KiB of data the daemon reads behind a request.
- An enumeration belongs to the connection, so its iterator borrows the client and ends the walk when dropped.

## Tests

### Scripted daemons

- [`tests/client.rs`](tests/client.rs) runs the handle against both daemons scripted, and each live suite asks
  it once more. It also runs a copy of itself under a umask of 002, whose scripted daemons' socket directories
  set their own modes and must still be trusted.
- [`tests/winbind_wire.rs`](tests/winbind_wire.rs) places every field by hand at its offset.
- [`tests/winbind_client.rs`](tests/winbind_client.rs) runs the client against a scripted daemon.
- [`tests/sss_wire.rs`](tests/sss_wire.rs) and [`tests/sss_client.rs`](tests/sss_client.rs) are the same two
  for sssd.

### winbindd

- [`tests/winbindd.rs`](tests/winbindd.rs) runs real winbindd out of a temporary directory as the controller
  of a domain of its own, so what it must answer follows from that configuration and the system's passwd and
  group files. It needs root, `setpriv`, `unshare`, and `winbindd`, `pdbedit` and `net` of interface version
  33, from `TRUENAS_DS_SAMBA_BIN` or the system directories; `TRUENAS_DS_REQUIRE_WINBINDD=1` turns its skip
  into a failure.
- A daemon enumerates nothing of the domain it controls, so batches of entries are read against the scripted
  daemon only.
- Samba's tools reach winbindd through its client library, at a socket path fixed in the build that
  `winbindd socket directory` does not move: the system's daemon, where one runs. The suite runs them with
  `_NO_WINBINDD=1` and writes the account database before its own daemon starts, so nothing is asked of a
  winbindd it did not start.
- winbindd runs in a pid namespace of its own, which `setpriv` and `unshare` end when the thread that started
  it ends, so nothing it starts outlives the suite however the suite ends.
- A shell is the namespace's first process and winbindd its child, since winbindd's domain children report a
  domain online only to a parent whose pid is above 1.
- The suite fails if a process that names its directory is left.

### sssd

- [`tests/sssd.rs`](tests/sssd.rs) runs real sssd, whose configuration, cache and sockets are at paths fixed
  in its build: the suite gives it a mount namespace where those are private and its socket directory is the
  suite's own, and a process namespace that ends everything it started. Its first domain is the proxy provider
  over passwd and group files the suite writes, with the `simple` access provider allowing one of its two
  users. Its second is a directory that `slapd` serves on a loopback port, whose entries carry a SID as text
  and one of whose users has expired, so SIDs, stored attributes and an expired account are read from the real
  daemon.
- A `truenas_ds_cache` built from that directory is held to sssd's answer for each of its users and groups.
  slapd also serves the directory over TLS on a second port, where only the subject of a client certificate
  may read it, and a cache built there with that certificate reads it whole.
- The sssd suite needs root, `unshare`, `mount`, `chroot` and an installed sssd, and for the directory `slapd`
  as Debian lays it out and `openssl`; `TRUENAS_DS_SSSD_ROOT` and `TRUENAS_DS_SLAPD_ROOT` take either from
  another root file system, such as an unpacked TrueNAS image.
- Without slapd the suite runs the domain of files alone, and without the rest it skips;
  `TRUENAS_DS_REQUIRE_SSSD=1` makes either a failure.
- An sssd that exits once started is a failure, and so is a temporary directory under one that the namespace
  covers.
- The suite sets `client_idle_timeout` to its floor of ten seconds and waits it out, to see the responder
  close a connection and the client's next call answered.

### A Samba domain controller of its own

- [`tests/samba_ad.rs`](tests/samba_ad.rs) provisions a Samba AD domain controller in a temporary directory
  and runs it in network, mount and pid namespaces of its own.
- `/run` and Samba's state directories are tmpfs there and `/etc/hosts` names the DC, so nothing of the host's
  Samba is read or written.
- Provisioning writes every setting of the configuration it loads into the DC's, so it loads an empty one.
- The accounts are added with `samba-tool` before the DC starts. The suite then asks the DC's own winbindd
  through the winbind client and the one handle, the KDC for S4U2Self tickets through `truenas_krb5`, and the
  directory through `truenas_ldap`, which are dev-dependencies for this suite and the next.
- Samba's KDC refuses a disabled account with `KDC_ERR_POLICY`, an expired one with `KDC_ERR_NAME_EXP` and a
  locked-out one with `KDC_ERR_CLIENT_REVOKED`, and issues a ticket for an account whose password must be
  changed; the suite holds it to that.
- The suite needs root, `unshare`, `mount`, `ip`, and Samba's AD DC with its provisioning data;
  `TRUENAS_DS_REQUIRE_SAMBA_AD=1` turns its skip into a failure.
- The temporary directory must not be under one that the namespaces cover.

### A domain controller that the environment names

- [`tests/active_directory.rs`](tests/active_directory.rs) runs against a domain controller the environment
  names, and nothing of one is in the repository: `TRUENAS_DS_AD_SERVER`, `TRUENAS_DS_AD_PASSWORD` for the
  administrator `TRUENAS_DS_AD_ADMIN`, `Administrator` unless set, `TRUENAS_DS_AD_ADDRESS` where the
  controller's name does not resolve here, and `TRUENAS_DS_AD_DOMAIN`, `TRUENAS_DS_AD_REALM` and
  `TRUENAS_DS_AD_BASE` where they are not the controller's domain's.
- As the administrator, over LDAP bound with Kerberos, it adds an organizational unit with a user in each
  state an account can be in, a service with a principal name, a group, and a fine-grained password policy
  that locks one user out at its first wrong password; passwords are set through `unicodePwd`, which the
  directory takes over the sealed connection.
- A domain controller closes a connection that has been idle for `MaxConnIdleTime`, 900 seconds unless set.
  The administrator's connection opens and binds again where it is no longer open, because a run that compares
  every entry of a large domain leaves it idle for longer.
- The suite reads each state back, asks the KDC for each user's own ticket and, as the service, for one in
  each user's name.
- The suite gives alice a user principal name under another suffix, gets her a ticket by it as an enterprise
  name and asks S4U2self for it.
- The suite gets a ticket and changes a password armoured with the service's ticket, demanding FAST of Samba
  and trying it with Windows.
- The suite adds a computer account and gets a ticket with keys derived under the salt that [MS-KILE] 3.1.1.2
  gives computers. Keys under the principal's default salt are refused.
- Then the suite joins a host of its own with `net ads join`, naming the controller with `-S` since a hosts
  file holds no SRV records and putting the computer in the suite's organizational unit with `createcomputer`.
  It runs winbindd as that member under `idmap_rid`, so every id is the range's first plus the RID and every
  mapping `ID_TYPE_BOTH`, and asks it through the winbind client and the one handle.
- The suite builds a `truenas_ds_cache` of the domain with the member's settings and holds every user in it
  and every group's name and id to winbindd's answer. The member keeps its keys in a dedicated key table,
  which must hold its account's principal, and that build binds as the member from it. A build that names an
  absent key table fails.
- Where `TRUENAS_DS_AD_DNS=1` says that this host's DNS serves the domain, a build with no `servers` finds the
  controller through it and keeps it in its cache of lookups, and a generic LDAP domain with no `uris` finds
  it through the domain's `_ldap._tcp` records and reads the suite's own user and group under its
  organizational unit, bound with the administrator's ticket.
- Where `TRUENAS_DS_AD_SAM_LDB` names the DC's own database, as CI's Samba job sets it, the suite writes a SID
  into the history of alice and of its group with `ldbmodify`, since Samba refuses `sIDHistory` over LDAP, and
  finds both in a cache built from the domain by those SIDs. Without it that step is ignored.
- Then the suite gives its own entries RFC 2307 attributes, starts winbindd again under `idmap_ad` with
  `schema_mode = rfc2307`, `unix_primary_group` and `unix_nss_info`, and compares a cache built under the same
  mapping again. alice gets a uid, a gid, a home, a shell and GECOS, the group a gid, and the accounts in the
  other states a uid alone, so that their gid is Domain Users' where the domain gives Domain Users one. CI's
  job gives its throwaway controller's Domain Users a gid in the suite's range, and the suite changes no entry
  but its own.
- Samba's cache keeps no id that a mapping gives, so that the second mapping does not answer with the first
  one's ids. The member then leaves the domain.
- `TRUENAS_DS_AD_TRUSTED_SERVER` names a controller of a domain that trusts the joined one, and
  `TRUENAS_DS_AD_TRUSTED_ADDRESS` gives its address where its name does not resolve here. The member then maps
  that domain under `idmap_rid` too. The cache built under `idmap_rid` reads it through the trust, and each of
  its entries agrees with winbindd as the joined domain's do. That build keeps a cache of lookups, and the DC
  that the read through the locator was bound to must be kept as the domain's last used. The suite asks for
  both as of the build's end, because they are kept for 15 minutes and a comparison at scale takes longer.
- Under `idmap_rid` each other form of a name that winbindd takes gives what winbindd gives. These are a
  domain's DNS name before the account name, a user's UPN under the domain's DNS name or realm, and a bare
  name. The trusted domain's SRV records must resolve through the host's nameservers.
- `TRUENAS_DS_REQUIRE_AD_TRUST=1` makes a run without a trusted domain a failure.
- The tools take the administrator's password from `PASSWD`, so none is written to a file.

### What each KDC answers

- The KDC's answers are the vendor's, and the root DSE's `vendorName` tells Samba's from Windows'.
- A user's own request is refused as [MS-KILE] 3.3.5.6.3 has it, by both: `KDC_ERR_CLIENT_REVOKED` for a
  disabled, an expired or a locked-out account and `KDC_ERR_KEY_EXPIRED` for a password that must change,
  which Samba's `samba_kdc_map_policy_err` matches.
- No specification says how a KDC answers S4U2Self in the name of an account in each state: [MS-SFU] 3.2.5.1
  checks the names alone. So those answers are each KDC's own.
- Windows refuses a disabled, an expired and a locked-out account with `KDC_ERR_CLIENT_REVOKED`.
- Samba's KDC goes by Heimdal's `kdc_check_flags`: `KDC_ERR_POLICY` for a disabled account and
  `KDC_ERR_NAME_EXP` for an expired one. Neither holds the password against S4U2Self.
- Active Directory names the RFC 4532 response with the request's OID, which the RFC leaves out.

### What a run leaves, and CI

- Every entry the suite writes is named `tnad` and the run's tag that `truenas_testkit` makes, and it touches
  no entry not so named: a name the directory matches to the prefix must be the prefix and digits exactly.
  When the suite ends it removes what it wrote, whatever failed, over a connection of its own. A run that is
  killed leaves its entries, so when the suite starts it removes any of another run's that is an hour old. A
  younger one may be a run still going. The passwords it sets are made when it runs.
- The member needs root, `setpriv`, `unshare`, and `net` and `winbindd` of interface version 33, from
  `TRUENAS_DS_SAMBA_BIN` or the system directories. Without a controller it skips, and without the tools it
  runs the rest; `TRUENAS_DS_REQUIRE_AD=1` makes either a failure.
- CI's `directory` job provisions two Samba domains on loopback addresses, with a two-way forest trust between
  them, and runs it there with both gates set. Each DC has a `/run/samba` of its own, since two DCs cannot
  share Samba's runtime directory.
- A change to what the suite covers also runs it against a Windows controller.
