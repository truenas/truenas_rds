# truenas_rds

Bindings to the system's Kerberos and GSSAPI libraries, an LDAP client, the client side of FreeIPA,
Active Directory, and the local winbindd and sssd, a cache of the users and groups of those domains, a daemon
that serves it, and clients of that daemon for Rust, C and Python.

A virtual workspace with no umbrella crate. A member takes another only where
it builds on it; depend on the ones you need.

- [`truenas_ad`](crates/truenas_ad/): Active Directory's client side without I/O: the LDAP ping, the domain
  controller locator's search, the filters and readers of accounts, groups and trusts, and the table of the
  schema's attributes with their syntaxes; with its `client` feature, the locator over DNS SRV records and
  UDP, and accounts, groups and trusts read over LDAP; with its `cache` feature, on by default, the DCs found
  and used, kept in `truenas_dns`'s cache; a computer's account without I/O, and with `client` joining a
  domain, managing the account's SPNs and password, and leaving
- [`truenas_dns`](crates/truenas_dns/): DNS queries and the SRV records that locate a service, encoded and
  decoded with no I/O, and a lookup's logic without I/O; with its `client` feature, on by default, lookups on
  an io_uring loop through callbacks, and a host's addresses from the hosts file and then from DNS under the
  search list; with its `cache` feature, a cache of lookups in LMDB that the processes of a host share;
  dynamic updates signed with GSS-TSIG, built with no I/O, and with its `update` feature sent on the loop
- [`truenas_ds_cache`](crates/truenas_ds_cache/): A cache of the users and groups of Active Directory, FreeIPA
  and generic LDAP domains, read over LDAP as winbindd and sssd give them, configured per domain by an INI
  file, kept in LMDB for lookups by name, id, SID and UUID and listings a page at a time, refreshed from what
  changed in each directory, and able to map a client certificate to its user
- [`truenas_ds_client`](crates/truenas_ds_client/): Users, groups, SIDs and domains from the local winbindd
  and sssd, over their client protocols
- [`truenas_dsd`](crates/truenas_dsd/): A daemon that keeps the cache of `truenas_ds_cache` up to date and
  answers for it over two Unix sockets: users, groups and domains for every user of the host in XDR, and its
  status, refreshes, configuration and stop for root in JSON-RPC 2.0
- [`truenas_dsd_capi`](crates/truenas_dsd_capi/): The client of `truenas_dsd` as a C library with its header,
  and a Python package over that library
- [`truenas_dsd_client`](crates/truenas_dsd_client/): A blocking client of `truenas_dsd`, and the protocol of
  its requests in the language of RFC 4506 and in Rust
- [`truenas_dsd_nss`](crates/truenas_dsd_nss/): The module of `truenas_dsd` for glibc's Name Service Switch,
  which answers the `passwd`, `group` and `initgroups` databases from the daemon
- [`truenas_gssapi`](crates/truenas_gssapi/): GSSAPI over the system `libgssapi_krb5`: names, key-table and
  credential-cache credentials, and both sides of the security-context loop, for SPNEGO and Kerberos, with
  channel bindings, and the PAC of an initiator's ticket where the library verified it
- [`truenas_ipa`](crates/truenas_ipa/): FreeIPA's client side without I/O: the entries that IPA's commands
  write and what those that come back say, IPA's keytab operation, and the table of the schema's attributes
  with their syntaxes; with its `client` feature, a host's enrollment, keys for it and its services, the
  services, the CA certificates and the SMB domain over LDAP
- [`truenas_krb5`](crates/truenas_krb5/): Bindings to the system MIT Kerberos (`libkrb5`): principals, key
  tables (including fully in-memory ones), keys derived from a password under any salt, credential caches, key
  tables rotated to a new key version that keep the previous one, initial-credential acquisition, at a named
  KDC where asked, S4U2Self, and changing and setting passwords through the KDC's password service
- [`truenas_ldap`](crates/truenas_ldap/): LDAP's client protocol without I/O: every message of RFC 4511,
  filters and DNs in their string forms, the syntaxes of RFC 4517, paged results, StartTLS, "Who am I?" and
  Password Modify, and simple, `EXTERNAL`, `GSSAPI` and `GSS-SPNEGO` binds with their SASL security layers;
  with its `client` feature, connections on a callback loop of truenas_ros's io_uring client, with TLS through
  truenas_ktls, paged searches, the values Active Directory gives in ranges, changes to entries and extended
  operations, and a pool of connections to one directory
- [`truenas_netlogon`](crates/truenas_netlogon/): The Netlogon Remote Protocol's secure channel to a domain
  controller, and the PAC check that runs over it
- [`truenas_pac`](crates/truenas_pac/): The PAC of a Kerberos ticket decoded with no I/O: the SIDs of the
  client's token, its UPN and DNS domain, and its name and time of authentication
- [`truenas_rds_common`](crates/truenas_rds_common/): The infrastructure that the crates share: the io_uring
  client loop that the clients of a reactor thread run on, and its constructor
- [`truenas_testkit`](crates/truenas_testkit/): Named checks for the live test suites, and the loops, rigs and
  helpers that the test suites share; test-only and unpublished

## Requirements

- Rust 1.100.1 or newer, edition 2024
- `libkrb5-dev` to build `truenas_krb5` (`libkrb5-3`, `libk5crypto3` to run
  it) and `truenas_gssapi` (`libgssapi-krb5-2` to run it)
- What `truenas_ldap` and `truenas_krb5` need, to build and run
  `truenas_ipa`
- What `truenas_ldap` needs, and `liblmdb-dev` for its default `cache`
  feature (`liblmdb0` to run it), to build and run `truenas_ad`
- `liblmdb-dev` and what `truenas_ad`, `truenas_ldap` and `truenas_krb5`
  need, to build `truenas_ds_cache` (`liblmdb0` to run it); its build fetches
  `truenas_mdb`, `truenas_nss` and `truenas_xdr` from truenas_ros_utils and
  the INI reader of truenas_ros by git, and at run time a check of a build
  asks the domain's winbindd or sssd through their NSS modules
- What `truenas_gssapi` needs, and `libssl-dev` and `pkg-config`, to build
  `truenas_ldap`, whose build fetches truenas_ros and truenas_ktls by git. Its
  client needs io_uring at run time, and kernel TLS for `ldaps://` and
  StartTLS
- Nothing extra to build `truenas_dns`, whose `client` feature fetches
  truenas_ros by git. Its `cache` feature needs `liblmdb-dev` (`liblmdb0` to
  run it) and fetches `truenas_mdb` from truenas_ros_utils by git. At run
  time it asks the nameservers of `resolv.conf` or those it is given, and its
  client needs io_uring
- `libssl-dev` and `pkg-config` to build `truenas_netlogon`, whose `client` feature fetches truenas_ros by
  git and needs io_uring at run time
- What `truenas_ds_cache` needs, to build and run `truenas_dsd`, whose build also fetches `truenas_jsonrpc`
  from truenas_ros_utils by git; at run time it needs io_uring and Linux 6.18.16 or later
- Nothing extra to build `truenas_dsd_client`, `truenas_dsd_capi` and `truenas_dsd_nss`, whose builds fetch
  `truenas_xdr` from truenas_ros_utils by git; at run time they need `truenas_dsd`, the Python package needs
  Python 3.13 or later, and the module needs glibc
- Nothing extra to build `truenas_ds_client`; at run time it needs a
  winbindd of interface version 33 or an sssd, and the user that daemon runs
  as to own its socket directory

Optional, for the full test suite:

- the MIT KDC tools (`krb5-kdc`, `krb5-admin-server`, `krb5-user`) for
  `truenas_krb5`'s, `truenas_gssapi`'s and `truenas_ldap`'s KDC-backed suites
- the kernel's `tls` module loaded and OpenSSL 3.2 or later, for the TLS cases
  of `truenas_ldap`'s client suite
- `winbindd`, `pdbedit` and `net` of interface version 33, and root, for
  `truenas_ds_client`'s winbindd-backed suite
- `sssd` with its proxy and LDAP providers, `slapd`, `unshare`, `mount`,
  `chroot`, and root, for `truenas_ds_client`'s sssd-backed suite
- Samba's AD DC (`samba-ad-dc`, `samba-ad-provision`), `ip`, `unshare`,
  `mount`, and root, for `truenas_ds_client`'s and `truenas_ad`'s Samba AD
  suites
- an Active Directory domain controller and its administrator's password,
  for `truenas_ds_client`'s and `truenas_ad`'s Active Directory suites; for
  the member part of `truenas_ds_client`'s, root and `winbindd` and `net` of
  interface version 33
- `slapd`, `openssl`, the MIT KDC tools and `libsasl2-modules-gssapi-mit`,
  for slapd's side of the GSSAPI binds, for `truenas_ldap`'s
  directory-backed suite
- a FreeIPA server and its administrator's password, and `openssl`, for
  `truenas_ipa`'s live suite; for its sssd part, root, `unshare`, `mount`,
  `chroot`, an sssd with its IPA provider (`sssd-ipa`), and
  `libsasl2-modules-gssapi-mit`, with which that sssd binds
- `python3` of version 3.13 or later, for the Python package of `truenas_dsd_capi`
- `valgrind` for the memcheck run

## Building and testing

```sh
cargo build --workspace
cargo test --workspace
```

`truenas_krb5`'s and `truenas_gssapi`'s behavioral suites are hermetic: each
case re-executes the test binary with `KRB5_CONFIG` pointing at a generated
configuration, so the host's Kerberos state never reaches an assertion. Their
KDC-backed suites stand up a throwaway MIT KDC in a temporary directory and
drive a real AS exchange — `truenas_gssapi` additionally runs an initiator
against its own acceptor over Kerberos and SPNEGO. They skip when the KDC
tools are absent; `TRUENAS_KRB5_REQUIRE_KDC=1` and
`TRUENAS_GSSAPI_REQUIRE_KDC=1`, which CI sets, make that a failure instead.

`truenas_ldap`'s client and pool suites run the client on a loop against
scripted servers. It skips without io_uring, and its TLS cases
without kernel TLS; `TRUENAS_REQUIRE_IO_URING=1` and
`TRUENAS_LDAP_REQUIRE_KTLS=1`, which CI sets, make those failures. Its
directory-backed suite loads a small directory into a throwaway `slapd` and
binds and searches it over TCP, TLS, StartTLS and a Unix socket, with a
certificate `openssl` makes and, for the GSSAPI binds, a key in a throwaway
Kerberos realm. It skips without `slapd` or io_uring, and runs what it can
without `openssl`, kernel TLS, the KDC tools or slapd's GSSAPI mechanism;
`TRUENAS_LDAP_REQUIRE_SLAPD=1`, which CI sets in its `directory` job, makes any
of that a failure. `TRUENAS_LDAP_SLAPD_ROOT` names a root file system to
take `slapd` from.

`truenas_ds_client`'s layout, client and robustness suites need nothing: the
client runs against a scripted daemon on a socket of its own. Its
winbindd-backed suite runs real winbindd out of a temporary directory, as the
controller of a domain of its own, so it needs no network and no domain to
join. It skips without root or without the tools;
`TRUENAS_DS_REQUIRE_WINBINDD=1` makes that a failure, and
`TRUENAS_DS_SAMBA_BIN` names a directory to take `winbindd`, `pdbedit` and
`net` from.

Its sssd-backed suite runs real sssd in a mount namespace and a process
namespace of its own, since sssd's paths are fixed in its build. The daemon
serves passwd and group files the suite writes, and a directory the suite
loads into `slapd` on a loopback port. It takes eighteen seconds, most of
them waiting for the daemon to close an idle connection. It skips without
root, the tools or an installed sssd, and runs without the directory where
there is no `slapd`; `TRUENAS_DS_REQUIRE_SSSD=1` makes either a failure.
`TRUENAS_DS_SSSD_ROOT` and `TRUENAS_DS_SLAPD_ROOT` name a root file system
to take sssd or slapd from, such as an unpacked TrueNAS image.

Its Samba AD suite provisions a domain controller in a temporary directory
and runs it in network, mount and pid namespaces of its own, then asks its
winbindd, its KDC (S4U2Self, through `truenas_krb5`) and its directory
(through `truenas_ldap`) about a user in each state an account can be in.
It takes forty seconds. It skips without root, the tools or Samba's
provisioning data; `TRUENAS_DS_REQUIRE_SAMBA_AD=1` makes that a failure.

Its Active Directory suite runs against a domain controller the
environment names: `TRUENAS_DS_AD_SERVER`, and `TRUENAS_DS_AD_PASSWORD` for
the administrator, `TRUENAS_DS_AD_ADMIN`, `Administrator` unless set.
`TRUENAS_DS_AD_ADDRESS` gives the controller's address where its name does
not resolve here, and the suite then runs in a mount namespace whose
`/etc/hosts` maps the two, which needs root. It adds users in each state an
account can be in to an organizational unit of its own and reads them back
over LDAP, asks the KDC for tickets in their names, gets a ticket with keys
it derives for a computer account, joins a host of its own with
`net ads join` and asks that member's winbindd about them, and removes
everything it wrote. What a killed run leaves, a later run removes once it
is an hour old, and the passwords are made at run time. It holds a Windows
controller and a Samba one each to its own answers. It skips without a controller, and runs without
the member where Samba's tools are missing; `TRUENAS_DS_REQUIRE_AD=1` makes either a failure.
`TRUENAS_DS_AD_TRUSTED_SERVER` names a controller of a domain that trusts the first, and
`TRUENAS_DS_AD_TRUSTED_ADDRESS` its address. The member then maps that domain too, and a cache built
through the trust agrees with winbindd on it. `TRUENAS_DS_REQUIRE_AD_TRUST=1` makes a run without one a
failure. `TRUENAS_DS_AD_DNS=1` says that this host's DNS serves the domain, so that a build with no servers
finds its controller there.

`truenas_ad`'s ping, locator, cache and directory suites need nothing: the
locator runs against a scripted nameserver and scripted domain controllers
on loopback ports. Its machine suite binds as a joined machine to a scripted
domain controller with tickets that a throwaway MIT KDC gives, where the
configuration names a KDC that does not answer. It skips without the KDC
tools; `TRUENAS_AD_REQUIRE_KDC=1`, which CI sets, makes that a failure. Its
Samba AD suite provisions a domain controller as
`truenas_ds_client`'s does, finds it through its DNS and the LDAP ping, and
reads a user in each state an account can be in over LDAP. It skips without
root, the tools or Samba's provisioning data;
`TRUENAS_AD_REQUIRE_SAMBA_AD=1` makes that a failure. Its Active Directory
suite runs against the controller that `TRUENAS_DS_AD_SERVER` and the
variables beside it name. It pings the controller, locates a DC through the
controller's DNS, and reads the accounts and the group that every domain
holds. As the administrator it also writes to the domain. It joins computer
accounts, adds two users and makes two organizational units, each named with
the run's tag, and it deletes them, also when a step fails. What a killed
run leaves, a later run removes once it is an hour old. It skips without a
controller; `TRUENAS_AD_REQUIRE_AD=1` makes that a failure.

CI runs these suites with their gates set in its `directory` job, a
privileged Debian trixie container, whose winbindd speaks interface version
33. The job provisions a Samba domain controller on a loopback address for
the Active Directory suites.

`truenas_ds_cache`'s configuration and store suites need nothing: the store
is an LMDB environment in a temporary directory. The live suites of
`truenas_ds_client` and `truenas_ipa` build the cache from their directories
and compare every user and group in it with what winbindd or sssd gives,
each SID with the daemon's, and their own entries' identifiers with the
directory's. The sssd and Active Directory suites then change their
directories, refresh the cache, and hold it to a new build of each.

`truenas_dsd`'s suite runs the daemon over a scripted LDAP directory on a loopback port and talks to it over
its sockets. It skips without io_uring, or where io_uring does not give the credentials and the pidfd of a
Unix socket's peer, as before Linux 6.18.16; `TRUENAS_REQUIRE_IO_URING=1`, which CI sets, makes either a
failure.

`truenas_dsd_client`'s suites need nothing: the client runs against a scripted daemon on a socket of its own.
So does `truenas_dsd_capi`'s C program, which the suite compiles with the C compiler that rustc links with.
`truenas_dsd_nss`'s suite compiles a C program the same way, which makes the module the one service of its
own lookups and calls glibc's functions against such a daemon.
The suite of its Python package skips without `python3` of version 3.13 or later;
`TRUENAS_DSD_REQUIRE_PYTHON=1`, which CI sets, makes that a failure.

`truenas_pac`'s suites need nothing.

`truenas_ipa`'s codec and refusal suites need nothing. Its live suite runs
against a FreeIPA server the environment names: `TRUENAS_IPA_SERVER`, and
`TRUENAS_IPA_PASSWORD` for the administrator, `TRUENAS_IPA_ADMIN`, `admin`
unless set. `TRUENAS_IPA_ADDRESS` gives the server's address where its name
does not resolve here, and the suite then runs in a mount namespace whose
`/etc/hosts` maps the two, which needs root. As the administrator it adds
users in each state an account can be in and joins a host; as that host it
adds, keys and deletes its services, asks the KDC for S4U2Self tickets in
each user's name, and asks sssd, run with IPA's provider in an overlay over
`/` or the root file system `TRUENAS_IPA_SSSD_ROOT` names, about the users.
Every entry it writes is named `tnipa-` and the run's tag. It removes
what it wrote when it ends, and when it starts what an earlier run left,
once that is an hour old. It skips without a
server, and runs without the sssd part where
there is no sssd with its IPA provider; `TRUENAS_IPA_REQUIRE_SERVER=1` makes
any of that a failure. CI's `ipa` job installs a FreeIPA server in a container and runs the suite
against it with the gate set, and again under memcheck.

To run the suites under valgrind, as CI does:

```sh
memcheck="valgrind --error-exitcode=99 \
    --leak-check=full --errors-for-leak-kinds=definite --quiet --fair-sched=yes \
    --suppressions=$PWD/valgrind.supp --trace-children=yes \
    --trace-children-skip=*/krb5kdc,*/kadmind,*/kadmin.local,*/kdb5_util,*/kinit,*/slapd,*/slapadd,\
*/openssl,*/unshare,*/setpriv,*/net,*/pdbedit,*/ldbmodify,*/cc,*/python3"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$memcheck" \
    cargo test --workspace -- --skip samba_ad
```

`valgrind.supp` suppresses leaks inside a bound system library on paths the
binding cannot release. It covers three. One is in MIT libgssapi_krb5's credential acquisition, one in the
error state of the thread on which OpenSSL loads its configuration, and one in MIT's PKINIT plugin where it
fails to verify a KDC's certificate. Each entry is scoped to the library, so it can never mask a leak in this
workspace's own code.

`--trace-children=yes` follows the suites that re-execute their test
binary, such as the hermetic Kerberos and LDAP suites, which run each case
in a child of their own. The programs that the suites start and do not test
are skipped, since they are not memcheck-clean. The Samba AD suites are left
out, since their clients run under `unshare`, which memcheck does not
follow.

## License

`truenas_ad`, `truenas_ds_cache`, `truenas_ds_client`, `truenas_dsd`, `truenas_ipa`, `truenas_ldap` and
`truenas_netlogon` are GPL-3.0-or-later, see [`COPYING`](COPYING). The other crates
are MIT, see [`LICENSE`](LICENSE).
