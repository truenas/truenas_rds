# `truenas_testkit`

A test-only crate, which is not published. `check!` runs a step of a live suite and prints
`test <package>::<target>::<step> ... ok`, or `FAILED` with the panic resumed, as libtest prints a test.
`ignored!` prints a step or a suite that cannot run, with the reason, and `skipped` prints the test that the
calling thread runs, under the name that libtest gives the thread. The lines go to stderr past libtest's
capture, so a log shows them whether or not the test passes. `truenas_rds_common`'s loop suite prints its
skips the same way itself, since `truenas_testkit` as its dev-dependency would turn on its `event_loop`
feature in every build of its tests.

Nothing in the crate draws on the design of a GPL source, and it depends on no GPL crate. A helper that needs
`truenas_ldap` or `truenas_ds_cache` stays in its suite. The scrubbing allocators of `truenas_krb5`,
`truenas_ds_cache` and `truenas_ad` stay in their suites as well, because each checks a different thing and an
allocator needs `unsafe`, which the crate forbids.

## Helpers

- The crate also holds what more than one suite needs, so that no suite keeps a copy of its own.
- `skip!` skips a suite that cannot run, and fails it instead where its gate is `1`.
- Under the `event_loop` feature, `event_loop` makes the loops of `truenas_rds_common` for the tests of the
  clients and turns them until an answer comes. Where io_uring is unavailable it prints the test as skipped,
  and `TRUENAS_REQUIRE_IO_URING=1` turns the skip into a failure.
- `wait` waits two minutes for an answer, and `wait_within` as long as it is given.
- `turn_until` turns a loop until a test's condition holds, and `turn_until_with` until a condition on the
  loop does.
- `turn_for` turns a loop for a time.
- `held_loop` makes a loop of one place that a connection holds, for the tests of a client's wait for a place.
- `free_on_second_ask` sets an evictor on a loop that frees a place only when it is asked again, so a client's
  test shows that it asks at each wait.
- `kdc` runs a realm of MIT Kerberos of a test's own. Its KDC and kadmind listen on free ports of 127.0.0.1
  alone, each on its own port, and each start checks that a daemon refuses 127.0.0.2 over TCP and UDP. Each
  suite adds the principals that it needs. `Realm::run_child` runs the calling test again in a child under the
  realm, and the child must succeed. `Realm::silent_conf` writes a copy of the realm's configuration whose KDC
  refuses every request.
- `samba` provisions and runs a Samba AD DC in network, mount and PID namespaces of its own, and runs the
  suite's child inside them. Each suite fills the domain with the accounts that it needs.
- Under the `live` feature, `live` holds the run's tag, the test of a run's name, GeneralizedTime, random
  passwords from OpenSSL and the client certificates of the live suites.
- `compared` takes the entries that a suite holds to winbindd or sssd. Up to `TRUENAS_DS_COMPARE_LIMIT`
  entries, 5000 unless set, it takes all of them. Past it, it takes the run's own and an even sample of the
  rest, so a lab domain of many accounts stays quick, and `0` takes every entry for a run at scale.
- `verify_count` is the `verify` that has a build check as many users against the domain's daemon.
- A build or a refresh of the cache takes longer the larger the domain, so a suite waits
  `TRUENAS_DS_BUILD_LIMIT` seconds for one, 120 unless set, which the lab runs raise.
- A group of many members can take a DC longer than winbindd's own limits allow, so the Active Directory suite
  waits that long for an answer of winbindd and sets its member's `winbind request timeout` and `ldap timeout`
  to it.
- A page of a large domain can take a busy DC longer than the 60 seconds that a domain of the cache waits for
  an LDAP operation, so the suite gives its domains that limit as their `timeout` too.
- The tag is eight random digits from OpenSSL that the process makes once, so that runs at once against one
  server name nothing alike, even where their processes have the same id in pid namespaces of their own. It is
  short enough that every computer's name that a suite builds from it stays within the 15 characters of a
  NetBIOS name.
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
- `framed` serves a Unix socket whose messages come behind their length in four bytes. A test answers each
  message itself, on the connection that it came on, and the server counts the connections that it took.
- Under the `dsd` feature, `dsd` runs a scripted daemon over `framed` that speaks the protocol of
  `truenas_dsd_client` and keeps what it was asked. Its doc lists the names that have it refuse a request,
  leave one unanswered or answer one in another way. `truenas_dsd_client` takes the crate for its own suites
  and does not turn the feature on.
- `library` finds the shared library that the calling suite's package builds, puts it under its installed
  names, and compiles and runs a C program over it. cargo keeps each build of a package in a directory of its
  own, and the library is taken from the newest one that holds it. That is the run's own build unless another
  toolchain or a run over other packages has built the package since.
