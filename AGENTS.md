# Working in this repo

This file holds the rules for the whole workspace. What a crate does, what it leaves to its consumer and what
its suites need are in the `AGENTS.md` beside its manifest.

- Read `crates/<name>/AGENTS.md` before you change a crate.
- Change that file in the same commit as the behaviour that it describes.
- A fact about one crate goes in its own file and not in this one.

## Layout

- [`truenas_ad`](crates/truenas_ad/AGENTS.md) is Active Directory's client side: the DC locator and its cache,
  accounts, groups and trusts, and joining a computer.
- [`truenas_dns`](crates/truenas_dns/AGENTS.md) is DNS lookups, a cache of them, and signed dynamic updates.
- [`truenas_ds_cache`](crates/truenas_ds_cache/AGENTS.md) keeps the users and groups of Active Directory,
  FreeIPA and LDAP domains in LMDB.
- [`truenas_ds_client`](crates/truenas_ds_client/AGENTS.md) speaks the client protocols of winbindd and sssd.
- [`truenas_dsd`](crates/truenas_dsd/AGENTS.md) is the daemon that keeps the cache of `truenas_ds_cache` up to
  date and answers for it over Unix sockets.
- [`truenas_dsd_capi`](crates/truenas_dsd_capi/AGENTS.md) is the client of that daemon for C and Python.
- [`truenas_dsd_client`](crates/truenas_dsd_client/AGENTS.md) is its client in Rust and the protocol of its
  requests.
- [`truenas_dsd_nss`](crates/truenas_dsd_nss/AGENTS.md) is its module for glibc's Name Service Switch.
- [`truenas_gssapi`](crates/truenas_gssapi/AGENTS.md) binds the system `libgssapi_krb5`.
- [`truenas_ipa`](crates/truenas_ipa/AGENTS.md) is FreeIPA's client side over LDAP and its JSON API.
- [`truenas_krb5`](crates/truenas_krb5/AGENTS.md) binds the system MIT `libkrb5`.
- [`truenas_ldap`](crates/truenas_ldap/AGENTS.md) is LDAP's client protocol, its SASL binds and a client on
  the loop.
- [`truenas_netlogon`](crates/truenas_netlogon/AGENTS.md) is Netlogon's secure channel to a DC and the PAC
  check over it.
- [`truenas_pac`](crates/truenas_pac/AGENTS.md) decodes the PAC of a Kerberos ticket.
- [`truenas_rds_common`](crates/truenas_rds_common/AGENTS.md) is what the crates share: the loop and its
  connects, base64, HTTP/1.1, SIDs and the guard of a thread's cancellation.
- [`truenas_testkit`](crates/truenas_testkit/AGENTS.md) is what the test suites share.
- [`valgrind.supp`](valgrind.supp) holds the memcheck suppressions.
- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs everything under Verification.

## Workspace

- This is a virtual workspace with no umbrella crate. Its members are the directories under `crates/`.
- A member takes another only where it builds on it, and a consumer depends on the ones it wants.
- Crate names use underscores.
- Edition 2024 and `rust-version = "1.100.1"` are set once in `[workspace.package]`, and members inherit both.
- Lints come from `[workspace.lints.rust]`, with `lints.workspace = true` in each member.
- `unsafe_code` is `deny`, not `forbid`, so an FFI crate can lift it per module with `#![allow(unsafe_code)]`.
  A crate with no FFI sets `#![forbid(unsafe_code)]` at its own root instead.
- Every `unsafe` block carries a `// SAFETY:` note naming the invariant it relies on.
- Each git dependency is pinned once, in `[workspace.dependencies]`, and `Cargo.lock` is committed.
- rustfmt uses `max_width = 110`.
- An application runs one loop per reactor thread. Each client in the workspace runs on a loop that its caller
  passes in, and no library makes a loop of its own.
- The loop and its constructor live in `truenas_rds_common`, and `truenas_dns` and `truenas_ldap` re-export
  them.
- Code that more than one crate needs and that no protocol owns lives in `truenas_rds_common`, or in
  `truenas_testkit` where only tests need it. Both are MIT, and nothing in either may draw on the design of a
  GPL source.
- Cryptography comes from OpenSSL, libkrb5 or libgssapi, and nothing in the workspace implements a primitive
  of its own. That covers hashes, MACs, ciphers, key derivation, signatures and the random bytes that a key or
  a password is made from.
- A format that the workspace defines for itself stays at version 1 until its first release. Changes to its
  layout before then do not change its version.

## Licensing

- `truenas_ad`, `truenas_ds_cache`, `truenas_ds_client`, `truenas_dsd`, `truenas_ipa`, `truenas_ldap` and
  `truenas_netlogon` are GPL-3.0-or-later, and each sets `license` in its own manifest. [`COPYING`](COPYING)
  holds the text.
- Their design draws on the sources of Samba and sssd, which are GPLv3. A file that takes code from either
  keeps that code's copyright lines.
- The other members are MIT and inherit `license.workspace = true`. [`LICENSE`](LICENSE) holds the text.
- An MIT crate does not depend on a GPL crate.
- Each source file, manifest and workflow opens with this two-line SPDX header, so the license and its holder
  travel with the file rather than only with the repository.

  ```rust
  // SPDX-FileCopyrightText: 2026 iXsystems, Inc, DBA TrueNAS
  // SPDX-License-Identifier: MIT
  ```

- A file of a GPL crate names `GPL-3.0-or-later` instead, and `#` replaces `//` in TOML, YAML and Python.
- The copyright line matches `LICENSE` verbatim. Keep the two in step.
- A new file gets the header when it is created.
- Prose files (`README.md`, `AGENTS.md`, `CLAUDE.md`), `LICENSE` and `COPYING` do not carry one.

## Documentation and comments

Rust source carries no comments apart from these:

- the SPDX header;
- the doc of each item that `missing_docs` requires one for, which is the public API and the root of each test
  suite;
- a `// SAFETY:` note on each `unsafe` block;
- in tests, the section of the specification that a test follows, and the names of the fields over bytes
  written out by hand.

Delete any other comment rather than reword it. The same holds for C and for Python, whose docs are the
docstrings of a module and of its public API. Manifests, workflows and `valgrind.supp` keep their comments
that say why something is there.

What remains is terse and factual. No marketing, no persuasion, no weighing the design against alternatives
that were not chosen.

- A doc says what the signature does not, such as the contract, the units and what is refused. It does not
  restate the item's name or type.
- State a constraint as a requirement, not as the consequence of violating it.
- A `// SAFETY:` note gives only the reason that the block is sound.
- Do not reference other repositories, earlier implementations, or defects in them. This is green-field code
  and reads as such.
- Do not name a consumer of the crate.
- Use plain words.
- Keep each thought in one complete sentence rather than breaking it into short sentences or fragments.
- Do not glue separate thoughts into one sentence with commas, colons or semicolons.
- Leave out asides, history and figures from a single run.
- Wrap code, comments and Markdown at 110 columns.

## Testing

- Cover the public API surface as closely as is reasonable.
- Test this workspace's own decisions, which are copying, lifetimes, locking, error classification and wire
  layout. Take the correctness of what it binds to or depends on as given.
- Expected values come from the specification, written out by hand. Do not capture them from a run of the
  implementation, since such a test only proves that the code still does what it did.
- A suite that can skip must be able to fail instead, under an environment variable that CI sets. A skip must
  never be able to read as a pass.
- A live suite runs its steps as the named checks of `truenas_testkit`, so that a log names each step that
  ran, failed or could not run.
- A step, a test or a suite that cannot run prints as `ignored` with its reason.
- A test that cannot run under memcheck asks `truenas_testkit::under_memcheck`, which panics where
  `TRUENAS_REQUIRE_NATIVE=1` says that the run is native. CI sets it in every job and step that runs tests
  without valgrind, so such a skip can fail.

## Memory safety

- Every crate runs its suites under valgrind memcheck in CI, through
  `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER`. A crate that forbids `unsafe` still runs the unsafe code of
  the standard library and of its dependencies, and a live suite drives the bindings along paths that their
  own suites do not.
- The two Samba AD suites are left out, since they run their clients under `unshare`, which memcheck does not
  follow. The Active Directory suites make the same calls in a child that it follows.
- Only `definite` leak kinds count as errors. A process-lifetime static is reported as possibly lost and is
  not one.
- `--trace-children=yes` follows a suite's re-executed children. The Kerberos and LDAP suites run their cases
  there, and the Active Directory suites make their calls there.
- `--trace-children-skip` names the programs that a suite starts and does not test, which are not
  memcheck-clean. They are the KDC and its admin tools, `kinit`, `slapd`, `slapadd`, `openssl`, `net`,
  `pdbedit` and `ldbmodify`, the `cc` of `truenas_dsd_capi`'s and `truenas_dsd_nss`'s suites, the `python3`
  of `truenas_dsd_capi`'s, and the `unshare` and `setpriv` that the directory suites start their daemons
  under.
- Valgrind runs one thread at a time, and `--fair-sched=yes` gives each thread its turn in order. Without it a
  thread can wait for seconds, so a scripted server would miss the timeout of the client on the loop that
  waits for it.

### Suppressions

- [`valgrind.supp`](valgrind.supp) suppresses leaks *inside* a bound system library on a path that the binding
  cannot release. There are three:
  - MIT libgssapi_krb5 abandons the principal it builds while acquiring a credential that then fails.
  - OpenSSL allocates the error state of the thread that loads its configuration on the process's first use.
    It is reported as lost on some runs where that thread is a worker of a loop's pool, as it is when
    `truenas_ds_cache`'s store hashes a name.
  - MIT's PKINIT client plugin abandons the store context and the certificate stack with which it failed to
    verify a KDC's certificate, which `truenas_krb5`'s refused PKINIT step meets.
- Each entry is scoped to the allocating library frame, so a leak in this workspace's own code cannot match
  one.
- A leak in a bound library on a path that the crate *can* release is the crate's to fix, not to suppress.

## Implementing a published standard

When a crate implements a specification:

- Fetch the specification and test against it clause by clause, with each test naming the section it comes
  from.
- Reproduce any worked example the document gives, byte for byte.
- Read the reference implementations for behaviour the document leaves open and for the error conventions they
  use. Record what they establish in the crate's documentation, not what they are called or where they live.

## Verification

Everything below must pass before a change lands. CI runs all of it.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
# Each crate alone, so that no other crate's features unify in.
for crate in truenas_rds_common truenas_dns truenas_ldap truenas_ad truenas_ipa truenas_netlogon; do
    cargo clippy -p $crate --no-default-features --lib --tests -- -D warnings
done
cargo doc --workspace --no-deps          # must be warning-free
ruff check crates/truenas_dsd_capi/python
ruff format --check crates/truenas_dsd_capi/python

# Each gate turns a skip into a failure.
export TRUENAS_REQUIRE_IO_URING=1 TRUENAS_REQUIRE_KTLS=1 \
    TRUENAS_KRB5_REQUIRE_KDC=1 TRUENAS_KRB5_REQUIRE_PLUGINS=1 TRUENAS_GSSAPI_REQUIRE_KDC=1 \
    TRUENAS_LDAP_REQUIRE_KDC=1 TRUENAS_LDAP_REQUIRE_KTLS=1 TRUENAS_LDAP_REQUIRE_SLAPD=1 \
    TRUENAS_DS_REQUIRE_KDC=1 TRUENAS_DS_REQUIRE_WINBINDD=1 TRUENAS_DS_REQUIRE_SSSD=1 \
    TRUENAS_DS_REQUIRE_AD=1 TRUENAS_DS_REQUIRE_AD_TRUST=1 TRUENAS_AD_REQUIRE_AD=1 TRUENAS_AD_REQUIRE_KDC=1 \
    TRUENAS_IPA_REQUIRE_SERVER=1 TRUENAS_IPA_REQUIRE_HTTPS=1 TRUENAS_DSD_REQUIRE_PYTHON=1

# These three gates are for a run without valgrind alone.
TRUENAS_REQUIRE_NATIVE=1 TRUENAS_DS_REQUIRE_SAMBA_AD=1 TRUENAS_AD_REQUIRE_SAMBA_AD=1 \
    cargo test --workspace

memcheck="valgrind --error-exitcode=99 \
    --leak-check=full --errors-for-leak-kinds=definite --quiet --fair-sched=yes \
    --suppressions=$PWD/valgrind.supp \
    --trace-children=yes \
    --trace-children-skip=*/krb5kdc,*/kadmind,*/kadmin.local,*/kdb5_util,*/kinit,*/slapd,*/slapadd,\
*/openssl,*/unshare,*/setpriv,*/net,*/pdbedit,*/ldbmodify,*/cc,*/python3"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$memcheck" cargo test --workspace -- --skip samba_ad
```

### What the build and the suites need

- The build needs `libkrb5-dev`, `liblmdb-dev`, `libssl-dev` and `pkg-config`, and reaches GitHub for the git
  dependencies unless they are fetched already.
- The suites that run a loop need io_uring. `truenas_dsd`'s suite also needs it to give the credentials and
  the pidfd of a Unix socket's peer, which Linux 6.18.16 and later do.
- The TLS cases of `truenas_ldap`'s client suite and `truenas_ipa`'s Negotiate suite need the kernel's `tls`
  module loaded and OpenSSL 3.2 or later. The kernel loads the module on demand only for a caller with
  `CAP_NET_ADMIN`.
- The suites backed by a KDC, that Negotiate suite among them, need the MIT KDC tools (`krb5-kdc`,
  `krb5-admin-server`, `krb5-user`). The PKINIT and KDC proxy steps of `truenas_krb5`'s need the library's
  plugins (`krb5-pkinit`, `krb5-k5tls`).
- `truenas_ldap`'s directory-backed suite needs `slapd`, `openssl`, those KDC tools, and
  `libsasl2-modules-gssapi-mit` for slapd's side of the GSSAPI binds.
- The Samba AD suites need `samba-ad-dc`, `samba-ad-provision` and `iproute2`.
- `truenas_ds_client`'s Active Directory suite needs `ldb-tools` where `TRUENAS_DS_AD_SAM_LDB` names a Samba
  DC's database, as in CI's Samba job.
- The live IPA suite needs a FreeIPA server and `openssl`. Its sssd part needs an sssd with IPA's provider and
  `libsasl2-modules-gssapi-mit`, with which that sssd binds.
- `truenas_dsd_capi`'s suites need the C compiler that rustc links with, and `python3` of version 3.13 or
  later. `truenas_dsd_nss`'s suite needs that compiler and glibc.
- The memcheck run needs `valgrind`, and the checks of the Python package need `ruff`.

### The gates of the live suites

- The directory-service gates are set in CI's `directory` job, a privileged Debian trixie container that
  carries the daemons. In the other jobs those suites skip.
- `TRUENAS_DS_REQUIRE_AD` and `TRUENAS_AD_REQUIRE_AD` need a domain controller that the environment names. The
  job provisions a Samba one on a loopback address before its tests, and a local run provisions one the same
  way or names another.
- `TRUENAS_DS_REQUIRE_AD_TRUST` needs a controller of a second domain that trusts the first. The job
  provisions one beside the first, makes a two-way forest trust between them, and points its nameserver at the
  second DC, which forwards what it does not hold to the first.
- `TRUENAS_IPA_REQUIRE_SERVER` needs a FreeIPA server and its administrator's password. CI's `ipa` job
  installs one from `quay.io/freeipa/freeipa-server` under rootful podman, as FreeIPA's own CI runs its
  servers, and runs the suite from a Debian trixie container beside it. A local run starts one the same way or
  names another, with an sssd that has IPA's provider:

  ```sh
  TRUENAS_IPA_SERVER=server.ipa.example TRUENAS_IPA_PASSWORD=... \
      TRUENAS_IPA_SSSD_ROOT=/path/to/an/unpacked/truenas/image \
      TRUENAS_IPA_REQUIRE_SERVER=1 cargo test -p truenas_ipa --test freeipa
  ```
