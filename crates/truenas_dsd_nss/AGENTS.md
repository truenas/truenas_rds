# `truenas_dsd_nss`

The module of `truenas_dsd` for glibc's Name Service Switch. It answers the `passwd`, `group` and `initgroups`
databases from the daemon's request socket, over `truenas_dsd_client`. The crate is MIT and depends on no GPL
crate, since every process that looks a user up loads it.

- [`module`](src/module.rs) holds the functions that glibc calls.
- [`ask`](src/ask.rs) asks the daemon and says what a failure of the client is to glibc.
- [`entry`](src/entry.rs) holds a user or a group as the module keeps one, and [`fill`](src/fill.rs) writes
  one into the structure and the buffer of a caller.
- [`local`](src/local.rs) reads `/etc/passwd`.
- [`state`](src/state.rs) holds what a thread keeps between two calls.

## The library

- cargo builds `libtruenas_dsd_nss.so`. It is installed under its soname, `libnss_truenas_dsd.so.2`, which is
  the name that glibc loads for the service `truenas_dsd`.
- It exports the eleven functions of the three databases and `truenas_dsd_nss_socket`.
- The daemon's socket is the one of `truenas_dsd_client::SOCKET`. The module reads no configuration and no
  environment variable, because a program that runs with more rights than its user loads it too.
- `truenas_dsd_nss_socket` holds another path for a test. Only code inside the process can set it.

## What is left to the host

- The crate installs nothing. The library must stand under its soname where glibc looks for its modules.
- `nsswitch.conf` must name `truenas_dsd` behind `files` on its `passwd` and `group` lines, so a local
  account is never looked up in the directory.
- An `initgroups` line must read `files [SUCCESS=continue] truenas_dsd`, so that a directory user whom a
  group of `/etc/group` lists gets the gids of the module too. A file without that line needs nothing more,
  since glibc then asks every service of its `group` line.
- The module serves every entry that the daemon gives. Which ids and names a directory may bring is the
  cache's to say.
- A program that is confined, by AppArmor or otherwise, must be let to connect to the daemon's socket.

## Lookups

- Each lookup and each page of a listing makes a client, asks once and drops it, so no descriptor stays open
  in the program between two calls.
- A call takes 10 seconds at most. The daemon's `--miss-wait` must stay under that.
- The crate's doc has the table of what each answer of the daemon is to glibc.
- `DSD_UNAVAILABLE`, `DSD_STOPPING` and `DSD_UNASKED` are `NSS_STATUS_TRYAGAIN` with `EAGAIN`, so a caller
  can tell a user that the daemon cannot answer for now from one that no domain has.
- A user's password and a group's are `*`.
- A buffer that is too small is left as it was.
- A group that a buffer was too small for is kept for the thread's next call for the same name or gid, for 10
  seconds at most, so glibc's larger buffers do not ask the daemon again. Any other call for a group drops
  it. Users are not kept.
- A kept group that is not asked for again stays in the thread's memory until the thread's next call for a
  group, or until the thread ends.
- The array of a group's members stands behind the texts in the caller's buffer, at the next address that a
  pointer may have.

## Listings

- A listing belongs to the thread that asks for it. It keeps one page of the daemon's and the name behind
  which the next page begins.
- `setpwent` and `endpwent` both forget the listing, and a `getpwent_r` without either begins one. The group
  functions do the same.
- A page that cannot be had leaves the listing where it is, so the next call asks for that page again.
- The module lists every user and every group of the cache. It has no switch that turns listings off.

## A user's groups

- `initgroups_dyn` asks for `DSD_USER_GIDS` by name and adds each gid but the one that its caller passes.
- The list grows as glibc's own modules grow it. It doubles when it is full, it never passes a limit that is
  more than 0, and it is given back as it stands where no memory is left.
- A user of `/etc/passwd` is not asked for, so the login of a local user neither waits for the daemon nor
  starts a refresh. Such a user gets no gid from the module, whatever account of a directory has the same
  name.

## Inside another program

- No panic leaves the module. The call gives `NSS_STATUS_UNAVAIL` with `EIO`, and a hook keeps the panic's
  message from standard error.
- The library must be built with panics that unwind, and the crate does not compile otherwise.
- Each call runs in `uncancelled` of `truenas_rds_common`, so a `pthread_cancel` acts once the call has
  returned.
- What a thread keeps is in thread-local storage, which the thread frees as it ends.
- A call that does not panic takes no lock of the module's own, so a child after `fork` can call the module
  whatever the other threads of its parent were doing. The process's first call is the one exception, since
  it sets the panic hook under the lock that Rust's runtime keeps for it.
- A child knows its parent's listing and goes on from its place in the page.
- The client grows its buffer for a reply to the size that the daemon names, up to `DSD_REPLY_MAX`, and the
  process aborts where that memory cannot be had.

## Tests

- The unit tests cover the texts of an entry, both structures in a buffer of the exact size and of one byte
  less, the array of members from each of the eight offsets of a buffer, the list of gids as it grows, the
  users of a `passwd` file, what each failure of the client is to the module, and what glibc is told of each
  failure.
- [`tests/exports.rs`](tests/exports.rs) reads the built library as an ELF file and holds its soname and its
  exported symbols to lists written out by hand, so a symbol that a dependency exports cannot reach every
  process unseen.
- [`tests/nss.rs`](tests/nss.rs) compiles [`tests/nss.c`](tests/nss.c) with the C compiler and runs its cases.
  The program makes the module the one service of the three databases with `__nss_configure_lookup`, so it
  needs no `nsswitch.conf` and no rights, and it calls glibc's own functions.
- The cases run against the scripted `dsd::Daemon` of `truenas_testkit`, whose doc says what it answers, with
  a group of 20,000 members beside its own, and over the library under its soname, which
  `truenas_testkit::library` gives it.
- That daemon keeps what it was asked, and each test holds the requests of its case to a list written out by
  hand. That shows that a group is asked for once however often glibc comes back with a larger buffer, that a
  page is, and that `root` is not asked for. Each request must also have come over a connection of its own.
- The program counts its open sockets before and after its case, which holds the module to leaving none open.
- The case of the daemon that does not answer takes the 10 seconds of the module's limit.
- The case of the cancelled thread calls the module's own function and not glibc's, so that the module alone
  stands between the cancellation and the answer.
- That case loads `libgcc_s.so.1` while its process has one thread. glibc loads the library for a process's
  first cancellation, and its loader abandons a list of its own where a second thread exists by then, which
  memcheck reports as lost.
- Under memcheck the C program runs under valgrind too. The compiler does not.
- The suites need the C compiler that rustc links with, and a `root` in `/etc/passwd`.
- No test makes the module panic, so the hook that keeps a panic's message from standard error is not run by
  one. A unit test holds what a call gives after a panic.
