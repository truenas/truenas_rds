# `truenas_dsd_capi`

The client of `truenas_dsd` for C and Python. The crate is a C library over `truenas_dsd_client` and a Python
package over that library. The library decodes the daemon's answers, so neither C nor Python has a decoder of
its own. The crate is MIT and depends on no GPL crate.

- [`include/truenas_dsd_client.h`](include/truenas_dsd_client.h) is the header and documents the library.
- [`answer`](src/answer.rs) holds the structures of the answers and makes and frees them.
- [`calls`](src/calls.rs) holds the functions.
- [`python/truenas_dsd_client`](python/truenas_dsd_client/__init__.py) is the Python package, which needs
  Python 3.13 or later and no other package.

The functions stand in a crate of their own because every shared library that links them exports them.

## The library

- cargo builds `libtruenas_dsd_capi.so`. It is installed under its soname, `libtruenas_dsd_client.so.0`, and
  programs link it by `libtruenas_dsd_client.so`.
- The `0` stays until the first release. After that, a change to a structure or to a function that is there
  already takes the next number.
- cbindgen writes the header from `answer` and `calls` under [`cbindgen.toml`](cbindgen.toml), which also
  holds what the header says of every function at once.
- After a change to either, `TRUENAS_DSD_WRITE_HEADER=1 cargo test -p truenas_dsd_capi --test header` writes
  the header again.

### Answers

- An answer is one box that begins with the structure that C sees and owns the arrays and the block of texts
  that the structure points into. Its function frees the box.
- The block of texts is made in its full size before the first text goes in, so it never moves.
- A lookup gives the structure of a listing with one entry, so one set of functions reads and frees both.
- The gids of a user's groups are an answer of their own, whose box owns the array of the numbers.

### Failures

- A failure becomes an errno and a line of text, which the client keeps until its next failure. The errno of
  a failure of `truenas_dsd_client` is the one that its `Error::errno` gives. The header lists the errnos.
- A panic does not leave the library. The call gives `EIO`, and the panic's own message is on standard error.
- A call that fails sets its answer to NULL.
- A client is made of an empty path too, and each of its calls gives `EINVAL`, as those of
  `truenas_dsd_client` do.

### Processes and threads

- A child after `fork` may use its parent's client unless a call of it was under way at the fork.
- The library knows a child as `truenas_dsd_client` does, by its handler of `pthread_atfork` and by the pid.
  A child that libc's `fork` did not make and that has its parent's pid needs a client of its own.
- Each function that asks the daemon, and `dsd_client_free`, runs in `uncancelled` of `truenas_rds_common`,
  so a `pthread_cancel` acts once the function has returned. Any function that comes to reach a cancellation
  point of libc must run in it too. The others make a client, read its reason or free an answer, and reach
  none.

## The Python package

- [`_library`](python/truenas_dsd_client/_library.py) declares the header's structures and functions for
  `ctypes`, under their C names.
- [`client`](python/truenas_dsd_client/client.py) is the `Client` and what it gives, which are named tuples.
- The library is loaded by its soname as the first `Client` is made, so the package can be imported without
  it.
- `ctypes` cuts a text at a NUL and a number to its lowest 32 bits, so the package refuses both itself.
- `ctypes` lets other threads run during a call, and a lock keeps the calls of one client apart.
- A child of a fork may find that lock held by a thread that it does not have. Its client then begins anew
  with a lock and a client of the library of its own, and the old ones are left as they are.
- A client that is garbage is closed. One that is left when the interpreter exits is not, because a thread may
  still be in a call of it.
- [`ruff.toml`](python/ruff.toml) holds the rules that CI's `lint` job checks the package under.

## Tests

- [`tests/header.rs`](tests/header.rs) holds the header to the source.
- [`tests/calls.rs`](tests/calls.rs) compiles [`tests/calls.c`](tests/calls.c) with the C compiler, links it
  with the library and runs its cases, which call every function.
- [`tests/python.rs`](tests/python.rs) runs the package's own suite, [`python/tests`](python/tests). It skips
  without a `python3` of version 3.13 or later, and `TRUENAS_DSD_REQUIRE_PYTHON=1` turns that into a failure.
- [`test_library.py`](python/tests/test_library.py) holds the declarations for `ctypes` to the header, and
  [`test_client.py`](python/tests/test_client.py) covers the client.
- Both run against the scripted `dsd::Daemon` of `truenas_testkit`, whose doc says what it answers, and over
  the library under its installed names, which `truenas_testkit::library` gives it.
- The case of the cancelled thread has a cancellation pending while it makes a call that cannot connect and
  one that is answered, and while it frees both clients. It must come back from each.
- Under memcheck the C program runs under valgrind too. The compiler and Python do not.
