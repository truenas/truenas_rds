# `truenas_dsd_client`

The protocol of `truenas_dsd`'s request socket and a client of it. The daemon takes the messages from this
crate, so that both ends speak from one definition. The crate is MIT and depends on no GPL crate, and a
program that asks the daemon takes nothing else of it.

- [`truenas_dsd.x`](truenas_dsd.x) is the protocol in the language of RFC 4506, and its text is part of the
  doc of `wire`.
- [`wire`](src/wire.rs) holds the messages in Rust, encodes and decodes them, and writes a page an entry at a
  time.
- [`client`](src/client.rs) is the blocking client.
- [`link`](src/link.rs) is one connection and the wait on it.
- [`fork`](src/fork.rs) knows a child of a `fork` from its parent.
- [`error`](src/error.rs) is why a call gave no answer.

## The protocol

- A message is XDR behind its length in four bytes, which do not count themselves.
- It begins with the version of the protocol and an id in every version, so that a daemon refuses a request
  of a version that it does not speak under its id.
- A request takes at most 64 KiB, and the client does not send a longer one.
- A reply takes at most 64 MiB. The daemon refuses a request whose answer would take more as `DSD_TOO_LARGE`,
  and the client takes no longer reply.
- `PageWriter` takes no entry with which its reply would pass 64 MiB once the entry's name is its `next`.
- What an entry lacks in the directory is an absent text and not an empty one.
- `DSD_USER_GIDS` takes the key of a user and gives the gids of the user's groups. The gid of the primary
  group is the first, and the gids of the other groups that list the user follow it in rising order. They
  are absent where no domain has the user.
- The daemon may hold a `DSD_USER`, a `DSD_GROUP` or a `DSD_USER_GIDS` that finds nothing while a run of its
  own asks the directory, and it refuses one as `DSD_UNASKED` where no run has done so in time. A user or a
  group that is absent in an answer was absent when a run last asked.
- `wire::decode` is strict. It refuses padding that is not zero, a boolean other than 0 and 1, a text that
  holds a NUL or is not UTF-8, and bytes behind the message.
- A change of the protocol goes into `truenas_dsd.x`, `wire`, and the bytes of the tests together. The
  version stays at 1 until the first release.

## The client

- A client asks one thing at a time and waits for the answer. The texts of an answer borrow from the client
  until its next call, and it copies none of them.
- It connects at its first call and keeps the connection, which the daemon closes once it has been idle for a
  while or where it needs the place for another.
- The connection takes no descriptor below 3. The kernel gives a new socket the lowest descriptor that is
  free, so in a program that has closed a standard one the client moves the socket before it connects.
- A request is sent a second time only where the daemon closed a kept connection before any of the reply came,
  and then on a new connection. Every request reads and changes nothing, so a second one does no harm.
- A connection stays only behind a reply to the request that was asked. After any other end of a call the next
  one connects again, so a late reply is never taken for the answer to another request.
- A child after `fork` does not use its parent's connection. It closes its own copy of the descriptor and
  connects again.
- The client knows a child of libc's `fork` by a handler of `pthread_atfork`, which it registers before its
  first connection, and any other child by its pid.
- The handler adds to an atomic number and does nothing else. A connection is its process's own while that
  number and the pid are the ones that it was opened under.
- Nothing that concerns a fork takes a lock or a `Once`, because one that another thread holds at a `fork`
  stays held in the child. Two threads that connect first at once may both register the handler, and each
  fork then adds two.
- Each object that links the crate has a handler and a number of its own, and glibc drops a handler when it
  unloads the object that registered it.
- The handler does not run in a child of `vfork` or of a `clone` of the caller's own. Such a child that has
  its parent's pid needs a client of its own, and a `clone` into a new PID namespace makes one where its
  parent is pid 1 of its own.
- A call of a client whose path is empty fails with `EINVAL`. The address of an empty path is that of the
  abstract socket with the empty name, which any user can bind.
- The timeout bounds a whole call, with its connect and every wait, and the time that the daemon holds a
  lookup is part of it. The client keeps the socket's own timeouts within a millisecond of what is left, so a
  call that follows another at once sets neither. A timeout of zero ends every call at once.
- A socket's timeout is set in whole milliseconds. The kernel refuses one whose microseconds come to a
  million, which is where rounding the last of a second up leads.
- A signal does not end a call, and a daemon that is gone does not raise SIGPIPE.
- `Error::errno` is the one table of the errnos that stand for the errors, for a caller that reports a failure
  as a number.

The client believes whoever listens at its path and does not check who that is. The path must be one where no
user but the daemon's own and root can put a socket, as `/run/truenas_dsd` is. The reason is that the safe
call for a peer's credentials takes a pid of zero as never given, and the kernel gives it for a peer outside
the caller's PID namespace.

## Tests

- [`tests/wire.rs`](tests/wire.rs) holds each message to bytes written out by hand from `truenas_dsd.x`, and
  a page to the longest reply.
- [`tests/client.rs`](tests/client.rs) runs the client against `framed::Server` of `truenas_testkit`. It
  covers what each call asks and gives, replies in pieces, cut off, too late or to another request, when the
  client connects, an empty path, the bound on a call's time, and each error.
- [`tests/process.rs`](tests/process.rs) covers a child after `fork`, a signal during a call and a process
  that has closed its standard descriptors.
- The unit test of [`fork`](src/fork.rs) covers a child of `fork` that has its parent's pid.
- Those two files are the ones with `unsafe`, for the calls of libc.
- The unit tests of [`link`](src/link.rs) cover a wait in whole milliseconds and a socket that is moved, which
  stays close-on-exec.
- The suites need no daemon. `truenas_dsd`'s own suite runs this client against the daemon.
