# `truenas_rds_common`

MIT infrastructure that the crates share. [`event_loop`](src/event_loop.rs) is the loop of `truenas_ros`'s
io_uring client and its one constructor.

## The loop

- `new_loop` makes a loop that pairs no reply with a request, burns its buffers and takes a frame of up to
  `MESSAGE_MAX`, 256 MiB, which every protocol of the workspace needs. `truenas_ldap` asserts at compile time
  that its own `MESSAGE_MAX` fits within the loop's.
- `later` runs a callback on a later turn, so that no callback runs before the call that started it returns.
- `tcp` gives the address of a TCP connection.
- `random` gives bytes of `/dev/urandom`, which the loop reads a chunk at a time and keeps until they are
  given out.
- The loop is under the default `event_loop` feature, so a crate that needs only the SID takes no part of
  `truenas_ros`.
- A loop has one hook for its TLS handshakes, so the module keeps it for every client of the loop.
  `install_tls_handshakes` installs it before a connect with TLS, and `on_tls_handshake` registers the
  handshake that a connection runs on the pool and gives the `Handshake` through which its `Outcome` comes.
- The loop refuses a connection for which no handshake waits. The outcome is what the handshake gave, or
  `Outcome::Refused` with the error that says why no thread of the pool took it. The module keeps each
  handshake with its outcome until the outcome is taken, which forgets a handshake that still waits, or until
  `dial` forgets it as the connect that registered it ends. No client forgets a handshake itself.
- `tls_handshakes_waiting` counts the handshakes that are kept.
- A loop has one evictor as well, which frees a place for a connect that finds every connection of the loop in
  use. `set_evictor` sets it, and a later call replaces it. `truenas_ldap` sets its pools' eviction on each
  loop that a pool takes a request on.
- `make_room` asks the evictor and gives whether a place is being freed, or false where none is set.
- `dial` is the connect loop of every client but the resolver's TCP fallback. It tries a server's addresses in
  turn and gives the connection with the index of the address that took it, or the error of the last connect.
- A deadline gives each address but the last an equal share of what is left of it, and no more than the
  connect timeout, as `connect_share` gives it.
- A connect whose handshake gave an error or was refused ends the dial, and any other failure moves on to the
  next address.
- The dial's hook runs with each connect's id as the connect starts, and a client registers its handshake
  there.
- The dials of every client of a loop that find no place wait in one queue in the order that they came, and a
  dial that comes while others wait waits behind them. One timer tries the first again every 5 ms, since the
  loop of `truenas_ros` gives no notice when a place frees.
- `make_room` is asked as a dial begins to wait and each time that the first finds no place, so idle pooled
  connections cannot hold the loop's places past the budget of any client's wait. A wait that outlasts the
  dial's bound ends it with an error of kind `TimedOut`. `Dialing::set_wait` changes the bound.
- `Dialing::abandon` ends a dial without its callback. It takes the dial out of the queue, forgets the
  handshake of its connect in flight and closes the connection that the connect makes.

## Cancellation

- [`cancel`](src/cancel.rs) holds `uncancelled`, which runs a closure with the cancellation of its thread off
  and then gives the thread back the state that it had.
- A library that C calls must run whatever reaches a cancellation point of libc in it, such as the close of a
  socket. glibc ends a program whose cancellation unwinds through Rust code.
- It is the one module of the crate with `unsafe`. It declares `pthread_setcancelstate` itself, since the
  `libc` crate has no binding of it for Linux.

## Base64

- [`base64`](src/base64.rs) is the base64 of RFC 4648 §4, which LDIF carries. It decodes only the canonical
  encoding, padded to a multiple of four characters, with nothing outside the alphabet and the pad bits zero,
  as §3.3 and §3.5 let a decoder require.

## HTTP/1.1

- [`http`](src/http.rs) writes HTTP/1.1 requests and reads their responses as RFC 9112 has them, without I/O.
  A request refuses what would split it (§11.1), and the codec writes Host and Content-Length itself.
- `frame` delimits a response by the rules of §6.3 in their order, and refuses one whose length would be
  ambiguous or known only from the close, where one message could be read as two. It gives a response's length
  as soon as the Content-Length has come, so that a framer can have the loop read the rest at once.
- An HTTP/1.0 response with Transfer-Encoding is refused too, as §6.1 has its framing taken as faulty.
- The one transfer coding taken is chunked alone, which the codec removes, as §7.4 has a server send to a
  request without TE.
- A response's header section is held to 64 KiB, whether its end has come or not.
- A bare CR in any line but the content, a NUL in a field value (RFC 9110 §5.5), whitespace before the first
  field or before a colon, and a chunk size past what can be held are refused, and an obs-fold becomes a
  space.

## SIDs

- [`sid`](src/sid.rs) is the security identifier of [MS-DTYP] 2.4.2, the one SID type of the workspace, which
  `truenas_ad`, `truenas_ds_client` and `truenas_pac` re-export. It reads and writes the packet representation
  of 2.4.2.2 and the string format of 2.4.2.1.
- The grammar's quoted strings match in either case, as RFC 5234 §2.3 has every ABNF string do.
- A SID of no sub-authorities is taken, because the well-known SIDs of 2.4.2.4 include `S-1-5`.
- A number in a form that the grammar's notes rule out is refused, such as a leading zero or an authority
  below 2^32 in hexadecimal, so the strings of one SID differ only in case, and SIDs are compared as `Sid`
  values.

## Tests

- The unit tests hold the settings of a loop and the cancellation state of a thread in `uncancelled` and
  behind it. The suites of the libraries that C calls cancel a thread.
- [`tests/event_loop.rs`](tests/event_loop.rs) runs `later`, `random`, the evictor and `dial` on a loop. It
  needs io_uring, and `TRUENAS_REQUIRE_IO_URING=1` turns its skip into a failure. Its handshake tests need
  kernel TLS as well, and `TRUENAS_REQUIRE_KTLS=1` turns their skip into a failure.
- [`tests/sid.rs`](tests/sid.rs) follows [MS-DTYP] 2.4.2 section by section, and decodes every SID that one
  changed byte of the longest leaves.
- [`tests/base64.rs`](tests/base64.rs) holds base64 to the test vectors of RFC 4648 §10, and
  [`tests/http.rs`](tests/http.rs) the codec to RFC 9112 clause by clause.
- The loop's suite holds each connection to the handshake registered for it on its own socket. A connection
  whose handshake engages kernel TLS and gives `Ok` is kept, one whose handshake gives an error with the
  kernel's keys in place is refused, and the suite counts the handshakes that are kept. It holds `dial` to the
  asks of `make_room` at each wait, to the share of each address but the last, to the order of the dials that
  wait, of one client and of two, to the bound of a wait, to what an abandoned dial leaves and to a refused
  handshake that ends the walk.
