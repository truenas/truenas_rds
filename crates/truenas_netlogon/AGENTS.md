# `truenas_netlogon`

The secure channel of the Netlogon Remote Protocol to a DC, [MS-NRPC], and the PAC check that runs over it,
[MS-APDS] 3.2.5.5. The crate is GPL and forbids `unsafe`. It is written from [MS-NRPC], [MS-APDS], [MS-RPCE]
and the chapters of C706 on PDUs (12) and NDR (14). OpenSSL gives AES-128 in CFB8 mode, HMAC-SHA256 and,
through its legacy provider, MD4.

- [`ndr`](src/ndr.rs) writes and reads little-endian NDR 2.0. A union's discriminant and its arm each align to
  their own size, since NDR 2.0 does not align the union itself.
- [`pdu`](src/pdu.rs) builds and reads the connection-oriented PDUs of one fragment. A sealed request pads its
  stub to a multiple of 16 bytes before the sec_trailer, and a response's stub is what comes before the
  padding that its sec_trailer gives. A bind or a request longer than the 5840 bytes that the client offers is
  refused before it is built. A sealed request is held to the `max_recv_frag` of the server's bind_ack, as
  C706 §12.6.2 has it.
- [`epm`](src/epm.rs) asks the endpoint mapper for Netlogon's TCP port with a tower of five floors.
- [`nrpc`](src/nrpc.rs) holds the stubs of NetrServerReqChallenge, NetrServerAuthenticate3 and
  NetrLogonSamLogonEx at the generic level, the NL_AUTH_MESSAGE of the bind and the KERB_VERIFY_PAC_REQUEST of
  [MS-APDS] 2.2.4.1.
- [`schannel`](src/schannel.rs) holds the AES session key, the credentials and the NL_AUTH_SHA2_SIGNATURE that
  seals each PDU. Each end keeps one sequence number, which every message in either direction advances. A seal
  that fails leaves the message and the sequence number as they were. A token's sequence number and checksum
  are checked before its message is unsealed into the caller's buffer.

## The client

- The client asks for AES, secure RPC and generic pass-through, options W, Y and K of [MS-NRPC] 3.1.4.2, and
  it refuses a server that does not take all three or whose credential does not prove the session key. It
  offers AES alone, and the RC4 and DES of older DCs are not implemented.
- [`client::Channel`](src/client.rs) runs on a loop of `truenas_rds_common`. It maps the port, negotiates the
  session key on one connection and binds Netlogon's own security provider at the privacy level on a second,
  with header signing where the server offers it.
- The first connection goes to the addresses of the DC's name in their order until one takes it, and the
  others go to that address. Each address but the last has an equal share of what is left of the timeout to
  connect in.
- A connection dials through `dial` of `truenas_rds_common` with the opening's deadline, so it waits for one
  of the loop's to come free behind the dials of the loop that came before it.
- The client challenge and the confounder of each sealed request are random bytes from OpenSSL. The client
  challenge has a byte among its first five that none of the others repeats, which [MS-NRPC] 3.1.4.1 has a
  server require.
- The bind_ack of the sealed connection must carry Netlogon's provider at the privacy level under the bind's
  context, with a negotiate response of at least 12 bytes ([MS-NRPC] 3.3.4.1.4).
- One call runs at a time.
- The opening ends within the DC's timeout with the lookup of the DC's name, and each call ends within it as
  well.
- An opening that ends closes the connection that it was using and sends nothing more.
- A call longer than the DC's `max_recv_frag` is refused before it is sealed, and the channel goes on.
- A channel whose connection closed, whose call could not be sealed, or whose call ended without an answer
  that checks takes no more calls.
- Each call names the DC by its NetBIOS name, which NetrLogonSamLogonEx compares with the server's own, and a
  consumer takes it from the DC's ping.
- The data of the PAC check is encrypted under the session key, as [MS-NRPC] 3.4.5.3.2 requires once AES is
  negotiated.
- `Channel::verify_pac` takes a PAC that `truenas_pac`'s `Signed::check` held and whose server signature the
  caller verified. It gives whether the DC holds the PAC's KDC signature to be its own.
- STATUS_LOGON_FAILURE is the DC's refusal, and any other status is an error.
- An answer whose Authoritative is FALSE is `Error::NotAuthoritative` whatever its status, because [MS-NRPC]
  3.4.5.3.2 has the check made again later or at another DC. The channel goes on after it.
- The caller gives the machine account's NT hash, which the join knows.

## Tests

- [`tests/schannel.rs`](tests/schannel.rs) reproduces the sealed message of [MS-NRPC] 4.3 and its form with
  the header signed of 4.3.1 byte for byte, and the NT hash of 4.2.
- The AES session key has no vector in the document, so its test uses the formula as Python's `hashlib`
  computes it, and the expected credential and data come from `openssl enc`.
- [`tests/nrpc.rs`](tests/nrpc.rs), [`tests/pdu.rs`](tests/pdu.rs) and [`tests/epm.rs`](tests/epm.rs) hold
  each stub, PDU and tower written out by hand from the IDL and C706.
- [`tests/client.rs`](tests/client.rs) runs the channel against a scripted DC over loopback, which checks
  every byte that the client sends but the padding of a sealed stub, whose value [MS-RPCE] 2.2.2.11 leaves
  open. The DC holds the opnums and the endpoint mapper's interface to values written out by hand from
  [MS-NRPC] 3.5.4, [MS-RPCE] 2.2.1.2.5 and C706 Appendix O, and it builds the rest of what it expects with the
  encoders that those suites hold.
- The suite holds the client to each of its refusals: a credential that does not prove the key, an option that
  the server did not take, a status from NetrServerAuthenticate3, a bind without Netlogon's answer, a bind_ack
  under another provider, level or context, a call longer than the DC's fragment, a closed connection, a DC
  that does not answer, a second call while one runs, a seal that does not check and an answer that is not
  authoritative. It holds the opening to its timeout against a DC that does not answer, a DC that answers
  late, a lookup that does not end and a loop with no connection free. It holds the opening to the order of
  the name's addresses and to a loop of one connection.
- A seal that fails is shown in a child process whose OpenSSL has its null provider alone, where it changes
  nothing and closes the channel.
- The Active Directory suite of `truenas_ds_client` opens a channel for a computer of its own and has the DC
  check alice's PAC, against Samba in CI and the Windows lab. The DC holds the PAC's KDC signature to be its
  own, and it refuses the KDC signature of a PAC whose server signature changed.
