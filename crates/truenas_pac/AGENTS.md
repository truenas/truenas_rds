# `truenas_pac`

The PAC of a Kerberos ticket, [MS-PAC], decoded with no I/O. The crate forbids `unsafe` and links nothing, and
it is written from [MS-PAC], [MS-DTYP] and [MS-RPCE].

## The buffers and the logon information

- [`Pac::decode`](src/lib.rs) reads the buffers of 2.4.
- Each offset is a multiple of eight past the array, each buffer lies within the PAC, a type that it does not
  read is passed by, and a type that it reads appears once at most.
- [`logon`](src/logon.rs) reads the logon information of 2.5, which is NDR under type serialization version 1
  of [MS-RPCE] 2.2.6. It gives the token's SIDs in order: the user, the primary group, `GroupIds`, the extra
  SIDs under the D bit of `UserFlags`, and the resource groups under the H bit, each with its attributes and
  the field that it came from. A `UserId` of 0 makes the first extra SID the user.
- A count that disagrees with its array, a field that the flags say is empty, and a count past what remains
  are refused.
- The logon information's names are held to the lengths of [MS-DTYP] 2.3.10 and are not decoded, so a name
  need not be UTF-16.
- The UPN and DNS information of 2.10 and the client information of 2.7 decode too.
- `Sid` is the SID of `truenas_rds_common`, which the crate re-exports.
- Decoding checks no signature, so a PAC is decoded only once it has been verified.
- `Pac::member_sids` gives the SIDs that the member boundary of [MS-PAC] 4.1.2.2 keeps in the token of a
  member whose own account domain is given: it drops each SID of the AlwaysFilter class and each SID of the
  member's domain, and keeps the rest. A member grants nothing on `Pac::sids` without it.

## Logon times, delegation, devices and claims

- `Pac::logon_times` gives the `LogoffTime` and `KickOffTime` of the logon information, where
  0x7FFFFFFFFFFFFFFF is a time that never comes.
- [`delegation`](src/delegation.rs) reads the S4U_DELEGATION_INFO of 2.9.
- [`device`](src/device.rs) reads the PAC_DEVICE_INFO of 2.12, whose groups of other domains come last as
  `Origin::DomainGroup`, and `Pac::member_device_sids` holds them to the boundary that the user's SIDs meet.
- [`claims`](src/claims.rs) reads the client and device claims of 2.11 and 2.13, each a CLAIMS_SET_METADATA of
  [MS-ADTS] 2.2.18.8 whose claims set is compressed as 2.2.18.4 says.
- [`xca`](src/xca.rs) decompresses LZ77+Huffman, plain LZ77 and LZNT1 as [MS-XCA] 2.2, 2.4 and 2.5 give them.
- A claims buffer is decoded when it is asked for, so one that does not decode leaves the rest of the PAC
  usable.
- An empty claims buffer holds no claims, as a Windows KDC sends one.
- A compressed claims set may declare 16 MiB at most, and a larger one is refused before anything is
  decompressed. [MS-ADTS] 2.2.18.8 sets no bound on that size.
- A union's discriminant is on the wire as its 16-bit type.
- A Huffman block after the first begins at the byte after the last that the block before it read.
- The data must end with the end-of-data symbol, and no byte may follow it.
- A Huffman match length of 65536 or more once 3 is taken off follows its 255 as a two-byte 0 and four bytes,
  as [MS-XCA] 2.1.4.3 writes it.
- Every LZNT1 chunk before the last must hold 4096 bytes, as [MS-XCA] 2.5.3 has a compressor write them.

## What a server checks before the signature

- [`Signed::check`](src/signed.rs) holds a PAC to what a server checks before it verifies the server signature
  of 2.8.4.
- It requires one server signature, one KDC signature and one client information, and no two buffers may
  overlap.
- The server signature is of a type of 2.8, RFC 8009 or RFC 6803, and of that type's length.
- The KDC signature is made under the KDC's own key, of whatever type that key takes. A type of 2.8, RFC 8009
  or RFC 6803 holds it to that type's length, and an RODC adds its two-byte identifier after the signature.
  FreeIPA's KDC signs with cmac-camellia256.
- It gives the KDC signature and its type without an RODC's identifier, for the DC's check of [MS-APDS]
  3.2.5.5.
- The client information must give the ticket's client name and its time of authentication to the second.
- It gives the bytes that the server signature covers, with every byte after each signature's type zeroed.
- The keyed checksum is the Kerberos library's, under the server's key, so the crate stays free of crypto and
  of FFI.

## Tests

- [`tests/pac.rs`](tests/pac.rs) holds a logon information written out byte by byte, and builds the rest from
  the layouts of the sections that it names.
- [`tests/signed.rs`](tests/signed.rs) builds on the client information and server signature of the examples
  in 3.2 and 3.3. It holds each signature type to its RFC's number, enctype and length, and holds each refusal
  to its message.
- [`tests/claims.rs`](tests/claims.rs) holds a claims set written out byte by byte, with a claim of each type,
  a type that 2.2.18.2 does not define and both sources. It decodes the set under each compression, written by
  encoders of literals alone that follow [MS-XCA] 2.1, 2.3 and 2.5. A compressed set that declares more than
  16 MiB is refused before its match of 4 GiB is written.
- The unit tests of `xca` reproduce every example of [MS-XCA] 3 byte for byte, with a second Huffman block, a
  four-byte Huffman length, a shared length byte and a displacement that widens.
- [`tests/robustness.rs`](tests/robustness.rs) holds every truncation and byte flip of its corpus to `Ok` or
  `Err`, for both the decoder and the signed check, with the delegation and device information and claims in
  each compression among them, and counts past the input to a refusal.
- The Active Directory suite gets a ticket as alice for the suite's service and accepts it, against Samba in
  CI and the Windows lab. It holds the PAC's token to the DC's `tokenGroups`, with a group that holds alice
  through another and a domain-local group.
- The FreeIPA suite holds the PAC's user to alice's `ipaNTSecurityIdentifier`.
- A front end with protocol transition and constrained delegation to the suite's service then gets a ticket to
  it in alice's name. Its PAC verifies, names alice and carries SERVICE_ASSERTED_IDENTITY (S-1-18-2) in place
  of S-1-18-1, as [MS-SFU] 3.2.5.1.2 has it. Its delegation information names the suite's service as the
  target and the front end as the one service transited.
- The Active Directory suite of `truenas_ds_client` also adds a user named by a UPN of another name and a user
  with no UPN, holds `user_salt` to the salt that the KDC gives each, and gets each a ticket with a key under
  it.
