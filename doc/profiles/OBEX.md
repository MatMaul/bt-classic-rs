# OBEX, GOEP, and BIP (`bt-classic-obex`)

The crate provides the OBEX/GOEP session layer and BIP Image Pull client/server
used by AVRCP 1.6 cover art: header and packet codecs, the session over L2CAP,
Single Response Mode, image-properties parsing, and BIP Imaging Responder SDP
records.

## Session

- OBEX session over L2CAP. RFCOMM is the other OBEX bearer in the profiles, but
  the shared session currently implements the L2CAP bearer only; an SDP record
  that advertises RFCOMM only is not usable.
- Operations: CONNECT, DISCONNECT, GET, ABORT, and the subset of PUT/SETPATH
  needed for interoperability.
- Headers: Name, Type, Length, Body/EndOfBody, ConnectionId,
  ApplicationParameters, SRM/SRMP, image handle (`0x30`), image descriptor
  (`0x71`), and target UUID.
- `ObexSession::get_with` and `respond_with` accept a generic
  `GetRequest`/`ResponseSpec` so profiles such as PBAP can add a `Name` or
  ApplicationParameters header without another session implementation.
- Single Response Mode is supported when negotiated; otherwise use normal GET
  continuation.
- Bounded state: header parser, object buffer, and per-connection queues all
  have compile-time limits. Large images are streamed, not buffered whole.
- Security: cover art requires an authenticated/encrypted link.

## BIP Image Pull

- BIP Image Pull client: connect to the BIP/Imaging Responder service, request
  image properties (`x-bt/img-properties`), images (`x-bt/img-img`), and linked
  thumbnails (`x-bt/img-thm`).
- BIP Image Pull server: answer CONNECT/GET, expose image properties and image
  bytes, and stream large objects in bounded chunks.
- Cover Art OBEX target UUID: `7163DD54-4A7E-11E2-B47C-0050C2490048`.

## Service records

`bt-classic-obex::sdp` provides BIP Imaging Responder records and discovery.
Publish a BIP/Imaging Responder record when the target provides cover art:

- `ServiceClassIDList` contains Basic Imaging Profile (`0x111A`) and Imaging
  Responder (`0x111B`) as appropriate.
- `ProtocolDescriptorList` contains L2CAP + OBEX.
- `BluetoothProfileDescriptorList` contains BIP with the supported version.
- Advertise the OBEX-over-L2CAP PSM through the `GoepL2capPsm` attribute
  (`0x0200`) or through the AVRCP cover-art protocol descriptor, matching the
  peer convention.
- The AVRCP target's `GetElementAttributes` response for `DefaultCoverArt`
  returns the image handle used by BIP Image Pull.

## Known pitfalls

- **OBEX CONNECT and Who:** when a CONNECT request carries a `Target` header,
  the CONNECT response must echo the same UUID in `Who`, in addition to the
  `ConnectionId` header. Zephyr's OBEX client rejects a response without it.
- **OBEX server teardown:** after answering an OBEX `DISCONNECT`, the server
  closes the L2CAP channel. Signaling PDUs are emitted before queued ACL data,
  so the Disconnection Request can overtake the OBEX response at the peer. Do
  not make the peer's OBEX disconnect callback the only path that tears down a
  higher layer (AVRCP); drive that teardown explicitly as well.
- **OBEX header encoding:** the two high bits of the header identifier select
  UTF-16BE (2-octet length), byte sequence (2-octet length), one-octet value,
  or four-octet value. The constants in `bt-classic-obex::header::id` are the
  complete wire identifiers. Unicode strings include a trailing NUL; `Type`
  is a NUL-terminated byte string.
- **BIP image handles:** AVRCP 1.6 cover-art handles are seven-character ASCII
  strings, not 16-octet binary values. They travel in the BIP `ImageHandle`
  header (`0x30`, UTF-16BE) and the image descriptor uses `0x71`.
- **OBEX SRM:** a client requests single-response mode with the `SRM` header;
  a server confirms it in the first response and may then stream `Continue`
  responses without further `GET` requests. Without SRM, the client sends a
  bare `GET` after each `Continue`. Do not send multiple unconfirmed responses.
- **OBEX packet boundary:** one L2CAP SDU carries one complete OBEX packet.
  `ObexSession` returns `Malformed` for a declared length that does not match
  the SDU; it never treats a trailing partial frame as valid.
- **OBEX connection ID:** the server picks the OBEX `ConnectionId` from its
  L2CAP channel identifier. Include it in every request and response after
  `CONNECT`; clients accept peers that omit it.
- **OBEX MOPL and L2CAP MTU:** a peer may advertise an OBEX MOPL larger than
  its L2CAP receive MTU. Android and iOS do this routinely. `ObexSession`
  clamps `peer_max_packet` to the negotiated MTU and bounds every outgoing
  packet with `outgoing_max_packet()`; without that check `Stack::l2cap_send`
  rejects the SDU after the OBEX layer has accepted it, so chunk larger
  objects to `outgoing_max_packet()`.
