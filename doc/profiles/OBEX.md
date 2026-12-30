# OBEX, GOEP, and BIP (`bt-classic-obex`)

The crate provides a transport-neutral OBEX/GOEP protocol core, thin L2CAP
and RFCOMM transports, and the BIP Image Pull client/server used by AVRCP 1.6
cover art. MAP is built on this core. The split keeps OPP, FTP, and SYNC from
duplicating OBEX operation, continuation, SRM, and timeout logic.

## Layers

- `protocol` — the pure `ObexSession` state machine. It owns CONNECT,
  DISCONNECT, GET, PUT, ABORT, and SETPATH, headers, application parameters,
  body streaming, client operation tracking, continuation, SRM/SRMP, and
  protocol errors. It has no `ChannelId`, `ConnHandle`, L2CAP action, RFCOMM
  session, or SDP state.
- `l2cap` — `ObexL2capTransport`, the L2CAP transport. It owns PSM/MTU
  policy, security gating, and the connect/accept/listen/disconnect lifecycle,
  but not the `ObexSession`. One complete L2CAP SDU is one OBEX packet.
- `rfcomm` — `ObexRfcommTransport`, the RFCOMM transport. It owns stream
  reassembly, its server channel, security gating, and RFCOMM actions. It does
  not own an `RfcommSession` or an `ObexSession`.
- `action` — `ObexAction`, `RfcommObexAction`, and `ObexActionSource`.
- `bip` — BIP Image Pull helpers on the L2CAP adapter.
- `sdp` — bearer-aware OBEX records, the BIP probe descriptor, and the
  `ObexDiscovery` compatibility wrapper.

`ObexConfig` contains only bearer-neutral policy: the OBEX target UUID, SRM,
maximum packet size, and response timeout. L2CAP PSM/MTU/security policy
belongs to `ObexL2capConfig`; the RFCOMM server channel and security policy
belong to `ObexRfcommConfig`. Service discovery is not adapter policy: a client
facade owns a core `SdpProbe` built from its descriptor and passes the selected
PSM or server channel to `connect_direct` or `connect_channel`.

## Protocol core

```rust
pub struct ObexSession<const PACKET, const BODY, const EVENTS, const OUT>;

impl ObexSession<...> {
    pub fn new(role: ObexRole, config: ObexConfig) -> Result<Self, Error>;
    pub fn connected(&mut self, now: Instant, connection_id_hint: u32);
    pub fn received(&mut self, now: Instant, packet: &[u8]) -> Result<(), Error>;
    pub fn disconnected(&mut self, now: Instant, reason: DisconnectReason);
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn poll_packet(&mut self) -> Option<&[u8]>;
    pub fn poll_event(&mut self) -> Option<ObexEvent<'_>>;
    pub fn next_deadline(&self) -> Option<Instant>;
}
```

- The core receives exactly one complete OBEX packet per `received` call.
  `Message::parse` rejects a declared length that does not match the packet;
  malformed headers and oversized bodies are reported, never panicked.
- A server uses `connection_id_hint` as its OBEX `ConnectionId`; an L2CAP
  adapter passes the channel identifier and an RFCOMM adapter passes the DLCI.
  A client adopts the peer's `ConnectionId` from the CONNECT response.
- `set_bearer_max_packet` bounds outgoing packets by an L2CAP MTU. RFCOMM leaves
  it unset because the byte stream has no SDU limit.
- `poll_packet` yields a complete outbound packet borrowed until the next poll.
  `current_packet`/`packet_delivered` let the RFCOMM adapter retry the same
  packet without loss or duplication. `take_disconnect` is only true after the
  outbound queue has drained, so a final response reaches the peer first.
- Time comes only from the caller. `Instant::reached` makes deadline checks
  wrap-safe.

## L2CAP transport

`ObexL2capTransport` is a transport, not a client. It owns PSM/MTU policy,
`register_psms`, security gating, the connect/accept/listen/disconnect
lifecycle, and the explicit `connect_direct` path for an already-known PSM. It
feeds each SDU to `ObexSession::received` and maps `poll_packet` to
`L2capAction::Send`; every protocol operation takes `&mut ObexSession`.
`disconnect` closes the channel after the queued packets have left. An ERTM peer
that is not ready delays that, and also the rejection of a second channel. An
application that cannot wait ends the ACL link.
A client that needs SDP discovery owns a core `SdpProbe` and calls
`connect_direct` with the PSM it selects.

## RFCOMM transport and sharing

`ObexRfcommTransport` consumes `RfcommEvent` and returns `ObexAction::Rfcomm`
values. The application owns **one** `RfcommSession` per ACL link and shares it
with SPP, HFP, PBAP, and MAP. This is the required composition model; the OBEX
transport never creates a private multiplexer. Events for DLCIs or server
channels owned by another profile are ignored.

`RfcommObexAction` contains `Listen`, `Connect`, `Accept`, `Reject`, `Send`, and
`Disconnect`. Apply it to the shared session with
`RfcommObexAction::apply`. `ObexActionSource` lets a composed facade queue both
SDP/L2CAP and RFCOMM actions. `ObexProfile` bundles it with the common core
lifecycle (`CoreEventHandler`, `Registrar`, and `Timeline`), so a driver can
register, route, time, and service an OBEX facade the same way it services a
core-action profile. `bt_classic_embassy::Actions::drive_obex` applies the queue
to the stack and the shared RFCOMM session in a single loop.

### Framing

RFCOMM is a byte stream. `RfcommEvent::Data` may contain part of one packet,
one packet, or several coalesced packets. The adapter:

- appends bytes to a reassembly buffer bounded by the configured OBEX packet
  limit;
- reads the three-octet big-endian packet length;
- consumes only complete packets, looping when one event contains several;
- holds partial headers and bodies until more bytes arrive;
- clears the stream and reports `Error::Malformed` for a length below three,
  above the configured maximum, or beyond the buffer.

A disconnect or link loss mid-packet resets the reassembly buffer and session
state; it never emits a truncated packet.

### Flow control

Each complete OBEX packet is queued once. `poll_action` returns a `Send`; if
RFCOMM returns `WouldBlock` (no credits, aggregate flow control off, or no TX
space), call `ObexRfcommTransport::send_complete(Err(WouldBlock))`. The packet stays
queued and the same bytes are returned on the next poll. Call
`send_complete(Ok(()))` after a successful send. A different RFCOMM error drops
that packet and reports it; RFCOMM lifecycle/send actions must be delivered
before polling the adapter again.

## SDP and bearer discovery

`bt-classic-obex::sdp` normalises the bearer layout of a service record:

- L2CAP + OBEX (`ProtocolDescriptorList`, or a `GoepL2capPsm` attribute);
- RFCOMM + OBEX (`L2CAP PSM 0x0003` + `RFCOMM` server channel + `OBEX`);
- both bearers through either a second record or an
  `AdditionalProtocolDescriptorList`.

`BearerInfo` extracts both options. `BearerPreference::PreferL2cap` is the
default and falls back to RFCOMM; `PreferRfcomm`, `L2capOnly`, and
`RfcommOnly` are also available. A record whose L2CAP entry is the RFCOMM
multiplexer PSM is not treated as an OBEX L2CAP bearer.

Client-side discovery is driven by the core declarative probe: each profile
client owns an `SdpProbe` built from a descriptor that declares its search
pattern, requested attributes, maximum response size, and record decoder (with
the client's `BearerPreference` as the decoding context). `SdpProbe` drives
connect/search/continue/disconnect and yields `L2capAction` values, preserving
owner routing, one-client-per-link queueing, and deferred retry through
`PendingActions`. Each client feeds the probe core events and polls it before
its bearer adapter. The adapters carry no discovery state, so a server pays
nothing for a feature it never uses. `ObexDiscovery<T>` remains as a
compatibility wrapper for the runtime-pattern API.

## BIP Image Pull

- BIP Image Pull client: connect to the BIP/Imaging Responder service, request
  image properties (`x-bt/img-properties`), images (`x-bt/img-img`), and linked
  thumbnails (`x-bt/img-thm`). `BipClient::new` takes a `BipClientConfig` that
  carries the L2CAP policy, the discovery UUID, and `sdp_max_bytes`; `connect`
  runs SDP and `connect_direct` skips it.
- BIP Image Pull server: answer CONNECT/GET, expose image properties and image
  bytes, and stream large objects in bounded chunks.
- Cover Art OBEX target UUID: `7163DD54-4A7E-11E2-B47C-0050C2490048`.
- BIP helpers use the L2CAP adapter. RFCOMM BIP records are available for peers
  that advertise them, but AVRCP cover art remains L2CAP-based.

## Service records

`bt-classic-obex::sdp` provides L2CAP, RFCOMM, and discovery helpers for BIP.
Publish a BIP/Imaging Responder record when the target provides cover art;
`bip_imaging_responder_record!` accepts an optional `name: b"..."` override.
`SERVICE_NAME` and `GOEP_L2CAP_PSM` are re-exported from
`bt_classic_core::sdp`.

- `ServiceClassIDList` contains Basic Imaging Profile (`0x111A`) and Imaging
  Responder (`0x111B`) as appropriate.
- `ProtocolDescriptorList` contains L2CAP + OBEX (and/or the RFCOMM protocol
  descriptors).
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
  closes the bearer. Signaling PDUs are emitted before queued ACL data, so the
  Disconnection Request can overtake the OBEX response at the peer. Do not make
  the peer's OBEX disconnect callback the only path that tears down a higher
  layer (AVRCP); drive that teardown explicitly as well.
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
- **Packet boundary:** one L2CAP SDU carries one complete OBEX packet. RFCOMM
  is a byte stream and must be reassembled by the 3-byte OBEX length before the
  core sees it. The pure core never treats a trailing partial frame as valid.
- **OBEX connection ID:** the server picks the OBEX `ConnectionId` from its
  bearer hint (L2CAP channel identifier or RFCOMM DLCI). Include it in every
  request and response after `CONNECT`; clients accept peers that omit it.
- **OBEX MOPL and L2CAP MTU:** a peer may advertise an OBEX MOPL larger than
  its L2CAP receive MTU. Android and iOS do this routinely. The L2CAP adapter
  calls `set_bearer_max_packet`, and the core bounds every outgoing packet with
  `outgoing_max_packet()`; without that check `Host::l2cap_send` rejects the
  SDU after the OBEX layer has accepted it, so chunk larger objects to
  `outgoing_max_packet()`.
- **Shared RFCOMM ownership:** a PBAP or MAP facade does not own an
  `RfcommSession`.
  The application must forward the same core events to the shared session and
  to the facade, then forward `RfcommEvent` values to the facade. Register the
  RFCOMM PSM on that shared session once. Do not create a second RFCOMM
  multiplexer for PBAP or MAP on the same ACL link.
