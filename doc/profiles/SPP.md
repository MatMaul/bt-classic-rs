# SPP (`bt-classic-spp`)

The Serial Port Profile emulates a serial cable over RFCOMM. SPP itself is
small: it defines the Serial Port service class (`0x1101`), how a client finds
the peer's RFCOMM server channel through SDP, and how the two roles use the
RFCOMM data channel as a byte stream. The TS 07.10 multiplexer, credit flow
control, and modem-status handling live in [`bt-classic-rfcomm`](RFCOMM.md).

## Roles

- A **client** pages the peer, discovers the peer's Serial Port service record,
  reads the RFCOMM server channel from `ProtocolDescriptorList`, and opens the
  data DLC.
- A **server** listens on a configured RFCOMM server channel. The channel must
  be unique among the RFCOMM profiles advertised by the device.

One `Spp` facade tracks one ACL connection and one active data channel. A
server may keep listening after the data channel closes, and may accept a new
inbound DLC on the same RFCOMM multiplexer. A client can call `listen` and a
server can call `connect`; the role is determined by the operation, not by a
fixed profile role.

## Service record

`spp_record!(server_channel)` builds a static record inside the RFCOMM
record-handle range (`RFCOMM_HANDLE_RANGE`):

- `ServiceClassIDList` contains the Serial Port service class (`0x1101`).
- `ProtocolDescriptorList` contains L2CAP PSM `0x0003` followed by RFCOMM with
  the server channel.
- `BrowseGroupList` contains the public browse group.
- `BluetoothProfileDescriptorList` contains SPP (`0x1101`) and version 1.2
  (`0x0102`).
- `ServiceName` defaults to `Serial Port`; pass a byte string as the second
  argument or use `name: b"..."` to override it.

`spp_record!` expands to a `&'static [ServiceRecord; 1]`, like the records in
the other profile crates. Wrap it with `Service::new` or compose it with
`sdp_services_from_records!` alongside other profile services.

Client discovery searches for the Serial Port service class and requests the
common `sdp_discovery_attributes!` set (class list, protocol list, profile
descriptor list, service name, and supported features). `sdp::parse_record`
validates that the record carries the SPP class and an RFCOMM server channel,
and reports the advertised profile version.

## Driving the facade

1. Call `register_psms` after `Event::Ready`. The RFCOMM PSM uses a manual
   policy so the facade can decide whether an inbound L2CAP channel is wanted.
2. Feed core events to `handle_core_event`, and apply the `L2capAction` values
   returned by `poll_action` before polling again.
3. A server calls `listen`. A client calls `connect`, or `connect_channel` when
   the peer does not publish SDP or the channel is already known.
4. Wait for `SppEvent::Connected`, then read `SppEvent::Data` and call `send`.
5. Call `close` to close only the data channel, or `disconnect` to tear down
   the RFCOMM multiplexer and the L2CAP channel.

If `connect` or `listen` is called before the ACL connection exists, the facade
waits for `Event::Connected`. If the link does not satisfy the configured
security requirements, the facade emits `SppEvent::SecurityRequired` and waits
for the core's security state to satisfy `SppConfig::security` before starting
SDP, RFCOMM, or accepting an inbound connection.

### Shared RFCOMM

`Spp` owns one `RfcommSession` for standalone use. Composed applications use
`SppCore`, the session-less state machine: `connect`, `listen`, `accept`,
`reject`, `send`, `close`, and `disconnect` take the caller's `RfcommSession`,
and the caller routes `RfcommEvent::Incoming` by server channel and the later
`ChannelOpened`/`Data`/`Closed` events by DLCI. It also calls `handle_tx_ready`
when the session has handled an `L2capTxReady`. `bt-classic-stack` does this for
HFP, HSP, and SPP over one multiplexer. Do not create a second `Spp` alongside
another RFCOMM facade for the same link.

## Data and flow control

SPP is a byte stream; it has no message boundaries. `send` queues as many bytes
as the per-DLC RFCOMM transmit buffer can hold and returns that count. A zero
return means the buffer is full; wait for `SppEvent::WriteReady` and retry. The
RFCOMM layer fragments accepted bytes into UIH frames no larger than the
negotiated frame size and applies credit-based flow control. Incoming data is
reported in `SppEvent::Data` chunks of at most `MAX_DATA_EVENT` bytes.

`auto_accept` follows `SppConfig::rfcomm`. The default SPP configuration accepts
inbound data channels automatically. With `auto_accept == false`, the server
emits `SppEvent::Incoming` and the application must answer with `accept` or
`reject`.

## Interoperability

The live suite runs both SPP roles against BTstack. In the client direction our
stack discovers BTstack's SPP SDP record and opens its RFCOMM channel; in the
server direction BTstack's SDP client discovers our record and opens the
advertised channel. Both directions exchange the shared deterministic payload
and verify the echo. Bumble and Zephyr expose RFCOMM but do not implement the
SPP profile, so they run only the RFCOMM interoperability scenarios.

## Known pitfalls

- **Server-channel collisions:** a device advertising several RFCOMM profiles
  must use a distinct server channel for each. Reserve one with
  `bt_classic_rfcomm::ServerChannels` and use it both for the record and for
  `listen`.
- **SDP first:** a client that calls `connect` needs a peer SDP record. Use
  `connect_channel` only for a peer whose channel is configured out of band;
  otherwise a missing or malformed record surfaces as `Error::NotFound`.
- **Data is a stream:** do not assume one `SppEvent::Data` per `send`. RFCOMM
  may coalesce or split payloads, and the event chunk size is bounded by
  `MAX_DATA_EVENT`.
- **Partial writes:** `send` returning fewer bytes than requested is normal.
  Queue the remainder yourself and resume on `WriteReady`; do not treat the
  short write as an error.
- **Read the events often:** received data waits for the application in a queue
  of 16 events with up to `MAX_DATA_EVENT` bytes each. RFCOMM gives the credits
  back before the application has read the data, so the credits do not stop a
  peer that sends faster than the application reads. An event that finds no room
  is dropped, and `events_dropped` counts it.
- **One data channel:** a second data channel opened on the tracked ACL link is
  closed with `Error::NoResources`. Use one `Spp` per concurrent connection, or
  use `bt-classic-rfcomm` directly for a multi-session server.
- **Close versus disconnect:** `close` releases only the data DLC and leaves
  the multiplexer open. `disconnect` closes the multiplexer and L2CAP channel.
- **Credit mode:** keep `RfcommConfig::initial_credits` at or below 7, as
  described in [RFCOMM](RFCOMM.md); larger grants are masked by some peers and
  stall transmission.
