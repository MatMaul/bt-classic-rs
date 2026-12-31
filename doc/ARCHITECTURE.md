# Architecture

This document describes the project scope, design principles, crate layout, the
sans-IO contract, core state, application integration, and the `bt-hci`/embassy
adapter. The public API is mapped conceptually in [API](API.md); signatures live
in each crate's docs.rs rustdoc. Measured sizes are in [Memory](MEMORY.md).

## Scope

### In scope

- The BR/EDR core: HCI, GAP connectivity/security, L2CAP basic/ERTM, SCO/eSCO,
  and SDP. Layer behavior is in [HCI](HCI.md), [L2CAP](L2CAP.md), [GAP](GAP.md),
  and [SDP](SDP.md).
- The profile crates in the [README](../README.md#bt-classic-rs): A2DP/SBC,
  RFCOMM, SPP, HSP/HFP, AVCTP/AVRCP through 1.6 including BIP cover art,
  OBEX/GOEP, PBAP, MAP, HID, and PAN/BNEP. Each profile crate is `no_std`,
  allocation-free by default, and sans-IO, and composes the core through its
  public L2CAP/SDP/HCI APIs.
- The composed `bt-classic-stack` over one shared RFCOMM multiplexer and the
  role-neutral `bt-classic` facade.
- Hardware-free simulation tests, golden vectors, and live Bumble/BTstack/Zephyr
  interoperability where the peer supports the profile.

The protocol and transport constraints that shape the design are in
[Assumptions](#assumptions); the current implemented baseline is in
[Status](STATUS.md).

### Out of scope

- LE, LE Audio, ISO, and dual-mode controller management.
- OBEX profiles other than the BIP Image Pull used by AVRCP cover art, PBAP,
  and MAP, and other profiles not listed above.
- Audio resampling, mixing, acoustic echo cancellation, and audio device
  drivers. The application supplies and consumes PCM.
- Host-side cryptographic pairing computations. BR/EDR pairing remains
  controller-assisted.
- Persistent link-key storage. The application owns persistence.
- Link policy (sniff, park, role-switch policy) and general power management.
  Role switching is observed but not driven by the stack.
- HCI transport framing (UART, USB, SDIO, Linux sockets). The adapter owns
  framing, CRC, and packet boundaries.
- Multiple simultaneous SCO links per ACL connection. The implementation
  supports one active synchronous link per ACL connection.
- Dynamic SDP registration and fixed ATT/SMP channels. `alloc` exists as an
  opt-in storage strategy but is not required for the profile milestones; see
  M11 in [`PLAN.md`](../PLAN.md) for the intended sequencing.

### Deferred classic profiles

The following common BR/EDR profiles are deferred beyond the current
milestones and remain candidates for M11 or later:

- **OBEX profiles:** OPP (`0x1105`), FTP (`0x1106`), and SYNC. The OBEX core
  and both bearers are in scope and used by AVRCP cover art, PBAP, and MAP;
  these profile facades are not yet implemented. Add them on the existing
  `ObexSession` plus the appropriate adapter rather than another OBEX session.
- **DUN:** Dial-up Networking over RFCOMM (`0x1103`). Mostly legacy, but still
  used by some modems and automotive units.
- **SAP:** SIM Access Profile over RFCOMM (`0x112D`). Automotive telematics use
  it.
- **Device ID / PnP:** the SDP Device ID service record (`0x1200`) with
  vendor/product/version attributes. Simple and commonly used for
  identification.
- **Optional A2DP codecs:** AAC, aptX, and LDAC are outside the SBC-first
  implementation.
- **GATT over BR/EDR:** ATT fixed-channel support (`0x0004`) and
  GATT-over-BREDR profiles. The plan currently defers fixed ATT/SMP channels.

### Assumptions

- One `Host` instance represents one BR/EDR controller/host.
- A controller can have multiple simultaneous ACL connections, bounded by
  configuration.
- The application drives the stack from a single task/thread. No internal
  locking or interior mutability.
- Time is supplied by the caller. The core never reads a clock.
- The application owns PCM capture/playback, the audio clock, resampling, and
  codec/device policy.
- A2DP signaling uses L2CAP basic mode. Media defaults to basic mode for
  BlueZ/BTstack compatibility and can opt into ERTM.
- HFP/HSP audio uses SCO or eSCO depending on the negotiated codec and
  controller support. CVSD is controller-side; mSBC is host-side. The HFP
  baseline is 1.5, with mSBC as the extension toward 1.6/1.7; AVRCP targets
  1.0, 1.3, 1.4, 1.5, and 1.6.
- RFCOMM and AVCTP use L2CAP basic mode.
- SPP runs over RFCOMM and therefore uses the same L2CAP basic-mode policy;
  its serial data is a byte stream with no application message boundaries.
- AVRCP 1.6 cover art uses BIP Image Pull over OBEX/GOEP on L2CAP. PBAP and
  MAP also use OBEX and may run over L2CAP (including ERTM) or RFCOMM depending
  on the peer's SDP record. The OBEX core is transport-neutral; the L2CAP and
  RFCOMM adapters own their bearer policy. PBAP and MAP select the bearer from
  the peer's service record with an L2CAP-first default. RFCOMM profiles share
  one `RfcommSession` per ACL link.
- PAN uses BNEP over L2CAP basic mode on PSM `0x000F`, with an MTU of at
  least 1691 octets. The application owns the Ethernet interface, IP
  configuration, routing, and any bridging; the profile transports frames and
  applies the peer's requested filters.
- SDP records are static and selected at build/config time.

## Design principles

1. **Sans-IO, always.** Core and profile APIs are synchronous functions over
   `&mut self`. No `async`, no futures, no blocking calls, no callbacks into
   user code.
2. **Deterministic and testable.** All output is a function of inputs and
   supplied time. A simulated HCI link produces reproducible tests.
3. **`no_std`, no heap by default.** `heapless` collections and const generics
   provide bounded storage. The opt-in `alloc` feature changes storage location
   without changing the protocol API or the capacity bounds.
4. **HCI-implementation agnostic.** The core does not depend on `bt-hci`,
   `embassy`, or any transport crate.
5. **No panics on untrusted input.** Malformed packets, invalid CIDs,
   overflowing lengths, and bad SDP data are rejected and reported.
6. **No `unsafe` in protocol crates.** Dependencies may use `unsafe` internally;
   the protocol code must not.
7. **Bounded resource use.** Every queue, table, buffer, and parser depth has a
   compile-time limit.
8. **Layered, but not over-abstracted.** HCI, L2CAP, GAP, and SDP are internal
   core modules; the public `Host` is the primary API. Profile crates use the
   public core APIs.
9. **Profiles are additive.** A2DP, RFCOMM, SPP, HSP/HFP, AVRCP, OBEX, HID,
   PAN, PBAP, and MAP live in separate crates. Transport features that belong to
   the radio (ERTM, SCO/eSCO) live in the core, not in a profile.
10. **Codecs are deterministic and bounded.** SBC and mSBC use fixed-point
    arithmetic, fixed-size state, and no heap.
11. **Formatting traits are derived.** `derive_more` (v2,
    `default-features = false`, build-time only) supplies `Debug`, `Display`,
    `From`, and `core::error::Error`. Attributes keep the rendered format and
    the redaction of secret material next to the type. A manual impl remains
    only for computed or conditional output and for conversions that map one
    input onto several variants.
12. **Lenient on receive, strict on transmit.** Within the fixed bounds,
    tolerate harmless peer/controller nonconformance: ignore reserved/RFA bits
    where the specification requires it, skip malformed or truncated optional
    records, preserve reserved/unknown values for inspection, and tolerate
    missing optional fields. Keep outbound encoders and local configuration
    strict, and never let leniency bypass bounds checks or corrupt state. See
    [Decisions](DECISIONS.md) D20.

The rationale for each principle is in [Decisions](DECISIONS.md).

## Workspace and crate layout

The crate list and one-line descriptions are in the
[README](../README.md#bt-classic-rs); workspace membership is the root
`Cargo.toml`. The layout enforces one dependency direction:

- `bt-classic-core` depends on `bt-core` and on no profile crate. `bt-core` is
  the transport-agnostic substrate (wire cursors, bounded collections, time and
  error types, logging plumbing, HCI value types, UUID values, and the
  EIR/advertising codec); it depends on no profile crate and not on `bt-hci`,
  and it never depends back on `bt-classic-core`.
- Profile crates depend on the core and, where they use the substrate
  directly, on `bt-core`. They may also depend on the shared lower-level
  crates: `bt-classic-rfcomm`, `bt-classic-sbc`, and `bt-classic-obex`. A
  profile never depends on another profile's protocol logic.
- `bt-classic-hfp` uses `bt-classic-rfcomm` and `bt-classic-sbc`;
  `bt-classic-hsp`, `bt-classic-spp`, `bt-classic-obex`, `bt-classic-pbap`, and
  `bt-classic-map` use `bt-classic-rfcomm`; `bt-classic-avrcp` uses
  `bt-classic-obex` for cover art; `bt-classic-hid` and `bt-classic-pan` use the
  core only. HSP and HFP are separate crates, and the composed stack arbitrates
  the one SCO link between them.
- `bt-classic-stack` is the only crate that depends on several profile crates.
  It owns one shared `RfcommSession` per ACL link and the session-less
  `HfpCore`/`HspCore`/`SppCore` facades; see
  [Multi-profile composition](#multi-profile-composition).
- `bt-classic` depends on the core always and re-exports the profile crates and
  `bt-classic-stack` behind features. It has no composition code.
- `examples-embassy-linux` and `examples-embassy-esp32` are unpublished. The
  ESP32 example is a separate workspace because it builds for
  `xtensa-esp32-none-elf` with the `esp` toolchain.
- `bt-classic-tests`, `bt-classic-interop-tests`, and
  `bt-classic-test-vectors` are unpublished test-only crates.

Each library crate is `no_std` and denies `unsafe_code`. Test-only crates may
use `std`.

## Sans-IO contract

The core consumes:

- HCI events: `(event_code: u8, params: &[u8])`
- HCI ACL data: `(handle: ConnHandle, pb: PbFlag, data: &[u8])`
- HCI synchronous data: `(header: ScoHeader, data: &[u8])`
- Time: `now: Instant`
- Application requests through `Host` methods

The core produces:

- HCI commands: typed `hci::Command` values, encodable to bytes or mappable to
  an HCI library.
- HCI ACL fragments: `AclTx { handle, pb, data }`, borrowing a caller buffer.
- HCI synchronous packets: `ScoTx { header, data }`, borrowing a caller buffer.
  The three-octet header is written before the payload; host-originated
  packets always carry `Packet_Status_Flag = 0b00`.
- Application events: `Event<'_>`, borrowing stable internal storage.
- Timer state: `next_deadline() -> Option<Instant>`.

No method calls into the application, the controller, or a clock.

## Driving loop

The caller repeats the same sequence: deliver every pending HCI command, ACL
fragment, and SCO packet; drain application events; then wait for controller
input or the nearest deadline and dispatch it to the matching ingress method or
`handle_timeout`. Actions returned by `poll_*` must be delivered before the next
poll, and events should be drained promptly. The complete sketch, including the
transport placeholders, is the minimal usage example in the
[README](../README.md#minimal-usage-sketch); [HCI](HCI.md) covers command
scheduling and flow control in detail.

## Time and timers

- `Instant` is a `u64` microsecond counter since an arbitrary epoch; `Duration`
  is `u64` microseconds.
- Deadline comparisons are wrap-safe.
- Internal timers cover HCI command completion, GAP connect/security
  procedures, L2CAP signaling RTX, SDP responses, AVCTP/AVRCP transactions,
  RFCOMM response timers, and profile pacing.
- `next_deadline()` returns the minimum active deadline; `handle_timeout(now)`
  expires all due timers.
- The stack records the most recent `Instant` it was given, because
  `poll_command()` and requests such as `l2cap_disconnect` or
  `accept_connection` have no `now` parameter. They take their deadlines from
  that value. A loop therefore calls `handle_timeout(now)` after every wait that
  ends without controller input, even when no timer is due. Otherwise a request
  after a quiet period can time out at once.

## Event delivery and borrow model

- The event queue stores small metadata only.
- Variable payloads live in stable internal storage (device cache, per-channel
  RX buffer, SDP response buffer, SCO RX buffer, AVCTP/AVRCP message buffer).
- `poll_event(&mut self) -> Option<Event<'_>>` resolves metadata into a
  borrowed view.
- While an event is pending, the owning buffer is not reused. If new ingress
  would overwrite an unconsumed payload, the new data is dropped and an overrun
  counter/event records it.
- The borrow checker prevents ingress while a returned event is alive.
- For L2CAP application data, one complete PDU per channel is held at a time.
- SDP continuation is application-driven.

## Backpressure and error semantics

- `l2cap_send` returns `Error::WouldBlock` when the channel TX buffer is busy.
- `l2cap_connect` returns `Error::NoResources` when the channel table is full.
- `sco_send`/`poll_sco` use controller SCO credits and a bounded TX queue; no
  silent drops.
- Malformed input returns `Err` without corrupting unrelated state.
- Event queue overflow is observable through `events_dropped`; a non-zero
  `state_events_dropped` identifies lost control/state events. The queue
  reserves `Host::STATE_EVENT_RESERVE` slots that high-volume data-path events
  cannot occupy, so an inquiry/data burst cannot evict them.
- Unknown HCI events, L2CAP signaling commands, and unsupported
  SDP/AVCTP/RFCOMM PDUs are handled per spec (ignore or reject), not treated as
  fatal.

## Core state

```text
Host
├── hci: HciState
│   ├── local buffer sizes, features, bd_addr
│   ├── command queue + in-flight command + command credits
│   ├── ACL credit counters
│   ├── SCO credit counters
│   └── init procedure
├── gap: GapState
│   ├── local config
│   ├── inquiry/discovery state
│   ├── ACL connection table
│   ├── SCO connection table
│   ├── device cache
│   └── security state
├── l2cap: L2capState
│   ├── per-connection signaling state
│   ├── channel table
│   └── PSM registry
├── sdp: SdpState
│   ├── server DB reference + per-channel server transactions
│   └── client transactions
└── events: fixed-size metadata queue
```

SCO connections have their own HCI handles. The core maps an SCO handle to the
owning ACL link/address so disconnection, security, and profile events can be
attributed correctly. A separate bounded SCO table is used rather than
overloading the ACL `Connection` entry.

```rust
struct Connection {
    handle: ConnHandle,          // ACL handle
    addr: BdAddr,
    role: Role,
    state: LinkState,
    security: SecurityState,
    features: RemoteFeatures,
    version: Option<RemoteVersion>,
    l2cap: L2capConnectionState,
    // procedure state and timers
}

// The synchronous table is separate and bounded by MAX_CONNECTIONS; each
// link records the ACL handle that owns it.
struct ScoLink {
    handle: ConnHandle,          // SCO/eSCO handle
    acl_handle: ConnHandle,      // owning ACL link
    link_type: ScoLinkType,
    params: ScoParams,
    outstanding: u16,
    state: ScoState,
}
```

- Allocate an ACL slot on `Connection Complete`; release on `Disconnection
  Complete`.
- Incoming ACL `Connection Request` uses the pending-request state until
  accepted/rejected or auto-accepted.
- Incoming SCO `Connection Request` is routed to the synchronous-audio path when
  the profile has enabled it; otherwise it is rejected.
- Reject when the relevant table is full, with the appropriate HCI status.
- On ACL disconnection, close all L2CAP channels and any associated SCO link
  locally, emit the corresponding events, then emit `Event::Disconnected`.

See [Memory](MEMORY.md) for the measured footprint and capacity tuning.

## Application integration

An application owns the transport, the clock, and the profile facades. Each
profile crate exposes:

- `handle_core_event(now, &event)` to consume a borrowed core event.
- `bt_classic_core::L2capAction` values for SDP/L2CAP operations, applied with
  `L2capAction::apply_for` / `drive_for` so channel ownership is enforced
  (profiles with SCO add a profile action enum that wraps it). OBEX profiles
  with an RFCOMM bearer emit `bt_classic_obex::ObexAction`, applying RFCOMM
  variants to a shared `RfcommSession`.
- `handle_timeout`/`next_deadline` for profile timers.
- PSM policy and registration helpers.

The core provides the bounded `PendingActions` bundle (`PendingL2cap`,
`PendingSco`, and `PendingSdp`) for operations that return `WouldBlock`.

### OBEX transport split

`bt-classic-obex` separates protocol semantics from bearer state.
`ObexSession` owns OBEX operations, headers, body streaming, continuation,
SRM/SRMP, timeouts, and the single bounded event queue; it carries no handle,
channel, action, RFCOMM, or SDP state. `ObexL2capTransport` and
`ObexRfcommTransport` own bearer policy and lifecycle but take
`&mut ObexSession`. `ObexBearer` is the server-side bearer surface that both
transports implement, and `DualBearer` combines them with first-connection-wins
semantics. A profile facade therefore owns exactly one `ObexSession` even when
it listens on both bearers.

See [OBEX and BIP](profiles/OBEX.md) for the full split, action model, and
stream reassembly rules.

### Multi-profile composition

- The core tags channel-scoped L2CAP events and SDP transaction events with
  the `OwnerId` assigned to their PSM, channel, or SDP transaction.
  `Host::poll_routed_event` returns a `RoutedEvent`; the ownerless
  `Host::poll_event` remains available when routing is not needed.
- An application calls `Registrar::register(facade, host, owner)` for each
  facade, using the same owner it passes to `RoutedHandler`. Registration
  installs the PSM policies and assigns their owner in one step, so routing and
  registration cannot drift. `dispatch(now, routed, handlers, on_error)` then
  delivers an owned L2CAP or SDP event only to the matching facade and
  broadcasts link, security, GAP, SCO, and other unowned events to every
  facade.
- `Timeline` (`handle_timeout`/`next_deadline`) and `Listening`
  (`listen`/`is_listening`) complete the lifecycle. `Profile` bundles event
  handling, registration, and timers; `ActionProfile` adds `ActionSource`, and
  the OBEX crate mirrors it with `ObexProfile`.
- `bt_classic_core::Driver` bundles the retry queue with this lifecycle, so a
  lightweight driver can register, service, and time any facade. Profiles that
  borrow one shared `RfcommSession` still need the session passed on each call;
  `bt-classic-stack` remains the reference composition for that case.
- Facades still ignore foreign PSMs and CIDs defensively, but routing no longer
  depends on every facade re-deriving the same filter. Shared-PSM
  multiplexers (the RFCOMM session) own the bearer and route DLCIs to their
  sub-profiles.
- Facades can keep calling their inherent `handle_core_event`, but every
  facade also implements `CoreEventHandler`, the adapter used by `dispatch`, as
  well as `Registrar`, `Timeline`, and (for listeners) `Listening`.
- `L2capAccept`/`L2capReject` treat `NotFound` as a no-op because a peer may
  close an inbound channel before the action is applied.
- The core has a single per-link SDP client, so start one discovery at a time
  per link. See [Examples](EXAMPLES.md) for the A2DP/AVRCP ordering.

`bt-classic-stack` packages this composition. It owns one `RfcommMux` (an
`RfcommSession` plus an `RfcommRouter`) per ACL link and the session-less
profile cores (`bt_classic_hfp::HfpCore`, `bt_classic_hsp::HspCore`, and
`bt_classic_spp::SppCore`)
that take the session on every call. It registers PSM owners, assigns one owner
per profile, routes `RoutedEvent`s by owner, drains the shared mux, routes
inbound DLCs by server channel and later traffic by DLCI, applies each facade's
queued actions with its owner, and aggregates timers. RFCOMM profiles therefore
never instantiate their own multiplexer. `Config::hfp`/`Config::hsp` select the
audio profiles, and `disconnect_rfcomm` tears down the one
multiplexer (and therefore every RFCOMM profile). The stack is const-generic
over the session and profile queue capacities, with `DefaultComposedStack`
naming the defaults. See
[`bt-classic-stack/README.md`](../bt-classic-stack/README.md) and
[`ENTRY_POINTS.md`](ENTRY_POINTS.md).

PBAP PSE, MAP MAS, and MAP MNS are optional servers in the composed stack. PBAP
and MAP MAS both use the OBEX L2CAP PSM `0x1001`, so `Config` exposes a single
`ObexServerConfig` rather than two independent fields; MAP MNS uses PSM `0x1003`
and can run alongside PBAP. Their RFCOMM server channels are registered in the
same mux, and `service` drives their combined L2CAP/SDP and RFCOMM action queues
with `bt_classic_obex::drive_obex_for`.

## `bt-classic-embassy` adapter

The core must not depend on `bt-hci`. `bt-classic-embassy` translates at the
packet boundary.

### `bt_hci::transport::Transport` path

- Ingress reads `ControllerToHostPacket`:
  - `Event(EventPacket { kind, data })` → `stack.handle_hci_event(now, kind.0,
    data)`.
  - `Acl(AclPacket)` → `stack.handle_acl_data(now, handle, boundary_flag, data)`.
    The adapter reads the raw header and masks the 12-bit handle through
    `ConnHandle::from_bits`, preserving reserved handles (`0xF00`–`0xFFF`) for
    pass-through instead of calling `bt-hci`'s asserting accessor.
  - `Sync(SyncPacket)` → `stack.handle_sco_data(now, header, data)`, where
    `header` is decoded with `ScoHeader::from_raw`. `SyncPacket` has no raw
    header accessor, so the adapter serializes the header into a small scratch
    buffer to recover the handle and status bits without triggering `bt-hci`'s
    handle assertion. Reserved header bits are rejected as malformed; a valid
    controller `Packet_Status_Flag` of `0b01`, `0b10`, or `0b11` is surfaced
    rather than rejected.
  - Isochronous packets are ignored because the BR/EDR core does not consume
    them.
- Egress types implement `bt_hci_transport::PacketToController`:
  - `RawCommand<'_>` wraps the bytes from `Command::encode`.
  - `RawAcl<'_>` writes the handle/boundary header and payload. `PbFlag::Complete`
    is a host-side convenience for an unfragmented PDU; on the wire it is
    written as the first-non-flushable value (`0b00`) because `0b11` is reserved
    for ACL data packets, matching the core's ACL header encoder. Callers that
    want an automatically flushable PDU request `PbFlag::FirstFlushable`.
  - `RawSync<'_>` writes the synchronous handle/status header and payload.
- Transports that need the H4 packet indicator (for example
  `bt-hci-serial`) add it themselves; the adapter writes packet bodies only.
- This path preserves all HCI packets, including `Command Complete`/`Command
  Status`, so the stack owns command correlation and flow control.
- The `bt_hci::Controller` path is intentionally not implemented:
  `Controller::read()` consumes command completions internally and would require
  synthesizing them for the sans-IO stack.

### Async runner

`Runner<S, T, A, B>` owns the stack, transport, application hooks, and fixed
buffers. Each pass drains events, applies profile actions from
`Application::service`, writes every pending command/ACL/SCO packet, then
selects between controller input and the earliest core/profile deadline.

```text
loop {
    read = transport.read()                          // one per packet
    packet = loop {
        drain stack events -> Application::handle_event
        Application::service(now, &mut stack)        // apply profile actions
        write poll_command / poll_acl / poll_sco
        if Application::finished { return }
        select {
            packet = &mut read                       => break packet
            _ = timer(earliest(core, profile))       => handle_timeout(now)
        }
    }
    ingest packet
}
```

- A deadline must not drop the read. A byte-stream transport (H4 over a UART)
  takes one packet from the line in several steps, and a dropped read loses the
  octets it already has. A custom loop has to keep it in flight as well.
- The runner polls the read while it writes, because a transport may lock its bus
  for one transfer. The read must not keep a lock that a write needs while it only
  waits for data.
- One packet can arrive that way in each pass. The stack gets it after the writes,
  also when the application is finished, because it has left the transport.
- Pass `now` consistently from `embassy_time`; core instants are microseconds.
- `poll_acl`/`poll_sco` borrow the runner buffers; each packet is written before
  the next poll.
- `Application` supplies event handling, optional profile
  deadlines/timeouts/actions, a core-error hook, and a `finished` predicate.
- After a due deadline the runner makes one more pass before it waits, because
  `service` is where the work is done and where some deadlines advance (a media
  packet moves the A2DP pacing deadline). The same goes for an event that
  `service` or an outbound packet queued, such as a pairing prompt. The transport
  and the other tasks get a turn before the extra pass. A stack deadline that
  survives its timeout is polled at a bounded rate instead, so controller input
  is never starved.
- `Buffers` is const-generic; `DefaultBuffers` matches `DefaultHost`
  (1028-byte receive, 259-byte command, 1024-byte ACL, 64-byte SCO).

### Blocking runner

`blocking::BlockingRunner` exposes a non-blocking `step(now)` loop over
`bt_hci::transport::blocking::Transport`. A write that reports `TryError::Busy`
keeps the encoded command or ACL/SCO bytes pending in the runner, and the runner
does not poll a second outbound packet until that one is delivered.

```text
step(now) {
    write the packet that was busy
    packet = transport.read()                    => ingest packet
    handle_timeout(now)                          // sets the stack's clock too
    drain stack events -> Application::handle_event
    if a deadline is due { Application::handle_timeout(now) }
    Application::service(now, &mut stack)        // apply profile actions
    write poll_command / poll_acl / poll_sco
}
```

- A step reads at most one packet, and then expires the timers that are due. If
  the loop calls `step` only after the deadline of a command, an answer that is
  already waiting counts if it is the first waiting packet. Behind another packet
  it is too late, and the command times out. Keep pauses shorter than
  `HostConfig::command_timeout`, and call `step` without a pause while packets
  are waiting.
- Reading on until the transport is empty would need an event and service pass
  after every packet, because the stack holds one PDU per channel. Letting the
  timers wait until nothing is left to read would hold them back for as long as
  packets keep coming.

### Media and audio pacing

- A2DP media and HFP/HSP audio both use profile timers and bounded rings.
- The adapter drains media through `poll_acl` and voice through `poll_sco`; no
  special transport support is required beyond SCO framing.
- The profile's `next_deadline` covers media/RTP/AVDTP pacing and HFP/HSP audio
  timers.
- PCM capture/playback is application-owned. The core and profiles never touch
  audio hardware.
- Backpressure: keep PCM rings bounded and report underrun/overrun rather than
  blocking the executor.

## Known pitfalls

- **Event borrow model:** payload events borrow internal storage. Do not call
  ingress while an event is alive.
- **Deferred L2CAP, SCO, and SDP operations:** `bt_classic_core::PendingActions`
  bundles `PendingL2cap`, `PendingSco`, and `PendingSdp`, which queue operations
  that returned `WouldBlock`; every service pass must call `retry` or the
  operation is silently dropped. The queues have fixed capacities and report
  `NoResources` when full. `L2capAction::apply` and the profile action helpers
  use them. The `audio_source` example hit this after an AVRCP SDP failure,
  when the AVRCP control-channel connect was deferred while the SDP channel was
  still closing.
- **PSM registration requires `Ready`:** `Host::register_psm` calls
  `require_ready` and returns `Error::NotInitialized` before initialization
  completes. Register PSMs from `Application::service` after the `Event::Ready`
  event, not in `main` before `Runner::run`. The `audio_source` example does
  this on its first post-`Ready` service pass.
- **Multi-profile event fan-out:** use `poll_routed_event` plus `dispatch` so
  each facade only receives channel-scoped L2CAP events and SDP transaction
  events for its owner. If an application still calls every facade's
  `handle_core_event` directly, each facade must ignore PSMs and CIDs it does
  not own; do not reject a foreign PSM or disconnect a foreign channel, or a
  composed app tears down another profile's channel (an A2DP source used to
  disconnect the AVRCP control channel this way). The shared
  `sdp::SdpProbe`/`sdp::Discovery` state machines also ignore SDP events
  outside their own transaction, so a broadcast event cannot fail an idle
  profile.
  `L2capAccept`/`L2capReject` also treat `NotFound` as a no-op because a peer
  may close an inbound channel before the action is applied.
- **Unowned channels are broadcast:** channels created before `set_psm_owner`
  (or for a PSM that was never assigned) have `OwnerId::UNOWNED` and are
  delivered to every handler, preserving the old behavior. The core still
  allows one SDP client per link; an SDP connect on an occupied link returns
  `WouldBlock` and `PendingSdp` keeps each profile's deferred connect under its
  own owner.
- **Apply actions on behalf of their owner:** use `L2capAction::apply_for`,
  `ProfileAction::apply_for`, `drive_for`, or `Actions::drive_for`. These reject
  a send or disconnect against a channel owned by another facade with
  `Error::NotOwner`. SDP actions stamp the SDP client and its L2CAP channel
  with the action owner; search, continue, and disconnect fail with
  `Error::NotOwner` when acting on another owner's transaction. The ownerless
  `apply`/`drive` path uses `OwnerId::UNOWNED`; it works on unowned channels
  and transactions and is rejected on owned ones. A connect assigns the new
  channel to the action owner, and accept or reject may claim a channel that
  has not been assigned yet.
- **`bt-hci` adapter:** `ControllerToHostPacket::Sync` exposes no raw header
  accessor, and both `SyncPacket::handle()` and
  `AclPacket::handle()` assert on reserved handles `0xF00`–`0xFFF`; read the
  raw ACL header field and serialize the synchronous header before constructing
  a core `ConnHandle` with `ConnHandle::from_bits`, preserving reserved values
  for inspection/pass-through. `RawCommand`, `RawAcl`, and `RawSync` write packet bodies
  only: H4 transports such as `bt-hci-serial` add the packet indicator.
- **Adapter buffers:** the receive buffer must be sized for
  `Host::MAX_CONTROLLER_PACKET`, which covers four ACL header octets plus the
  controller ACL MTU, the mandatory 258-octet HCI Event packet (Vol 4 Part E
  §5.4.4), and a complete synchronous packet. The SCO buffer must hold a
  complete `max_sco_packet` because synchronous packets are never fragmented.
  `poll_acl` and `poll_sco` borrow their buffers until the packet is written.

## Risks and open decisions

The rationale for the non-obvious constraints (sans-IO, bounded storage, one
`Host` per controller, one SCO link per ACL, separate HFP/HSP crates, the
static SDP registry, cover art over BIP, and so on) is recorded in
[Decisions](DECISIONS.md). Forward-looking work, including the remaining
interoperability and hardening items, is in [`PLAN.md`](../PLAN.md) and
[Status](STATUS.md). Keeping those lists there avoids a second, drifting copy.
