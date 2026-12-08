# Architecture

This document describes the project scope, design principles, crate layout, the
sans-IO contract, core state, application integration, and the `bt-hci`/embassy
adapter. The public type surface is in [API](API.md); measured sizes are in
[Memory](MEMORY.md).

## Scope

### In scope

- The implemented BR/EDR core: HCI, GAP connectivity/security, L2CAP
  basic/ERTM, and SDP.
- The A2DP track: AVDTP, SBC, RTP, source/sink facades, and Audio Source/Sink
  SDP records.
- **Synchronous audio:** SCO and eSCO setup/teardown, voice settings, voice PCM
  transport, SCO buffer flow control, and transparent eSCO data for host-side
  codecs.
- **RFCOMM:** the TS 07.10 multiplexer, DLCI state machines, modem status,
  parameter negotiation, and credit-based flow control over L2CAP PSM `0x0003`.
- **SPP:** the Serial Port Profile over RFCOMM, with the Serial Port SDP
  record (`0x1101`), client-side server-channel discovery, a byte-stream
  serial-port facade, and write-readiness reporting.
- **HSP 1.2:** Headset and Audio Gateway roles, RFCOMM, SCO audio, and the HSP
  SDP record.
- **HFP:** Hands-Free and Audio Gateway roles, SLC establishment, indicators,
  call control, volume, CVSD audio, and optional mSBC/wideband speech. The
  baseline target is HFP 1.5; mSBC is the extension toward HFP 1.6/1.7.
- **AVRCP through 1.6:** AVCTP over L2CAP PSM `0x0017`, optional browsing over
  PSM `0x001B`, AV/C frames, passthrough, capabilities, player settings,
  metadata, play status, notifications, absolute volume (1.4+), browsing
  (1.4+), and AVRCP 1.6 cover art through BIP Image Pull over OBEX/GOEP.
  AVRCP 1.0, 1.3, 1.4, 1.5, and 1.6 are the target versions.
- **OBEX/GOEP and BIP:** a transport-neutral OBEX state machine with thin
  L2CAP and RFCOMM adapters, and the BIP Image Pull client/server needed for
  AVRCP 1.6 cover art, including image handles, image-property/type headers,
  chunked transfers, and Single Response Mode.
- **PBAP:** Phonebook Access Client/Server over OBEX on either L2CAP or RFCOMM,
  the PBAP application parameters, PullPhoneBook, PullvCardListing,
  PullvCardEntry, size queries, number lookup, folder navigation, and PCE/PSE
  SDP records including RFCOMM and dual-bearer records. The application owns
  the phonebook store, vCards, and the shared `RfcommSession`.
- **MAP:** Message Access Client/Server and Message Notification over OBEX on
  either L2CAP or RFCOMM, the MAP application parameters, MAS mailbox
  operations, MNS event reports, folder navigation, and MAS/MNS SDP records
  including RFCOMM and dual-bearer records. The application owns the mailbox,
  message bodies, notification policy, and the shared `RfcommSession`.
- **HID:** the HID Profile (HIDP) host and device roles over L2CAP control
  (`0x0011`) and interrupt (`0x0013`) channels, boot and report protocols,
  input/output/feature reports, virtual cable, reconnect handling, and HID SDP
  records with report descriptors.
- **PAN:** the Personal Area Networking profile over BNEP on L2CAP PSM
  `0x000F`, with NAP, GN, and PANU roles, the setup connection handshake,
  general Ethernet frames, compressed-frame address recovery, network-type and
  multicast filters, and PAN SDP records (`0x1115`/`0x1116`/`0x1117`).
- Separate `no_std`, allocation-free, sans-IO profile crates that compose the
  core through its public L2CAP/SDP/HCI APIs.
- Hardware-free simulation tests, golden vectors, and live Bumble/BTstack/Zephyr
  interoperability where the peer supports the profile.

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
- Dynamic SDP registration, fixed ATT/SMP channels, and an `alloc` feature are
  not required for the profile milestones; see M11 for the intended sequencing.
  (`alloc` is implemented as an opt-in storage strategy; dynamic SDP
  registration is not.)

### Deferred classic profiles

The following common BR/EDR profiles are not in the current roadmap and remain
candidates for M11 or later:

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
  controller support. CVSD is controller-side; mSBC is host-side.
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

## Workspace and crate layout

```text
bt-classic-rs/
├── Cargo.toml
├── PLAN.md
├── README.md
├── AGENTS.md
├── doc/
├── bt-classic-core/
├── bt-classic-a2dp/
├── bt-classic-sbc/
├── bt-classic-rfcomm/
├── bt-classic-spp/
├── bt-classic-hfp/
├── bt-classic-hsp/
├── bt-classic-avrcp/
├── bt-classic-obex/
├── bt-classic-hid/
├── bt-classic-pan/
├── bt-classic-pbap/
├── bt-classic-map/
├── bt-classic-stack/          # composed stack
├── bt-classic/                # documented entry point / re-export facade
├── bt-classic-embassy/       # bt-hci async and blocking adapters
├── examples/
│   ├── examples-embassy-linux/
│   └── examples-embassy-esp32/   # separate `esp`-toolchain workspace
└── testing/
    ├── bt-classic-tests/
    ├── bt-classic-interop-tests/
    └── bt-classic-test-vectors/
```

Dependency direction:

```text
bt-classic-core
├── bt-classic-sbc
│   ├── bt-classic-a2dp
│   └── bt-classic-hfp        (mSBC via bt-classic-sbc)
├── bt-classic-rfcomm
│   ├── bt-classic-spp
│   ├── bt-classic-hfp
│   └── bt-classic-hsp
├── bt-classic-rfcomm
│   └── bt-classic-obex       (RFCOMM bearer adapter)
│       ├── bt-classic-avrcp  (cover art)
│       ├── bt-classic-pbap
│       └── bt-classic-map
├── bt-classic-hid
└── bt-classic-pan

bt-classic-stack
└── bt-classic-a2dp, bt-classic-avrcp, bt-classic-hfp, bt-classic-hsp,
    bt-classic-spp, bt-classic-pbap, bt-classic-map
    (plus bt-classic-core and bt-classic-rfcomm)

bt-classic
└── bt-classic-core (always), the profile crates and bt-classic-stack
    (feature-gated re-exports; no composition logic)
```

- `bt-classic-stack` is the only crate that depends on several profile
  crates. The core and profile crates never depend on it, and it never depends
  on `bt-classic`. `bt-classic` is a facade that re-exports the other crates.

- Profile crates do not depend on each other's profile logic; shared
  lower-level crates (`bt-classic-rfcomm`, `bt-classic-sbc`,
  `bt-classic-obex`) are dependencies where appropriate.
- `bt-classic-hfp` depends on `bt-classic-rfcomm` and `bt-classic-sbc`.
- `bt-classic-hsp` depends on `bt-classic-rfcomm`.
- `bt-classic-spp` depends on `bt-classic-rfcomm` and the core's SDP APIs.
- `bt-classic-obex` depends on the core's L2CAP/SDP APIs and on
  `bt-classic-rfcomm` for the RFCOMM adapter and action model. Its pure protocol
  core has no transport dependency.
- `bt-classic-avrcp` depends on `bt-classic-obex` for cover art over the L2CAP
  adapter.
- `bt-classic-hid` depends only on `bt-classic-core` (L2CAP and SDP).
- `bt-classic-pan` depends only on `bt-classic-core` (L2CAP and SDP).
- `bt-classic-pbap` depends on `bt-classic-obex`, `bt-classic-rfcomm`, and the
  core's SDP APIs.
- `bt-classic-map` depends on `bt-classic-obex`, `bt-classic-rfcomm`, and the
  core's SDP APIs.
- `bt-classic-embassy` depends on `bt-classic-core` and `bt-hci`; its tests use
  the profile crates and the shared harness support. The core never depends on
  `bt-hci` or `embassy`.
- `bt-classic-stack` depends on `bt-classic-core`, `bt-classic-rfcomm`, and the
  profile crates it composes. It owns one shared RFCOMM session and the
  session-less `HfpCore`/`HspCore`/`SppCore` facades; see
  [Multi-profile composition](#multi-profile-composition).
- `bt-classic` depends on `bt-classic-core` always and re-exports the profile
  crates and `bt-classic-stack` behind features. It has no composition code.
- `examples-embassy-linux` depends on the profile crates and `bt-classic-embassy` and
  is not published. It keeps its own event/action adapters so it does not
  depend on the test harness in `testing/`.
- `examples-embassy-esp32` depends on the profile crates, `bt-classic-embassy`,
  and the `esp-hal` crates (pinned to a git commit). It is a separate workspace
  because it builds for `xtensa-esp32-none-elf` with the `esp` toolchain, and it
  is not published.
- HSP and HFP are separate crates (`bt-classic-hsp` and `bt-classic-hfp`).
  They still share the core RFCOMM, SCO, and AT infrastructure, and the
  composed stack arbitrates the one SCO link between them.
- `bt-classic-a2dp` and `bt-classic-avrcp` remain independent; an application
  can compose them.
- `bt-classic-tests`, `bt-classic-interop-tests`, and
  `bt-classic-test-vectors` are unpublished test-only crates.

Root `Cargo.toml`:

```toml
[workspace]
members = [
    "bt-classic-core",
    "bt-classic-a2dp",
    "bt-classic-sbc",
    "bt-classic-rfcomm",
    "bt-classic-spp",
    "bt-classic-hfp",
    "bt-classic-hsp",
    "bt-classic-avrcp",
    "bt-classic-obex",
    "bt-classic-pbap",
    "bt-classic-map",
    "bt-classic-hid",
    "bt-classic-pan",
    "bt-classic-embassy",
    "examples/examples-embassy-linux",
    "testing/*",
]
resolver = "3"
```

Each library crate is `no_std` and denies `unsafe_code`. Test-only crates may
use `std`.

## Sans-IO contract

The core consumes:

- HCI events: `(event_code: u8, params: &[u8])`
- HCI ACL data: `(handle: ConnHandle, pb: PbFlag, data: &[u8])`
- HCI synchronous data: `(handle: ConnHandle, packet_status: u8, data: &[u8])`
- Time: `now: Instant`
- Application requests through `Host` methods

The core produces:

- HCI commands: typed `hci::Command` values, encodable to bytes or mappable to
  an HCI library.
- HCI ACL fragments: `AclTx { handle, pb, data }`, borrowing a caller buffer.
- HCI synchronous packets: `ScoTx { handle, data }`, borrowing a caller buffer.
- Application events: `Event<'_>`, borrowing stable internal storage.
- Timer state: `next_deadline() -> Option<Instant>`.

No method calls into the application, the controller, or a clock.

## Driving loop

```rust
stack.init(now);

loop {
    while let Some(cmd) = stack.poll_command() {
        controller.send_command(&cmd)?;
    }

    let mut acl = [0u8; MAX_ACL];
    while let Some(tx) = stack.poll_acl(&mut acl) {
        controller.send_acl(tx.handle, tx.pb, tx.data)?;
    }

    let mut sco = [0u8; MAX_SCO];
    while let Some(tx) = stack.poll_sco(&mut sco) {
        controller.send_sco(tx.handle, tx.data)?;
    }

    while let Some(event) = stack.poll_event() {
        application.handle(event);
    }

    match controller.next_input(stack.next_deadline()) {
        Input::Event(code, params) => stack.handle_hci_event(now, code, params)?,
        Input::Acl(handle, pb, data) => stack.handle_acl_data(now, handle, pb, data)?,
        Input::Sco(handle, status, data) => stack.handle_sco_data(now, handle, status, data)?,
        Input::Timeout => stack.handle_timeout(now),
        Input::None => {}
    }
}
```

Actions returned by `poll_*` must be delivered before polling again. The caller
should drain events promptly.

## Time and timers

- `Instant` is a `u64` microsecond counter since an arbitrary epoch; `Duration`
  is `u64` microseconds.
- Deadline comparisons are wrap-safe.
- Internal timers cover HCI command completion, GAP connect/security
  procedures, L2CAP signaling RTX, SDP responses, AVCTP/AVRCP transactions,
  RFCOMM response timers, and profile pacing.
- `next_deadline()` returns the minimum active deadline; `handle_timeout(now)`
  expires all due timers.
- The stack records the most recent `Instant` supplied to ingress or request
  methods because `poll_command()` has no `now` parameter.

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
- Event queue overflow is observable through `events_dropped` and coalescing
  where possible.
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

`bt-classic-obex` separates protocol semantics from bearer state:

- `protocol::ObexSession` owns CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH,
  headers, application parameters, body streaming, continuation, SRM/SRMP, and
  response timeouts. It has no `ConnHandle`, `ChannelId`, action, RFCOMM, or SDP
  state. It owns the single bounded event queue: adapters translate its events
  lazily and enqueue adapter-level security/error events through
  `raise_security_required`/`report_error`, so they do not allocate a second
  full-capacity queue.
- `l2cap::ObexL2capTransport` owns PSM/MTU and security policy,
  `register_psms`, and the L2CAP lifecycle, but not the `ObexSession`. One SDU
  is one OBEX packet. Client facades run `ObexDiscovery` and call
  `connect_direct`.
- `rfcomm::ObexRfcommTransport` owns 3-byte OBEX stream reassembly, its server
  channel, security gating, and RFCOMM actions, but not the `ObexSession` or an
  `RfcommSession`. Applications share one `RfcommSession` per ACL link with SPP,
  HFP, PBAP, and MAP.
- `bearer::ObexBearer` is the server-side bearer surface. `ObexL2capTransport`
  and `ObexRfcommTransport` implement it directly, and `DualBearer` implements
  it for the first-connection-wins combination. PBAP and MAP servers own exactly
  one `ObexSession` (the trait's `Core` associated type) and pass it to the
  transports, so enabling both bearers does not double the protocol core.
- `action::ObexAction` wraps either an `L2capAction` or an
  `RfcommObexAction`. `RfcommObexAction::apply` targets the shared session, and
  `bt_classic_obex::drive_obex_for` (also re-exported by
  `bt_classic_embassy::Actions`) drives a facade with both surfaces.
- A facade that emits RFCOMM sends must call `send_complete` after each send so
  `WouldBlock` retains the same packet for a retry.
- `bt-classic-obex::sdp` extracts L2CAP and RFCOMM bearers from primary and
  additional protocol descriptor lists. `BearerPreference` defaults to L2CAP
  with RFCOMM fallback.

### Multi-profile composition


- The core tags channel-scoped L2CAP events with the [`OwnerId`] assigned to
  their PSM or channel. `Host::poll_routed_event` returns a `RoutedEvent`; the
  ownerless `Host::poll_event` remains available when routing is not needed.
- An application calls `Registrar::register(facade, stack, owner)` for each
  facade, using the same owner it passes to `RoutedHandler`. Registration
  installs the PSM policies and assigns their owner in one step, so routing and
  registration cannot drift. `dispatch(now, routed, handlers, on_error)` then
  delivers an owned L2CAP event only to the matching facade and broadcasts
  link, security, GAP, SDP, and SCO events to every facade.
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
    The adapter reads the raw header and rejects reserved handles
    (`0xF00`–`0xFFF`) before calling `bt-hci`'s asserting accessor.
  - `Sync(SyncPacket)` → `stack.handle_sco_data(now, handle, packet_status,
    data)`. `SyncPacket` has no raw header accessor, so the adapter serializes
    the header into a small scratch buffer to recover the handle and status bits
    without triggering `bt-hci`'s handle assertion.
  - Isochronous packets are ignored because the BR/EDR core does not consume
    them.
- Egress types implement `bt_hci_transport::PacketToController`:
  - `RawCommand<'_>` wraps the bytes from `Command::encode`.
  - `RawAcl<'_>` writes the handle/boundary header and payload. `PbFlag::Complete`
    is a host-side convenience for an unfragmented PDU; on the wire it is
    written as the first-flushable value (`0b10`) because `0b11` is reserved
    for ACL data packets, matching the core's ACL header encoder.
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
    drain stack events -> Application::handle_event
    Application::service(now, &mut stack)        // apply profile actions
    write poll_command / poll_acl / poll_sco
    if Application::finished { return }
    select {
        packet = transport.read()                => ingest packet
        _ = timer(earliest(core, profile))       => handle_timeout(now)
    }
}
```

- Pass `now` consistently from `embassy_time`; core instants are microseconds.
- `poll_acl`/`poll_sco` borrow the runner buffers; each packet is written before
  the next poll.
- `Application` supplies event handling, optional profile
  deadlines/timeouts/actions, a core-error hook, and a `finished` predicate.
- A profile deadline that is still due after `handle_timeout` gets one more
  `service` pass before the runner waits, because `service` is where some
  deadlines advance (a media packet moves the A2DP pacing deadline). A stack
  deadline that survives its timeout is polled at a bounded rate instead, so
  controller input is never starved.
- `Buffers` is const-generic; `DefaultBuffers` matches `DefaultHost`
  (1028-byte receive, 259-byte command, 1024-byte ACL, 64-byte SCO).

### Blocking runner

`blocking::BlockingRunner` exposes a non-blocking `step(now)` loop over
`bt_hci::transport::blocking::Transport`. A write that reports `TryError::Busy`
keeps the encoded command or ACL/SCO bytes pending in the runner, and the runner
does not poll a second outbound packet until that one is delivered.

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
  use them. The A2DP example hit this after an AVRCP SDP failure, when the
  AVRCP control-channel connect was deferred while the SDP channel was still
  closing.
- **PSM registration requires `Ready`:** `Host::register_psm` calls
  `require_ready` and returns `Error::NotInitialized` before initialization
  completes. Register PSMs from `Application::service` after the `Event::Ready`
  event, not in `main` before `Runner::run`. The A2DP, HFP, and HSP examples do
  this on their first post-`Ready` service pass.
- **Multi-profile event fan-out:** use `poll_routed_event` plus `dispatch` so
  each facade only receives channel-scoped L2CAP events for the owner assigned
  to its PSMs. If an application still calls every facade's
  `handle_core_event` directly, each facade must ignore PSMs and CIDs it does
  not own; do not reject a foreign PSM or disconnect a foreign channel, or a
  composed app tears down another profile's channel (an A2DP source used to
  disconnect the AVRCP control channel this way).
  `L2capAccept`/`L2capReject` also treat `NotFound` as a no-op because a peer
  may close an inbound channel before the action is applied.
- **Unowned channels are broadcast:** channels created before `set_psm_owner`
  (or for a PSM that was never assigned) have `OwnerId::UNOWNED` and are
  delivered to every handler, preserving the old behavior.
- **Apply actions on behalf of their owner:** use `L2capAction::apply_for`,
  `ProfileAction::apply_for`, `drive_for`, or `Actions::drive_for`. These reject
  a send or disconnect against a channel owned by another facade with
  `Error::NotOwner`. The ownerless `apply`/`drive` path uses
  `OwnerId::UNOWNED`; it works on unowned channels and is rejected on owned
  ones. A connect assigns the new channel to the action owner, and accept or
  reject may claim a channel that has not been assigned yet.
- **`bt-hci` adapter:** `ControllerToHostPacket::Sync` exposes no raw header
  accessor, and both `SyncPacket::handle()` and
  `AclPacket::handle()` assert on reserved handles `0xF00`–`0xFFF`; validate
  the ACL header and serialize the synchronous header before constructing a
  core `ConnHandle`. `RawCommand`, `RawAcl`, and `RawSync` write packet bodies
  only: H4 transports such as `bt-hci-serial` add the packet indicator.
- **Adapter buffers:** the receive buffer must hold four ACL header octets plus
  the controller ACL MTU, and the SCO buffer must hold a complete
  `max_sco_packet` because synchronous packets are never fragmented.
  `poll_acl` and `poll_sco` borrow their buffers until the packet is written.
- **Blocking adapter backpressure:** when `try_write` reports `Busy`, the
  `BlockingRunner` keeps the encoded command or ACL/SCO bytes pending and must
  not poll another outbound packet until they are delivered.

## Risks and open decisions

1. **SCO/eSCO controller variability.** Voice setting, eSCO support, packet
   types, and transparent-mode behavior vary. Mitigation: feature checks from
   local/remote features, conservative defaults, configurable `ScoParams`, and
   live interop.
2. **HFP scope.** HFP is much larger than HSP. The plan targets HFP 1.5 CVSD
   first, then mSBC/wideband.
3. **RFCOMM interoperability.** Credit-based flow control, PN/RPN defaults, and
   multiplexer startup ordering vary across stacks. Mitigation: conservative
   defaults, explicit credit accounting, and BTstack interop.
4. **AVRCP version/features.** The target is AVRCP 1.6. Browsing and absolute
   volume are 1.4+ features; cover art is 1.6 and uses BIP/OBEX rather than
   AVCTP. Do not advertise cover art unless the OBEX/BIP path is implemented and
   the image store is available.
5. **OBEX/BIP complexity.** Cover art adds an OBEX session layer, BIP Image Pull
   semantics, image handles, SRM, chunked transfers, and a second L2CAP
   connection. Mitigation: keep the OBEX/BIP layer independent, bound every
   buffer, stream images in chunks, and test SRM and non-SRM paths.
6. **Cover-art memory.** Image data can be much larger than audio/control PDUs.
   Mitigation: never buffer a whole image; expose bounded chunks and let the
   application own the image store.
7. **HID report descriptors.** A full HID parser can be large and stateful.
   Mitigation: treat descriptors as application data, provide an optional
   bounded walker, and keep the transport usable without one.
8. **HID interoperability.** Boot protocol, report IDs, virtual cable,
   reconnect, output reports, and remote wake vary across devices. Mitigation:
   implement boot and report modes, expose SDP flags, and test against a real
   host/device where possible.
9. **SDP record composition.** The static registry makes multi-profile devices
   awkward. Mitigation: the `Service`/`ServiceSet` registry, the `sdp_services!`
   composition macro, and per-profile handle ranges; dynamic registration remains
   available in M11.
10. **Local EIR advertisement.** Controllers may reject `Write Extended Inquiry
    Response`. Mitigation: initialization treats the stage as optional and SDP
    remains authoritative.
11. **Buffer strategy.** Per-channel and per-DLC buffers are memory-heavy.
    Mitigation: const-generic capacities, shared pools/`alloc`, and documented
    memory profiles.
12. **HCI command concurrency.** One command in flight may slow SCO/call setup.
    Revisit if profiling shows a problem.
13. **Event payload lifetime.** The borrow model requires prompt event
    draining. Validate with examples; consider a caller-provided event buffer if
    awkward.
14. **Role and link policy.** HFP/HSP may benefit from role switching and sniff
    mode, but these are out of scope initially. Observe role changes and leave
    policy to the application.
15. **Audio pacing in sans-IO.** The application owns the clock and PCM. Expose
    `next_deadline`, document buffer sizing, and report underrun/overrun.
16. **Profile memory.** PCM rings, codec state, OBEX/BIP buffers, and HID report
    buffers dominate small-MCU budgets. Keep collection capacities const-generic
    and document tradeoffs; the A2DP and HFP/HSP PCM rings are caller-provided
    slices so the application can place them in DMA-capable memory.
