# API reference

This document is a conceptual map of the public API. It deliberately does not
reproduce signatures, generic parameters, type aliases, or enum variants: those
are generated from the code, so each crate's rustdoc on [docs.rs](https://docs.rs/)
is the source of truth. Use this page to see what each crate exposes, how the
pieces fit together, and which long-form document explains the behavior.

Every library crate sets `all-features = true` under
`[package.metadata.docs.rs]`, so its rustdoc shows the full feature surface.
The `bt-classic` facade is the usual import root: `bt_classic::core` is always
available, each profile crate is a feature-gated module, and `stack` is the
composed stack. The workspace crate list is in the
[README](../README.md#bt-classic-rs).

## Shared substrate (`bt-core`)

The transport-agnostic substrate is split into its own crate so a future LE/BLE
host core can reuse it. It exposes the bounded `wire::Reader`/`Writer` cursors
and `collections` (including `ByteQueue`), `Instant`/`Duration`, the shared
`Error`, the logging plumbing and level macros, the HCI `acl` header helpers and
`codes` constants, `Uuid` and `well_known`, and the EIR/advertising
length-type-value codec (`Eir`, `EirAdvertisement`, `EirRecord`).
`bt-classic-core` depends on it; profile crates import these primitives from
`bt_core` directly, and `bt-classic-core` exposes only its own BR/EDR types.

## Core (`bt-classic-core`)

A `Host` owns the protocol state for one BR/EDR controller. `DefaultHost` names
the common capacity set; `HeapHost` (with `alloc`) names the larger heap-backed
set, and the `host!` macro builds a custom type by naming capacities instead of
ordering const generics. Capacities are compile-time bounds in the default
build, so the object size is a worst-case RAM budget (see [Memory](MEMORY.md)).

The `Host` surface divides into four groups:

- **Ingress:** initialization, HCI events, ACL data, and synchronous data. The
  application feeds controller input together with the current `Instant`.
- **Requests:** GAP configuration and discovery, link security and pairing
  policy, L2CAP channels and PSM registration, SDP discovery and server
  configuration, and SCO/eSCO setup. Requests return an `Error`; retryable
  operations report `WouldBlock`.
- **Egress:** typed HCI commands, ACL fragments, synchronous packets, and
  application events. Actions returned by `poll_command`, `poll_acl`, and
  `poll_sco` must be delivered before the next poll.
- **Timers:** `next_deadline` and `handle_timeout`; the core never reads a
  clock.

`Event` is `#[non_exhaustive]`: match it with a wildcard arm. Core events borrow
the host's internal storage; with `alloc`, `Event::into_owned` produces an
`OwnedEvent` that can outlive the borrow. Buffer-size constants are exposed so
the caller's transport never has to guess.

The core also provides the shared PCM ring storage used by the audio profiles,
the `L2capAction` and `PendingActions` types used by every profile, the static
SDP `Service`/`ServiceSet` registry, and the lifecycle/routing traits described
below. See [Architecture](ARCHITECTURE.md) for the sans-IO contract and the
driving loop, and [HCI](HCI.md), [L2CAP](L2CAP.md), [GAP](GAP.md), and
[SDP](SDP.md) for layer behavior.

## Lifecycle and shared actions

Every facade is driven the same way, regardless of profile:

- `CoreEventHandler::handle_core_event` consumes a borrowed core event.
- `Registrar::register` installs the facade's PSM policies and assigns their
  owner in one step, so registration and routing cannot drift apart.
- `Timeline` supplies `handle_timeout` and `next_deadline`.
- `Listening` adds `listen` and `is_listening` for passive roles.
- `Profile` bundles event handling, registration, and timers;
  `ActionProfile` adds `ActionSource`; `ListeningProfile` adds listening. OBEX
  profiles use the `ObexProfile`/`ListeningObexProfile` bundles instead.

Channel-scoped L2CAP events carry the `OwnerId` assigned to their PSM or
channel, and SDP client and SDP-channel events carry the owner of their
transaction. `RoutedHandler` and `dispatch` deliver an owned event only to the
matching facade and broadcast link, security, GAP, SCO, and other unowned
events to everyone. The ownerless `poll_event` route remains available when
routing is not needed.

Profiles return the core's shared `L2capAction` for SDP and L2CAP operations.
Profiles with extra operations (HFP/HSP SCO) wrap it in their own enum, which
implements `ProfileAction`. `L2capAction::apply`/`apply_for` and the
`ProfileAction` equivalents apply an action to any `HostOps` implementation,
and `drive`/`drive_for` apply a facade's queued actions and retry deferred
operations in one call. The ownerless forms act as `OwnerId::UNOWNED`; an
operation against another owner's channel fails with `Error::NotOwner`.

`PendingActions` is the bounded retry bundle for operations that returned
`WouldBlock` (L2CAP, SCO, and SDP). Every service pass must retry it or the
deferred operation is dropped. `poll_action` hands an action over for good, so a
hand-written apply loop checks `PendingActions::can_defer` before each poll;
what it leaves in the facade is still there on the next pass. An action waits
until the earlier SDU of its owner has left, whatever channel it is for. The
loop also calls `ActionSource::action_applied` after an action that did not
fail, which lets AVRCP keep a busy channel from holding back the other one.
`Driver` packages
the retry queue with the register/service/time lifecycle for a lightweight
multi-profile driver. The exact trait bounds and helper signatures are in the
[core rustdoc](https://docs.rs/bt-classic-core/latest/bt_classic_core/); the
rationale is in [Decisions](DECISIONS.md).

## SDP record helpers

The core exposes a profile-neutral view over a decoded attribute list:
`RecordView` reads service classes, profile version, L2CAP PSM, RFCOMM channel,
and common typed attributes; `SdpRecordError` reports missing or malformed
attributes. `sdp_discovery_attributes!` expands to the common client attribute
set plus profile-specific ranges, and the profile record macros keep their
default `ServiceName` while accepting an optional name override.

Shared attribute IDs (`SERVICE_NAME`, `PROVIDER_NAME`, `GOEP_L2CAP_PSM`,
`RFCOMM_PSM`, and `SUPPORTED_FEATURES`) are defined once in
`bt_classic_core::sdp` and re-exported or aliased by the profile crates. The
record-composition macros and the service registry are described in
[SDP](SDP.md); the generated record types are in the profile crates' rustdoc.

## Profile crates

Each profile crate is independent and sans-IO. It exposes a single-profile
facade, a session-less form where the composed stack needs to share a
transport, and its SDP record helpers. The profile document listed for each
crate is the canonical description of roles, state machines, wire behavior, and
pitfalls; the links point to the rustdoc for exact names.

### A2DP (`bt-classic-a2dp`)

`A2dpSource` and `A2dpSink` are the two facades. Both borrow caller-provided
interleaved 16-bit PCM storage (`PcmRing`), expose state, codec, channel, PCM,
and event accessors, and return the shared `L2capAction` for control work. The
source produces media packets through `poll_media`; the sink consumes PCM
through its read/discard accessors and can queue or report AVDTP delay. The
SBC codec and its SDP capability helpers live in `bt-classic-sbc`, re-exported
as `bt_classic_a2dp::codec`. See [A2DP](profiles/A2DP.md) and the
[`bt-classic-a2dp` rustdoc](https://docs.rs/bt-classic-a2dp/latest/bt_classic_a2dp/).

### RFCOMM (`bt-classic-rfcomm`)

`RfcommSession` is the TS 07.10 multiplexer over L2CAP PSM `0x0003`;
`ServerChannel` is a validated server channel in `1..=30`. The session reports
connection, incoming DLC, data, credit, and close events, and applies its
actions to a host. `RfcommRouter` maps server channels and DLCIs to profile
keys, and `RfcommMux` pairs a session with that router and tags each event with
its owner, which is the reusable basis for shared-session composition. See
[RFCOMM](profiles/RFCOMM.md) and the
[`bt-classic-rfcomm` rustdoc](https://docs.rs/bt-classic-rfcomm/latest/bt_classic_rfcomm/).

### SPP (`bt-classic-spp`)

`Spp` is the serial-port facade that owns a session for one-profile
applications; `SppCore` is the session-less form, and `SppView` pairs the core
with a caller-owned session. The facade discovers the peer's Serial Port
service, opens the advertised RFCOMM channel (or skips discovery with
`connect_channel`), transports a byte stream, and reports partial writes and
write-readiness. See [SPP](profiles/SPP.md) and the
[`bt-classic-spp` rustdoc](https://docs.rs/bt-classic-spp/latest/bt_classic_spp/).

### HSP and HFP (`bt-classic-hsp`, `bt-classic-hfp`)

HSP and HFP are separate crates. Each exposes both roles as facades
(`HspHeadset`/`HspAudioGateway`, `HfpHandsFree`/`HfpAudioGateway`) and a
session-less core (`HspCore`/`HfpCore`) that the composed stack drives. The
facades borrow caller-provided PCM pairs: HSP uses an 8-bit pair, while HFP
uses a 16-bit pair that exposes both 8-bit narrowband (CVSD) and 16-bit
wideband (mSBC) accessors. The profiles own the AT engine, the service-level
connection, codec negotiation, and SCO routing; the application owns call
policy. See [HSP and HFP](profiles/HFP.md)
and the [`bt-classic-hfp`](https://docs.rs/bt-classic-hfp/latest/bt_classic_hfp/)
and [`bt-classic-hsp`](https://docs.rs/bt-classic-hsp/latest/bt_classic_hsp/)
rustdoc.

### AVCTP and AVRCP (`bt-classic-avrcp`)

`AvrcpController` and `AvrcpTarget` share the AVCTP transaction layer and AV/C
codec but expose separate roles. `AvrcpCoverArt` is an optional, separate
facade over the OBEX/BIP Image Pull client/server used by AVRCP 1.6 cover art;
the core AVRCP facades carry no cover-art state or image buffers. Buffer
capacity profiles select the facade sizes, with `Default*` and `Small*` type
aliases for the common cases. See [AVRCP](profiles/AVRCP.md) and the
[`bt-classic-avrcp` rustdoc](https://docs.rs/bt-classic-avrcp/latest/bt_classic_avrcp/).

### OBEX, GOEP, and BIP (`bt-classic-obex`)

`ObexSession` is the transport-neutral protocol core: it owns OBEX semantics
and the bounded event queue, but no handle, channel, RFCOMM, or SDP state.
`ObexL2capTransport` and `ObexRfcommTransport` own bearer policy and lifecycle
and take `&mut ObexSession` for operations that need protocol state.
`ObexBearer` is the server-side bearer surface; `DualBearer` implements it for
the first-connection-wins combination of both transports. Profile clients use the
core declarative `SdpProbeDescriptor`/`SdpProbe` flow (with the historical
`ObexDiscovery` wrapper kept for runtime-pattern callers), and
`drive_obex`/`drive_obex_for` apply a facade's L2CAP/SDP and RFCOMM action
queues. `ObexAction` wraps either an `L2capAction`
or an `RfcommObexAction`. See [OBEX and BIP](profiles/OBEX.md) and the
[`bt-classic-obex` rustdoc](https://docs.rs/bt-classic-obex/latest/bt_classic_obex/).

### PBAP (`bt-classic-pbap`)

`PbapClient` is the Phonebook Access client. Servers are split by bearer at
construction: `PbapL2capServer`, `PbapRfcommServer`, and the dual `PbapServer`
(one shared `ObexSession`, first connection wins). The crate also provides the
typed application-parameter codec, repository/phonebook path helpers, a bounded
vCard-listing parser, and PCE/PSE SDP record constructors. See
[PBAP](profiles/PBAP.md) and the
[`bt-classic-pbap` rustdoc](https://docs.rs/bt-classic-pbap/latest/bt_classic_pbap/).

### MAP (`bt-classic-map`)

`MapClient` is the MAS client. MAS servers are split by bearer like PBAP:
`MapL2capServer`, `MapRfcommServer`, or the dual `MapServer`.
`MapNotificationClient` and the corresponding MNS server types cover the
notification channel. The crate provides the MAP application-parameter codec,
mailbox/listing parsers, the bMessage envelope, event-report parsing, and
MAS/MNS SDP record constructors. See [MAP](profiles/MAP.md) and the
[`bt-classic-map` rustdoc](https://docs.rs/bt-classic-map/latest/bt_classic_map/).

### HID (`bt-classic-hid`)

`HidHost` and `HidDevice` cover the HIDP host and device roles over the control
(`0x0011`) and interrupt (`0x0013`) L2CAP channels, including boot and report
protocols. The facades use the shared `L2capAction` under the `HidAction`
alias. A bounded report-descriptor walker decides whether report IDs precede
report data, but the application owns descriptors, reports, and device policy.
See [HID](profiles/HID.md) and the
[`bt-classic-hid` rustdoc](https://docs.rs/bt-classic-hid/latest/bt_classic_hid/).

### PAN (`bt-classic-pan`)

`Pan` is the NAP/GN/PANU facade over BNEP on L2CAP PSM `0x000F`. It discovers
or accepts the peer's PAN service, performs the BNEP setup handshake, transports
Ethernet frames, and enforces the peer's network-type and multicast filters.
The application owns the Ethernet interface, IP configuration, routing, and any
bridging. See [PAN](profiles/PAN.md) and the
[`bt-classic-pan` rustdoc](https://docs.rs/bt-classic-pan/latest/bt_classic_pan/).

## Composed stack (`bt-classic-stack`)

`ComposedStack` composes one role each of A2DP, AVRCP, HFP, and HSP, the SPP
core, and the opt-in PBAP PSE and MAP MAS/MNS servers around one shared RFCOMM
multiplexer. Its crate features select which roles are compiled; `Config`
selects the active role among them and validates that RFCOMM channels and L2CAP
PSMs are unique and advertised by the static service registry. `Media` carries
the caller-owned PCM storage for the audio roles.

The stack registers PSM owners, routes channel-scoped core events by owner,
drains the shared RFCOMM mux, applies each facade's actions with its owner,
retries deferred operations, and aggregates deadlines. It exposes typed
accessors for the composed facades. `disconnect_rfcomm` tears down the one
multiplexer and therefore every RFCOMM profile; A2DP and AVRCP use independent
L2CAP channels. See the
[`bt-classic-stack` README](../bt-classic-stack/README.md),
[`bt-classic-stack` rustdoc](https://docs.rs/bt-classic-stack/latest/bt_classic_stack/),
and [Entry points](ENTRY_POINTS.md#decision-table).

## Entry-point facade (`bt-classic`)

`bt-classic` contains no types or composition logic of its own. It re-exports
`bt-classic-core` as `core` (always) and each profile crate and
`bt-classic-stack` behind features. `prelude` re-exports common core vocabulary
only. Role selection stays on `bt-classic-stack`, so a composed application
depends on both crates. See
[`bt-classic` README](../bt-classic/README.md),
[`bt-classic` rustdoc](https://docs.rs/bt-classic/latest/bt_classic/), and
[Entry points](ENTRY_POINTS.md).

## Embassy adapter (`bt-classic-embassy`)

`Runner` is the async adapter over a `bt-hci` transport: each pass drains core
events, applies profile actions from `Application::service`, writes pending
packets, then selects between controller input and the earliest deadline.
`BlockingRunner` provides the same loop for a non-blocking transport.
`Application` forwards core events to profile facades, supplies profile
deadlines and actions, and can queue `HostAction` values (a pairing decision or
a disconnect) that the runner applies after `service`, when the borrowing event
is gone. `Actions` wraps the core `Driver`. See the
[`bt-classic-embassy` README](../bt-classic-embassy/README.md), the
[`bt-classic-embassy` rustdoc](https://docs.rs/bt-classic-embassy/latest/bt_classic_embassy/),
and [Architecture](ARCHITECTURE.md#bt-classic-embassy-adapter).
