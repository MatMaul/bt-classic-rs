# `bt-classic-sansio` — Core Protocol Implementation Plan

**Status:** M0–M6 implemented; M7 is next. This document describes the full target architecture; §0.1 records the current implementation snapshot and deviations.  
**Target:** BR/EDR (“Bluetooth Classic”) host stack, no LE  
**Primary crate:** `bt-classic-sansio`  
**Later adapter:** `bt-classic-embassy` (or similar), built on `bt-hci`

## 0. Executive summary

- The repository is a Cargo workspace containing `bt-classic-sansio`, a `no_std`, allocation-free-by-default, non-async protocol core.
- The core is **sans-IO**: the caller feeds it HCI events, ACL data, and time; the core returns HCI commands, ACL fragments, application events, and timer deadlines. It never performs I/O, never blocks, and owns no clock.
- Implement the stack in layers: **HCI codec/core → L2CAP → GAP connectivity/security → SDP**. SDP runs over L2CAP; GAP provides discovery, connection, and security.
- Use bounded storage (`heapless` collections and const-generic capacities) so the library works on embedded targets without a global allocator.
- Keep the HCI boundary narrow and byte-oriented on ingress, typed on egress. The later `bt-hci`/embassy adapter is a translation layer, not a dependency of the core.

### 0.1 Current implementation status (as of M6.4)

| Milestone | Status |
|---|---|
| M0 — Workspace and skeleton | Complete |
| M1 — HCI codec and Stack core | Complete |
| M2 — GAP connectivity and discovery | Complete |
| M3 — L2CAP basic mode | Complete |
| M4 — GAP security | Complete |
| M5 — SDP | Complete |
| M6.1 — HCI and ACL golden vectors | Complete |
| M6.2 — EIR golden vectors | Complete |
| M6.3 — L2CAP signaling golden vectors | Complete |
| M6.4 — SDP golden vectors | Complete |
| M7–M9 | Planned |

Implemented now:

- Workspace split, crate skeleton, feature flags, formatting/lint configuration, CI, and README.
- The full HCI command subset in §6.2, including byte encoding.
- Parsing for the full HCI event subset in §6.3, with bounds checks, malformed-input rejection, and tolerant handling of unknown events and trailing bytes.
- ACL header/PB/broadcast helpers and outbound ACL fragmentation.
- `Stack` initialization, command queue, command completion/status correlation, command timeout, command credit tracking, ACL credit tracking, and a bounded event queue.
- GAP local configuration requests (name, Class of Device, scan enable, page/accept timeouts).
- Inquiry with cancel, inquiry-result handling, EIR parsing, and a bounded, deduplicating device cache with oldest-first eviction.
- Remote name request/cancel and a bounded name result buffer.
- Outbound connect/cancel, inbound accept/reject, auto-accept policy, disconnect cleanup, and host-side safety timeouts.
- Post-connection remote feature/version discovery and role tracking.
- L2CAP signaling (connection, configuration, disconnection, echo, and information requests), dynamic channel allocation, a bounded PSM registry, symmetric configuration, ACL segmentation/reassembly, application data events, TX backpressure, per-handle ACL accounting, and signaling timeouts.
- GAP security state per connection, link-key request/reply/notification, Secure Simple Pairing (IO capability, numeric comparison, passkey, OOB, completion), legacy PIN pairing, authentication/encryption commands and events, per-PSM security requirements, and redacted secret values.
- SDP data elements and UUIDs, all request/response PDUs, a static server with continuation, a client transaction FSM, and SDP-over-L2CAP end-to-end tests.
- A scripted fake HCI controller and tests for initialization, failures, timeouts, malformed events, event overflow, ACL credits, fragmentation, inquiry, names, connection, cancellation, disconnection, security, and SDP.
- A two-stack simulated ACL link with a 27-byte ACL MTU for L2CAP open/configure/data/close scenarios, including rejection, overrun, and timeout paths.
- An unpublished `bt-classic-test-vectors` crate with an embedded, std-only JSONL loader, schema validation, provenance documentation, and an independent corpus for HCI command encoding, HCI event decoding, ACL headers/packets, EIR, L2CAP signaling/configuration, SDP data elements/PDUs, and SDP server responses.

Current deviations and notes:

- Tests live in `bt-classic-tests/` (integration tests plus the fake controller); unit tests remain alongside their modules in the library crate. The M6 golden-vector corpus lives in the unpublished `bt-classic-test-vectors/` crate and covers HCI, EIR, L2CAP, and SDP.
- `Stack::queue_acl()` is exposed as a low-level M1 API for ACL flow-control tests and adapter use. L2CAP uses its own channel TX path so SDUs can be segmented without an intermediate ACL-sized copy; applications should normally use the higher-level L2CAP or profile APIs.
- ACL completed-packet accounting is global with per-connection tracking on each `Connection`; reports for unknown handles are counted and exposed through `unknown_completed_packets()`.
- The application `Event` enum carries the M1–M5 variants, including the L2CAP channel/data events, the security request/completion events, and the SDP events.
- `gap`, `l2cap`, the security procedures, and `sdp` implement their milestones (M2–M5).
- The device cache holds 16 entries and stores names up to 64 octets and EIR up to 240 octets. Cache slots referenced by unconsumed events are never evicted; if every slot is pinned, the new discovery result is dropped rather than corrupting a pending event.
- Initialization treats `Set Event Mask Page 2`, security setup, and controller-to-host flow-control setup as optional where the controller reports an unsupported command/feature. Required init stages abort with `Event::InitFailed`.

Current validation commands:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo build -p bt-classic-sansio --target riscv32imac-unknown-none-elf --no-default-features`
- `RUSTDOCFLAGS='-D warnings' cargo doc -p bt-classic-sansio --no-deps --all-features` (local check; not in CI yet)

## 1. Scope

### In scope for the first complete core

- BR/EDR HCI command/event/ACL subset needed by GAP, L2CAP, and SDP.
- L2CAP BR/EDR:
  - Signaling channel (CID `0x0001`).
  - Basic mode (Mode 0) connection-oriented channels.
  - Connection, configuration, disconnection, echo, information requests.
  - MTU negotiation, ACL segmentation/reassembly, PSM registry.
- GAP BR/EDR:
  - Local device configuration (name, class of device, discoverable/connectable).
  - Inquiry-based device discovery and EIR parsing.
  - Remote name discovery and a bounded device cache.
  - ACL connection establishment, incoming connection accept/reject, disconnection.
  - Remote feature/version discovery and role tracking.
  - Security state tracking, legacy PIN and Secure Simple Pairing (SSP) host-side event handling.
- SDP:
  - Data-element codec and UUID types.
  - SDP server with a static service-record database, search, attribute retrieval, search-attribute, continuation state, and error responses.
  - SDP client for the same PDUs, with app-driven continuation.
  - SDP over L2CAP PSM `0x0001`.

### Explicitly out of scope for the first milestones

- LE, LE Audio, ISO, and dual-mode controller management.
- SCO/eSCO audio, voice settings, and synchronous links.
- L2CAP Enhanced Retransmission Mode (ERTM) and Streaming Mode.
- L2CAP connectionless/broadcast and AMP.
- RFCOMM, A2DP, AVRCP, HID, PAN, OBEX, and other profiles.
- Host-side cryptographic pairing computations. BR/EDR pairing is controller-assisted; the host handles the HCI event flow and key storage policy.
- Persistent link-key storage. The application owns persistence; the stack emits events and exposes reply APIs.
- Link policy (sniff, park, role switch policy) and power management.
- HCI transport framing (UART, USB, SDIO, Linux sockets). The adapter/transport handles framing, CRC, and packet boundaries.

### Assumptions

- One `Stack` instance represents one BR/EDR controller/host.
- A controller can have multiple simultaneous ACL connections, bounded by configuration.
- The application drives the stack from a single task/thread. No internal locking or interior mutability.
- Time is supplied by the caller. The crate never reads a clock.
- A link-key store, if any, lives in the application and is accessed in response to stack events.

## 2. Design principles

1. **Sans-IO, always.** Core APIs are synchronous functions over `&mut self`. No `async`, no futures, no blocking calls, no callbacks into user code.
2. **Deterministic and testable.** All output is a function of inputs and supplied time. A simulated HCI link produces reproducible tests.
3. **`no_std`, no heap by default.** `heapless` collections and const generics provide bounded storage. An optional `alloc` feature may be added later for hosts that want dynamic capacity, but it must not change the protocol API.
4. **HCI-implementation agnostic.** The core does not depend on `bt-hci`, `embassy`, or any transport crate. Ingress is raw HCI event/ACL data; egress is a typed command enum that can be encoded to bytes or mapped to another HCI API.
5. **No panics on untrusted input.** Malformed packets, invalid CIDs, overflowing lengths, and bad SDP data are rejected and reported, never indexed unchecked.
6. **No `unsafe` in this crate.** Prefer safe slice operations. Dependencies may use `unsafe` internally, but the protocol code must not.
7. **Bounded resource use.** Every queue, table, buffer, and parser depth has a compile-time limit. Overflow behavior is documented and observable.
8. **Layered, but not over-abstracted.** L2CAP, GAP, and SDP are internal modules with clear interfaces; the public `Stack` remains the primary API. Profile crates in the future can use the lower-level L2CAP/SDP APIs.

## 3. Workspace and crate layout

The root is now a virtual workspace; the protocol crate lives in `bt-classic-sansio/`, the integration tests live in the unpublished `bt-classic-tests/` crate, and the planned golden-vector corpus lives in the unpublished `bt-classic-test-vectors/` crate.

```text
bt-classic-rs/
├── Cargo.toml                 # [workspace]
├── Cargo.lock
├── PLAN.md
├── README.md                  # sans-IO contract + minimal usage sketch
├── clippy.toml
├── rustfmt.toml
├── .github/
│   └── workflows/ci.yml
├── bt-classic-sansio/
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs             # #![no_std], #![deny(unsafe_code)]
│       ├── error.rs
│       ├── time.rs            # Instant, Duration, wrap-safe deadlines
│       ├── addr.rs            # BdAddr, ConnHandle, ClassOfDevice, roles, keys
│       ├── event.rs           # top-level application Event enum (M1–M5 variants)
│       ├── stack.rs           # Stack, ingress/egress, scheduler, queues
│       ├── hci/
│       │   ├── mod.rs
│       │   ├── cmd.rs         # typed HCI Command + encode
│       │   ├── event.rs       # HCI event parsing
│       │   ├── acl.rs         # ACL header helpers, PB/BC flags
│       │   └── codes.rs       # Status, opcodes, event codes, masks
│       ├── gap/
│       │   ├── mod.rs         # GAP value types, inquiry params, device/connection views
│       │   ├── config.rs      # SecurityConfig, ScanEnable re-export
│       │   ├── eir.rs         # EIR record parser
│       │   ├── security.rs    # security state and pairing procedures
│       │   └── state.rs       # bounded GAP state (cache, connections, procedures)
│       ├── l2cap/
│       │   ├── mod.rs         # public value types and constants
│       │   ├── signal.rs      # signaling command codec and config options
│       │   └── state.rs       # channel table, PSM registry, FSM, TX/RX
│       └── sdp/
│           ├── mod.rs
│           ├── element.rs     # data-element codec
│           ├── error.rs
│           ├── pdu.rs         # PDU codec
│           ├── server.rs      # static service-record server
│           ├── state.rs       # client transaction FSM
│           ├── client.rs
│           └── uuid.rs
├── bt-classic-test-vectors/
│   ├── Cargo.toml             # publish = false; std-only test support
│   ├── README.md              # schema, contribution, and update workflow
│   ├── schema/
│   │   └── vector.schema.json
│   ├── src/
│   │   ├── lib.rs             # embedded JSONL loader and corpus validation
│   │   └── json.rs            # minimal std-only JSON parser
│   └── vectors/
│       ├── hci_commands.jsonl # M6.1
│       ├── hci_events.jsonl   # M6.1
│       ├── acl.jsonl          # M6.1
│       ├── eir.jsonl          # M6.2
│       ├── l2cap_signaling.jsonl  # M6.3 (planned)
│       ├── sdp_elements.jsonl     # M6.4 (planned)
│       └── sdp_pdus.jsonl         # M6.4 (planned)
└── bt-classic-tests/
    ├── Cargo.toml             # publish = false
    └── tests/
        ├── support/
        │   ├── mod.rs
        │   └── fake_controller.rs
        ├── hci_codec.rs
        ├── golden_hci.rs
        ├── golden_eir.rs
        ├── golden_sdp.rs
        ├── golden_l2cap_link.rs
        ├── stack_init.rs
        ├── stack_errors.rs
        ├── stack_acl.rs
        ├── stack_gap.rs
        ├── stack_security.rs
        ├── stack_l2cap.rs
        └── stack_sdp.rs
```

The M4–M5 modules (`gap/security.rs`, `sdp/element.rs`, `sdp/pdu.rs`, `sdp/server.rs`, `sdp/client.rs`, `sdp/state.rs`, `sdp/uuid.rs`, and the security/SDP scenario test files) are present. L2CAP basic mode lives in `l2cap/signal.rs` and `l2cap/state.rs`; ERTM gets its own module later. The M6 golden-vector crate is present and currently contains the M6.1 HCI/ACL and M6.2 EIR corpus files; the L2CAP and SDP vector files arrive with M6.3 and M6.4.

`bt-classic-test-vectors` is test-only: it is unpublished, may use `std`, and must never become a normal dependency of `bt-classic-sansio`. It embeds its JSONL corpus with `include_str!` so tests are hermetic; `bt-classic-sansio` and `bt-classic-tests` consume it as a dev-dependency only.

Root `Cargo.toml`:

```toml
[workspace]
members = ["bt-classic-sansio", "bt-classic-tests", "bt-classic-test-vectors"]
resolver = "3"
```

`bt-classic-sansio/Cargo.toml` (versions pinned to current stable at implementation time):

```toml
[package]
name = "bt-classic-sansio"
version = "0.1.0"
edition = "2024"
rust-version = "1.85"

[dependencies]
heapless = "0.8"            # latest compatible at implementation time
defmt = { version = "0.3", optional = true }

[features]
default = []
defmt = ["dep:defmt"]
std = []                    # tests/tools only; core remains no_std

[lints.rust]
unsafe_code = "deny"
```

Do not add async runtimes, `std`, or `bt-hci` as dependencies of the core crate. The `std` feature only gates test/tooling conveniences and must never be required by the protocol code. The new `bt-classic-test-vectors` crate is a dev-dependency only; it may use `std` and test-only dependencies without affecting the core's dependency graph.

## 4. Sans-IO API

The API below is illustrative; names may change during the first prototype. The semantic contract is what matters.

### 4.1 Contract

The core consumes:

- HCI events: `(event_code: u8, params: &[u8])`
- HCI ACL data: `(handle: ConnHandle, pb: PbFlag, data: &[u8])`
- Time: `now: Instant`
- Application requests (`connect`, `send`, `start_inquiry`, `sdp_query`, …)

The core produces:

- HCI commands: typed `hci::Command` values; encodable to bytes or mappable to an HCI library.
- HCI ACL fragments: `(handle, pb, &[u8])`, borrowing a caller-supplied output buffer.
- Application events: `Event<'_>`, borrowing stable internal storage.
- Timer state: `next_deadline() -> Option<Instant>`.

No method calls into the application, the controller, or a clock.

### 4.2 Public types

```rust
pub struct Stack<
    const MAX_CONNECTIONS: usize = 4,
    const MAX_L2CAP_CHANNELS: usize = 8,
    const ACL_MTU: usize = 1024,
    const L2CAP_MTU: usize = 672,
    const MAX_EVENTS: usize = 16,
> { /* private */ }

pub type DefaultStack = Stack<4, 8, 1024, 672, 16>;

impl<...> Stack<...> {
    pub fn new(config: StackConfig) -> Self;

    /// Queue the HCI initialization sequence. Emits `Event::Ready` when complete.
    pub fn init(&mut self, now: Instant);

    // ---- ingress ----
    pub fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), Error>;
    pub fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), Error>;
    pub fn handle_timeout(&mut self, now: Instant);

    // ---- egress ----
    pub fn next_deadline(&self) -> Option<Instant>;
    pub fn poll_command(&mut self) -> Option<hci::Command>;
    /// `out` must have room for the next fragment; see `max_acl_fragment()`.
    pub fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>>;
    pub fn poll_event(&mut self) -> Option<Event<'_>>;
    pub fn max_acl_fragment(&self) -> usize;
}

pub struct AclTx<'a> {
    pub handle: ConnHandle,
    pub pb: PbFlag,
    pub data: &'a [u8],
}
```

M1 implements `StackConfig`, the constructor, `init`, all ingress/egress methods above, `max_acl_fragment`, state accessors, and a low-level `queue_acl(handle, pb, data)` used by the ACL flow-control tests and future L2CAP. M2 adds the GAP requests (`start_inquiry`, `cancel_inquiry`, `connect`, `cancel_connect`, `accept_connection`, `reject_connection`, `disconnect`, `remote_name`, `cancel_remote_name`, and the local configuration setters) and the connection/device accessors. M3 adds the L2CAP API (`register_psm`, `l2cap_connect`, `l2cap_accept`, `l2cap_reject`, `l2cap_send`, `l2cap_disconnect`, and channel accessors). The security and SDP methods shown later in this section are introduced in M4–M5.

`poll_command` returns an owned, fixed-size command. The caller is expected to send every action it polls before polling again. The adapter must check its transport’s readiness before polling. This is the usual sans-IO “actions returned must be delivered” contract.

Application-facing API is grouped by feature but implemented as `Stack` methods to avoid borrow conflicts:

```rust
// GAP
pub fn start_inquiry(&mut self, now: Instant, params: InquiryParams) -> Result<(), Error>;
pub fn cancel_inquiry(&mut self) -> Result<(), Error>;
pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error>;
pub fn cancel_connect(&mut self, addr: BdAddr) -> Result<(), Error>;
pub fn accept_connection(&mut self, addr: BdAddr, role: Role) -> Result<(), Error>;
pub fn reject_connection(&mut self, addr: BdAddr, reason: RejectReason) -> Result<(), Error>;
pub fn disconnect(&mut self, handle: ConnHandle, reason: DisconnectReason) -> Result<(), Error>;
pub fn remote_name(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error>;

// Security
pub fn authenticate(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error>;
pub fn encrypt(&mut self, now: Instant, handle: ConnHandle, enable: bool) -> Result<(), Error>;
pub fn reply_io_capability(&mut self, addr: BdAddr, caps: IoCapabilities) -> Result<(), Error>;
pub fn reply_user_confirmation(&mut self, addr: BdAddr, accept: bool) -> Result<(), Error>;
pub fn reply_passkey(&mut self, addr: BdAddr, passkey: u32) -> Result<(), Error>;
pub fn reply_pin(&mut self, addr: BdAddr, pin: &[u8]) -> Result<(), Error>;
pub fn reply_link_key(&mut self, addr: BdAddr, key: &LinkKey) -> Result<(), Error>;
pub fn reject_pairing(&mut self, addr: BdAddr, reason: Status) -> Result<(), Error>;

// L2CAP
pub fn register_psm(&mut self, psm: u16, policy: PsmPolicy) -> Result<(), Error>;
pub fn l2cap_connect(&mut self, now: Instant, handle: ConnHandle, psm: u16) -> Result<ChannelId, Error>;
pub fn l2cap_accept(&mut self, cid: ChannelId) -> Result<(), Error>;
pub fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error>;
pub fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error>;
pub fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error>;

// SDP
pub fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error>;
pub fn sdp_search(
    &mut self,
    handle: ConnHandle,
    pattern: &[Uuid],
    max_records: u16,
) -> Result<(), Error>;
pub fn sdp_get_attributes(
    &mut self,
    handle: ConnHandle,
    record_handle: u32,
    attributes: &[AttributeRange],
    max_bytes: u16,
) -> Result<(), Error>;
pub fn sdp_search_attributes(
    &mut self,
    handle: ConnHandle,
    pattern: &[Uuid],
    attributes: &[AttributeRange],
    max_bytes: u16,
) -> Result<(), Error>;
pub fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error>;
pub fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error>;
```

`ChannelId` is a newtype around the local L2CAP CID. `ConnHandle` is a newtype around the 12-bit HCI connection handle.

### 4.3 Driving loop

An async adapter and a blocking adapter both reduce to the same loop shape:

```rust
stack.init(now);

loop {
    // 1. Deliver everything the stack wants to send.
    while let Some(cmd) = stack.poll_command() {
        controller.send_command(&cmd)?;
    }
    let mut buf = [0u8; MAX_ACL];
    while let Some(tx) = stack.poll_acl(&mut buf) {
        controller.send_acl(tx.handle, tx.pb, tx.data)?;
    }

    // 2. Deliver application events.
    while let Some(event) = stack.poll_event() {
        application.handle(event);
    }

    // 3. Wait for controller input or the next stack deadline, whichever is first.
    match controller.next_input(stack.next_deadline()) {
        Input::Event(code, params) => stack.handle_hci_event(now, code, params)?,
        Input::Acl(handle, pb, data) => stack.handle_acl_data(now, handle, pb, data)?,
        Input::Timeout => stack.handle_timeout(now),
        Input::None => {}
    }
}
```

The adapter owns the time source and the controller. The core owns only protocol state.

### 4.4 Time and timers

- `Instant` is a `u64` microsecond counter since an arbitrary epoch, wrapped in a newtype.
- `Duration` is `u64` microseconds.
- Deadline comparisons must be wrap-safe. Store absolute deadlines and compare with wrapping subtraction, or use a documented monotonic assumption. Prefer wrap-safe helpers from `time.rs`.
- Internal timers are plain fields in the owning state machine:
  - HCI command completion timeout.
  - GAP connect/authentication/encryption procedures.
  - L2CAP signaling RTX.
  - SDP response timeout.
- `next_deadline()` returns the minimum active deadline. `handle_timeout(now)` expires all due timers and drives the affected state machines. There is no global timer wheel.
- Timer durations are configurable with spec-recommended defaults. Do not hard-code a single aggressive timeout that breaks slow controllers.

M1 implements wrap-safe `Instant::reached`/`elapsed_since` helpers and a configurable command timeout (default 5 s). Because `poll_command()` has no `now` parameter, the stack records the most recent `Instant` supplied to `init`, ingress, or a request method and uses it when arming the in-flight command deadline.

### 4.5 Event delivery and borrow model

Events may carry variable-length data (device names, EIR, L2CAP payloads, SDP attribute lists). Copying all of it into an event queue would waste RAM. The chosen model:

- The event queue stores **small metadata only** (event kind, indices, lengths, handles).
- Variable payloads live in stable internal storage (device cache entry, per-channel RX buffer, SDP response buffer).
- `poll_event(&mut self) -> Option<Event<'_>>` resolves the metadata into a borrowed `Event` view.
- While an event is pending, the owning buffer is not reused. If new ingress would overwrite an unconsumed payload, the stack drops the new data and increments an overrun counter (and may emit `Event::RxOverrun`).
- The caller should drain events promptly. The borrow checker prevents calling ingress methods while a returned event is alive, which makes the invariant hard to violate.
- For L2CAP application data, one complete PDU per channel is held at a time. `l2cap_send` and received data both use bounded per-channel buffers.
- SDP client continuation is app-driven in the first version: each response is surfaced, then the application calls `sdp_continue`. This guarantees a single response buffer per client transaction and avoids event/data aliasing.

M1 events are all fixed-size. M2 adds the first payload-bearing variants: `DeviceDiscovered` and `RemoteName` store compact `EventMeta` indices and resolve their data from stable, bounded GAP storage in `poll_event`. M3 adds `L2capData`, which resolves from the channel RX buffer. The caller's borrow of the returned event prevents the storage from being reused by concurrent ingress.

### 4.6 Backpressure and error semantics

- `l2cap_send` returns `Error::WouldBlock` when the channel TX buffer is busy; the application retries after the next poll cycle or after `Event::TxReady`.
- `l2cap_connect` returns `Error::NoResources` when the channel table is full.
- `handle_hci_event` / `handle_acl_data` return `Err` for malformed input but must not leave the stack in an inconsistent state. A malformed packet is dropped; the connection/channel remains usable where the spec allows it.
- Event queue overflow is observable: increment `events_dropped` and coalesce where possible. Discovery results are also retained in the device cache, so a lost notification does not lose the discovered device.
- Unknown HCI events, unknown L2CAP signaling commands, and unsupported SDP PDUs are handled per spec (ignore or send the proper error/reject), not treated as fatal.

M1 implements these rules for HCI ingress, initialization, and `queue_acl` (`NoResources` when the ACL TX queue is full, `BufferTooSmall` for oversized payloads). M3 implements the L2CAP-specific behavior: `l2cap_send` returns `WouldBlock` while the channel TX buffer is busy, `l2cap_connect` returns `NoResources` when the channel table is exhausted, and malformed L2CAP PDUs are dropped without disturbing other channels.

## 5. Core state and memory

### 5.1 Stack state

```text
Stack
├── hci: HciState
│   ├── buffer sizes, supported features, local bd_addr
│   ├── command queue + in-flight command + command credits
│   ├── ACL credit counters
│   └── init procedure
├── gap: GapState
│   ├── local config (name, CoD, scan enable)
│   ├── inquiry/discovery state
│   ├── connections table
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

This is the target layout. As of M5 the `hci`, initialization, ACL TX, event-queue, `gap`, `l2cap`, security, and `sdp` state trees exist.

### 5.2 HCI command scheduler

- The core keeps at most one HCI command in flight. This is sufficient for the initial scope and avoids a complex command-credit scheduler.
- A small bounded queue (`MAX_PENDING_COMMANDS`, default 4) holds commands generated by initialization, GAP, and security procedures.
- Each queued command carries a `CommandContext` identifying its owner:
  - `HciInit`
  - `GapInquiry`
  - `GapConnect`
  - `GapDisconnect`
  - `GapRemoteName`
  - `GapLinkInfo`
  - `GapSecurity`
  - `GapSecurityReply`
- On `Command Status`, check the status. If it is success, record that the controller accepted the command, release the in-flight slot, and keep the procedure waiting for its asynchronous completion event. If it is an error, abort the procedure and emit the corresponding failure event.
- On `Command Complete`, parse the return parameters according to the opcode and release the in-flight slot.
- Track `Num_HCI_Command_Packets` from both event types. Do not issue a new command while the credit is zero.
- A command completion timeout (default on the order of seconds, configurable) aborts the procedure and emits an error event. Do not reset the controller automatically.

M1 implements the `HciInit` context. Because every init command is synchronous and reports through `Command Complete`, a success `Command Status` for an init command is treated as a host protocol error. M2 adds the `GapInquiry`, `GapInquiryCancel`, `GapRemoteName`, `GapRemoteNameCancel`, `GapConnect`, `GapConnectCancel`, `GapAccept`, `GapReject`, `GapDisconnect`, `GapDisconnectRaw`, `GapLinkInfo`, and `GapConfig` contexts, including the asynchronous-wait path and per-procedure safety timers.

### 5.3 ACL flow control

- `Read Buffer Size` supplies the controller ACL payload limit and `Total_Num_ACL_Data_Packets`.
- The compile-time `ACL_MTU` const is an upper bound for buffers and advertised capability; the runtime fragment size is `min(ACL_MTU, controller ACL payload limit, caller output buffer)`.
- The stack maintains a global count of outstanding ACL fragments and only emits fragments while `outstanding < total`.
- `Number Of Completed Packets` decrements the count per connection handle. Log/handle handles that are not in the connection table.
- A controller with a small ACL MTU simply produces more fragments; L2CAP segmentation must respect it.
- If the host configures controller-to-host flow control (`Set Controller To Host Flow Control` / `Host Buffer Size`), the stack also limits received packets; the initial implementation can leave this disabled and rely on the transport/controller defaults. Document the choice.

M1 uses a global outstanding count and saturates it when `Number Of Completed Packets` reports more completions than were outstanding. M3 adds per-handle accounting on each `Connection` (visible through `outstanding_acl_packets_for`) and counts reports for unknown handles. Outbound data is queued with `Stack::queue_acl()` in a 2-entry ACL TX queue; L2CAP PDUs are segmented directly from their channel buffers. `poll_acl` segments according to the runtime fragment limit.

### 5.4 Connection table

```rust
struct Connection {
    handle: ConnHandle,
    addr: BdAddr,
    role: Role,
    state: LinkState,          // Connected, Disconnecting, ...
    security: SecurityState,   // authenticated/encrypted/mitm/key size
    features: RemoteFeatures,
    version: Option<RemoteVersion>,
    l2cap: L2capConnectionState,
    // procedure state (connect, auth, encrypt) and timers
}
```

- Allocate a slot on `Connection Complete`; release on `Disconnection Complete`.
- Incoming `Connection Request` uses a pending-request state until the application accepts/rejects or the policy auto-accepts.
- Reject when the table is full, with the HCI “Connection Rejected due to Limited Resources” status.
- On disconnection, close all L2CAP channels for that connection locally and emit the corresponding events before `Event::Disconnected`.

M2 implements the table, pending inbound/outbound procedures, and bounded post-connection link discovery. M3 closes all L2CAP channels on that connection locally, emits `L2capChannelClosed` for each, and releases the per-connection signaling state before `Event::Disconnected`.

### 5.5 Memory budget

Illustrative defaults:

| Item | Default | Approx. RAM |
|---|---:|---:|
| `MAX_CONNECTIONS` | 4 | < 1 KiB |
| `MAX_L2CAP_CHANNELS` | 8 | ~10.7 KiB (8 × 2 × 672 B) |
| `MAX_DEVICES` | 16 | ~1–2 KiB (bounded names) |
| Event metadata queue | 16 entries | < 1 KiB |
| Command queue | 4 commands | ~1 KiB |
| ACL TX queue | 2 × `ACL_MTU` | ~2 KiB (M1) |
| HCI/L2CAP/SDP state | — | ~1–2 KiB |
| **Total** | | **~16–18 KiB** |

- M1 implements the event, command, and ACL TX queues. M2 adds the connection table, pending GAP procedures, the device cache, and link-information state. M3 adds two `L2CAP_MTU` buffers per channel plus the per-connection signaling buffers, bringing `DefaultStack` close to the estimate above.

- Keep SDP PDU buffers within the L2CAP MTU. Use SDP continuation state for larger result sets rather than a large SDP buffer.
- The per-channel RX/TX buffers dominate memory. Provide const generics so users can lower `MAX_L2CAP_CHANNELS` and `L2CAP_MTU` on small MCUs.
- Future optimization (not first milestone): a shared buffer pool, caller-supplied per-channel buffers, or an `alloc` feature.
- Add a `size_of::<DefaultStack>()` reporting test/doc so regressions are visible.

## 6. HCI layer

### 6.1 Boundary

The core deliberately does **not** define an HCI transport trait. The adapter boundary is packet-shaped:

- Ingress event: event code plus parameter bytes.
- Ingress ACL: connection handle, packet-boundary flag, data bytes.
- Egress command: typed `hci::Command`.
- Egress ACL: handle, packet-boundary flag, data bytes.

This maps cleanly to:

- `bt-hci`: `ControllerToHostPacket::Event(EventPacket { kind, data })` and `AclPacket` accessors.
- A blocking UART implementation that parses HCI packet headers itself.
- A simulator that scripts packets.

`hci::Command` provides:

```rust
impl Command {
    pub fn opcode(&self) -> u16;
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error>;
}
```

The adapter can either map `Command` to a typed HCI library or encode it to raw HCI bytes. This keeps the core usable with a raw-only HCI implementation while giving `bt-hci` users a typed path.

### 6.2 Command subset

Group the commands implemented in the first core:

- **Controller/baseband initialization**
  - `Reset`
  - `Read Local Version Information`
  - `Read BD_ADDR`
  - `Read Buffer Size`
  - `Read Local Supported Features`
  - `Set Event Mask`
  - `Set Event Mask Page 2`
  - `Write Local Name`
  - `Write Class of Device`
  - `Write Scan Enable`
  - `Write Page Timeout`
  - `Write Connection Accept Timeout`
  - `Write Simple Pairing Mode`
  - `Write Secure Connections Host Support`
  - `Write Authentication Enable` (legacy pairing policy)
  - `Set Controller To Host Flow Control` / `Host Buffer Size` (optional, feature-gated or config-driven)
- **Discovery**
  - `Inquiry`
  - `Inquiry Cancel`
  - `Remote Name Request`
  - `Remote Name Request Cancel`
- **Connection**
  - `Create Connection`
  - `Create Connection Cancel`
  - `Accept Connection Request`
  - `Reject Connection Request`
  - `Disconnect`
- **Link information**
  - `Read Remote Supported Features`
  - `Read Remote Extended Features`
  - `Read Remote Version Information`
  - `Read Clock Offset`
  - `Role Discovery` (if needed to learn the initial role)
- **Security**
  - `Authentication Requested`
  - `Set Connection Encryption`
  - `Link Key Request Reply` / `Link Key Request Negative Reply`
  - `PIN Code Request Reply` / `PIN Code Request Negative Reply`
  - `IO Capability Request Reply` / `IO Capability Request Negative Reply`
  - `User Confirmation Request Reply` / `User Confirmation Request Negative Reply`
  - `User Passkey Request Reply` / `User Passkey Request Negative Reply`
  - `Remote OOB Data Request Reply` / `Remote OOB Data Request Negative Reply`

`Command` variants carry fixed-size inline parameter data. The largest is the local-name/PIN path; keep the command queue small because a `Command` value includes that inline storage. If this becomes too large, split large-payload commands into a small command kind plus a stack-owned payload buffer; do not hide allocations.

M1 encodes every command in this list. It keeps inline storage and uses a 4-entry command queue; Clippy's `large_enum_variant` is explicitly allowed for `Command` for now.

### 6.3 Event subset

Implement parsing for the events needed by the above commands and by link/security management:

- `Inquiry Complete`
- `Inquiry Result`
- `Inquiry Result with RSSI`
- `Extended Inquiry Result`
- `Connection Complete`
- `Connection Request`
- `Disconnection Complete`
- `Authentication Complete`
- `Remote Name Request Complete`
- `Encryption Change` (v1 and v2)
- `Read Remote Supported Features Complete`
- `Read Remote Extended Features Complete`
- `Read Remote Version Information Complete`
- `Role Change`
- `Command Complete`
- `Command Status`
- `Number Of Completed Packets`
- `Link Key Request`
- `Link Key Notification`
- `PIN Code Request`
- `IO Capability Request`
- `IO Capability Response`
- `User Confirmation Request`
- `User Passkey Request`
- `User Passkey Notification`
- `Remote OOB Data Request`
- `Simple Pairing Complete`
- `Keypress Notification` (optional; keep or ignore safely)
- `Hardware Error`
- `Data Buffer Overflow`
- `Flush Occurred`

Unknown event codes are ignored safely. Events with extra trailing bytes are accepted; events with too few bytes return a parse error.

M1 implements parsing for the full event subset above. M2 acts on the inquiry, connection, disconnection, remote-name, remote-feature/version, and role-change events in addition to the M1 events. Security events are handled in M4; L2CAP/SDP events are not HCI events.

Parse rules:

- Little-endian multi-byte fields.
- `Command Complete`: `num_hci_cmd_pkts`, `opcode`, return parameters. Treat the first return byte as `Status` for the implemented command subset; use opcode-specific layouts where needed.
- `Command Status`: `status`, `num_hci_cmd_pkts`, `opcode`.
- `Inquiry Result` / `Inquiry Result with RSSI`: multiple fixed-size records in one event; expose an iterator over records.
- `Extended Inquiry Result`: one record plus EIR bytes; parse EIR with bounds checks.
- `Remote Name Request Complete`: truncate the raw name at the first NUL and cap it at 248 bytes. M1 exposes the raw bytes; UTF-8 validation and the `Option<&str>` application view arrive with the GAP event in M2.
- `Connection Complete`: M1 exposes the raw link type so GAP can flag/reject non-ACL links in M2.
- `Disconnection Complete`: the reason is exposed as a `Status`; the typed `DisconnectReason` mapping arrives with GAP connection handling in M2.

### 6.4 Initialization sequence

`Stack::init(now)` starts an initialization procedure that issues the following commands **sequentially, one after the previous one completes**. It does not enqueue the whole list at once (the command queue is deliberately small):

1. `Reset`
2. `Read Local Version Information`
3. `Read BD_ADDR`
4. `Read Buffer Size`
5. `Read Local Supported Features`
6. `Set Event Mask`
7. `Set Event Mask Page 2`
8. `Write Local Name` (from config)
9. `Write Class of Device` (from config)
10. `Write Scan Enable` (from config)
11. `Write Page Timeout` (from config)
12. `Write Connection Accept Timeout` (from config)
13. `Write Simple Pairing Mode` (if security enabled)
14. `Write Secure Connections Host Support` (if security enabled and supported)
15. `Write Authentication Enable` (legacy pairing policy)
16. Optional flow-control setup
17. Emit `Event::Ready { bd_addr, ... }`

If a command fails, emit `Event::InitFailed { stage, status }` and stop the sequence. Do not continue with an unknown controller configuration. Some controllers do not support every optional command; treat “unsupported” as a warning where the spec allows it and continue.

Current behavior (M1/M2):

- Commands are issued one at a time; `poll_command()` never exposes a second command while one is in flight.
- `Set Event Mask Page 2`, `Write Simple Pairing Mode`, `Write Secure Connections Host Support`, `Write Authentication Enable`, and the optional flow-control commands are treated as optional. An unsupported-command/feature or invalid-parameter status on those stages is tolerated and initialization continues; other failures abort.
- `Write Simple Pairing Mode` is skipped unless enabled in `SecurityConfig` and the controller reports LMP 2.1+.
- `Write Secure Connections Host Support` is skipped unless enabled and the controller reports LMP 4.1+.
- `Write Authentication Enable` is skipped unless enabled in `SecurityConfig`.
- Flow-control setup is skipped unless `StackConfig::controller_to_host_flow_control` is true.
- `Read Local Version Information`, `Read BD_ADDR`, `Read Buffer Size`, and `Read Local Supported Features` populate the stack's cached controller state; malformed or short return parameters fail initialization with a host protocol error.

### 6.5 HCI status and error codes

- `Status(u8)` newtype with well-known constants and a human-readable name for common codes.
- No detailed error strings in the core; use `defmt`/`Debug` mappings.
- Security-sensitive values (link keys, PINs) must not be logged. Redact them in `Debug`/`defmt` output.

## 7. L2CAP

### 7.1 Scope and layering

- BR/EDR only.
- Fixed channels: signaling (`0x0001`); reserve routing hooks for ATT/SMP channels but do not implement those protocols initially.
- Dynamic connection-oriented channels in basic mode.
- One L2CAP PDU at a time per channel in each direction.
- L2CAP is the transport for SDP and for future profiles (RFCOMM, HID, etc.).

### 7.2 CIDs and channel table

- Signaling CID: `0x0001`.
- Dynamic local CIDs: allocate from a configurable range starting at `0x0040`, avoiding CIDs already in use. Wrap safely and return `NoResources` if none are free.
- A `Channel` records:

```rust
struct Channel<const L2CAP_MTU: usize> {
    local_cid: u16,
    remote_cid: Option<u16>,
    psm: u16,
    owner: ChannelOwner,       // App, SdpServer, SdpClient
    state: ChannelState,
    local_mtu: u16,            // our RX capacity, advertised in Configure Request
    remote_mtu: Option<u16>,   // peer's RX capacity, our TX limit
    security: SecurityRequirements,
    rx: RxState,
    tx: TxState,
    rx_buf: [u8; L2CAP_MTU],
    tx_buf: [u8; L2CAP_MTU],
}
```

- `L2CAP_MTU` is the payload (SDU) capacity, not including the 4-byte L2CAP header.
- The signaling channel uses a small dedicated buffer (spec minimum MTU is 48 bytes) and its own transaction state.
- When a connection is disconnected, all its channels are closed locally without sending L2CAP disconnection requests.

### 7.3 Signaling channel

Signaling PDU format:

```text
Command Code (1) | Identifier (1) | Length (2) | Data (Length)
```

Commands to implement:

| Code | Command | Purpose |
|---:|---|---|
| `0x01` | Command Reject | Unknown/invalid command |
| `0x02` | Connection Request | PSM + source CID |
| `0x03` | Connection Response | Destination CID + source CID + result/status |
| `0x04` | Configure Request | Destination CID + flags + options |
| `0x05` | Configure Response | Source CID + flags + result + options |
| `0x06` | Disconnection Request | Destination/source CID |
| `0x07` | Disconnection Response | Destination/source CID |
| `0x08` | Echo Request | Echo data |
| `0x09` | Echo Response | Echo data |
| `0x0A` | Information Request | Info type |
| `0x0B` | Information Response | Info type + result + data |

Implementation details:

- Command identifiers are allocated per connection, 1–255, wrapping. Avoid reusing an identifier while a response is outstanding.
- The first implementation keeps **one outstanding outbound signaling request per connection**. Inbound requests are answered independently, so the peer can still have requests in flight.
- Responses are matched by identifier and expected command type. Unknown identifiers are ignored with a warning counter; malformed responses send `Command Reject` where the spec requires it.
- `Connection Response` with `Pending` keeps the channel in a waiting state; a final response with the same identifier completes it, with a timeout.
- Unknown command codes result in `Command Reject` with “Command Not Understood”.
- Requests referencing unknown CIDs result in `Command Reject` with “Invalid CID In Request” for Configure/Disconnection/Information requests. A `Connection Request` with an invalid source CID is answered with a `Connection Response` carrying “Invalid Source CID” rather than a Command Reject.
- Implement `Echo Request/Response` and `Information Request/Response` (extended features, fixed channels) for interoperability and later ERTM detection.
- All multi-byte fields are little-endian. Enforce the signaled length exactly; reject trailing garbage or short data.

### 7.4 Channel state machine

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> WaitConnectRsp: outbound connect
    Closed --> WaitConnect: inbound Connection Request
    WaitConnectRsp --> WaitConnectRsp: Pending response
    WaitConnectRsp --> Config: success response
    WaitConnectRsp --> Closed: failure / timeout
    WaitConnect --> Config: accept
    WaitConnect --> Closed: reject
    Config --> Open: local and remote configuration complete
    Open --> WaitDisconnect: local disconnect
    Open --> WaitDisconnect: remote Disconnection Request
    WaitDisconnect --> Closed: response / timeout
    Config --> Closed: disconnect / failure
```

- `Config` covers both directions independently:
  - `local_cfg_sent` / `local_cfg_rsp_received`
  - `remote_cfg_received` / `remote_cfg_rsp_sent`
  - Both sides may send Configure Requests simultaneously; this is normal.
- `Open` is reached when our Configure Request has been accepted and we have responded to the peer’s Configure Request.
- `WaitConnect` for inbound requests can either auto-accept (SDP server, configurable PSMs) or emit `Event::L2capChannelRequest` and wait for `l2cap_accept`/`l2cap_reject`.
- A state transition that would violate the spec (e.g., data before `Open`) closes/rejects the channel and emits an error.
- Timeouts use a configurable RTX value; do not leave a half-open channel forever.

### 7.5 Configuration

- Send a Configure Request containing the MTU option with our local RX MTU.
- Parse MTU, flush timeout, and QoS options. Accept MTU; accept/ignore flush timeout and QoS for basic mode interoperability.
- Recognize ERTM/flow-control options but reject them with “Unacceptable Parameters” until ERTM is implemented.
- Unknown option types: respond with “Unknown Options” and include the unknown option bytes, as required by the spec.
- Record the peer’s MTU for TX sizing. If the peer does not send an MTU option, use the default 672 (or the spec default) and document it.
- Validate option lengths; reject malformed options.

### 7.6 Fragmentation and reassembly

**TX**

- For a single-fragment PDU, emit one ACL packet with `PbFlag::Complete`.
- For a multi-fragment PDU:
  - first fragment: `PbFlag::FirstFlushable` (or non-flushable if configured)
  - subsequent fragments: `PbFlag::Continuing`
- Each ACL fragment payload is at most `min(controller ACL MTU, 4 + remaining L2CAP bytes)`.
- The first fragment starts with the 4-byte L2CAP header (length, CID).
- Only emit a fragment when the controller has ACL credit and the caller’s output buffer is large enough.
- If an HCI `Flush Occurred` event discards in-flight fragments, basic mode cannot recover; report the loss and reset the channel TX state.

**RX**

- `PbFlag::Complete`: the whole L2CAP PDU is in this ACL packet.
- `PbFlag::FirstFlushable` / `FirstNonFlushable`: parse the 4-byte L2CAP header, validate the length against `L2CAP_MTU`, route by CID, and copy the payload.
- `PbFlag::Continuing`: append to the current reassembly state for that connection.
- Incoming ACL data is serialized per connection. If a new start arrives while a previous PDU is incomplete, discard the incomplete PDU and increment an error counter.
- Reject PDUs with a length that exceeds the destination channel’s RX capacity; do not truncate silently.
- Delivering a complete PDU sets a per-channel “RX ready” flag. The stack processes signaling immediately; application PDUs are surfaced as events; SDP PDUs are routed to the SDP client/server.

### 7.7 PSM registry and data API

- `register_psm(psm, PsmPolicy)` stores a bounded entry in a fixed-size registry.
- Validate PSM values (dynamic/well-known ranges; the low bit rules per the Assigned Numbers).
- `PsmPolicy` includes:
  - `auto_accept: bool`
  - `security: SecurityRequirements`
  - `mtu: u16`
  - optional flush timeout
- The SDP server automatically registers PSM `0x0001` when enabled.
- Incoming `Connection Request`:
  - Unknown PSM → `PSM Not Supported`.
  - No free channel → `No Resources Available`.
  - Security not satisfied → `Security Block` (initial behavior) plus `Event::SecurityRequired`; deferred auto-authentication is a later enhancement.
  - Policy auto-accept → accept, allocate a local CID, start configuration.
  - Manual policy → hold the request, emit `Event::L2capChannelRequest`, await the application.
- `l2cap_send` copies the SDU into the channel TX buffer and returns `WouldBlock` if busy. It must not silently drop data.
- `poll_acl` drains one fragment at a time and updates the TX cursor. The caller sends the fragment before polling again.
- Received app data is surfaced as `Event::L2capData { cid, data }`; the data borrows the channel RX buffer.
- `Event::L2capChannelOpened`, `Event::L2capChannelClosed`, and `Event::L2capTxReady` provide lifecycle/backpressure notifications.

### 7.8 Security hook

- Each PSM can require authentication, encryption, MITM protection, and/or authorization.
- The L2CAP layer queries the connection’s `SecurityState` before accepting/opening a channel.
- The GAP security module exposes an internal `ensure_security(handle, requirements)` helper; the initial version reports the requirement instead of automatically blocking the L2CAP state machine.
- Future enhancement: queue an incoming channel request while authentication/encryption completes, then continue automatically.

### 7.9 ERTM later

The first version only implements basic mode. Keep these extension points:

- Configuration option parsing is already structured by option type.
- Channel state includes an `mode` field (`Basic`, later `Ertm`, `Streaming`).
- TX/RX state machines are isolated enough to add I-frames, SAR bits, sequence numbers, SREJ/REJ, TX window, and retransmission timers.
- Information Request/Response already exposes extended features, allowing ERTM capability discovery.

Do not implement ERTM until basic-mode L2CAP, GAP, and SDP are stable and tested.

## 8. GAP

### 8.1 Scope

GAP for BR/EDR covers device configuration, discoverability, connectability, device discovery, name discovery, connection establishment/teardown, link information, and security. Service discovery is provided by SDP, not GAP.

### 8.2 Local configuration

`StackConfig` includes:

- Local name (bounded, max 248 bytes per HCI).
- Class of Device.
- Discoverable/connectable mode:
  - `Off`
  - `Connectable`
  - `Discoverable` (general)
  - Limited discoverable may be added later with proper CoD/EIR flag handling.
- Page timeout and connection accept timeout.
- Security configuration:
  - IO capability
  - OOB data present
  - authentication requirements (bonding, MITM)
  - SSP/secure-connections policy
  - optional auto-reply for IO capability requests
- SDP server records (static slice) and whether the SDP server is enabled.
- L2CAP capacity/PSM configuration.

`set_local_name`, `set_class_of_device`, `set_discoverable`, and `set_connectable` update state and queue the corresponding HCI command. They return `WouldBlock` or comparable if the HCI command queue is full; they do not allocate.

`Write Scan Enable` bits:

- Bit 0: inquiry scan enabled.
- Bit 1: page scan enabled.
- Discoverable implies inquiry scan; connectable implies page scan.

### 8.3 Discovery

```rust
pub struct InquiryParams {
    pub lap: InquiryAccessCode, // GIAC / LIAC
    pub duration: Duration,     // converted to 1.28 s HCI units
    pub max_responses: u8,      // 0 = unlimited
}
```

- `start_inquiry` sends `Inquiry`, marks the discovery procedure active, and starts a safety timeout.
- Handle `Inquiry Result`, `Inquiry Result with RSSI`, and `Extended Inquiry Result`.
- Deduplicate by `BdAddr` in the bounded device cache. Update RSSI/CoD/name/EIR data when a later result provides more information.
- Emit `Event::DeviceDiscovered(DeviceInfo<'_>)` for new or updated entries.
- `Inquiry Complete` clears the active procedure and emits `Event::InquiryComplete { status }`.
- `cancel_inquiry` sends `Inquiry Cancel` and tolerates a late completion event.
- Parse EIR length-type-value records with bounds checks:
  - Flags
  - 16/32/128-bit service UUIDs (incomplete/complete lists)
  - Shortened/complete local name
  - TX power
  - Class of Device
  - Manufacturer data / service data (expose raw slices; do not attempt to interpret vendor data)
  - Unknown types are ignored.
- The event should expose both parsed fields and the raw EIR slice so applications can implement vendor-specific policy.

### 8.4 Remote names and device cache

- `remote_name(addr)` sends `Remote Name Request` using cached page-scan mode/clock offset if known, otherwise conservative defaults.
- `Remote Name Request Complete` yields the name and status. Trim at the first NUL, validate UTF-8, and store a bounded name.
- The device cache is keyed by `BdAddr` and stores:
  - address
  - class of device
  - last RSSI
  - name (bounded; truncate if necessary)
  - last seen time
  - optional link key type/security hint? (Keys are application-owned.)
- Provide an iterator over discovered devices so applications can list results without relying solely on the event queue.
- When the cache is full, evict the oldest/least-recently-seen entry; document the policy.
- Names longer than the configured storage are truncated at a valid UTF-8 boundary; include a `truncated` flag.

### 8.5 Connection management

**Outbound**

- `connect(addr)`:
  - Reject if a connection to that address is already pending/connected.
  - Send `Create Connection` with a conservative packet type, page-scan repetition mode from cache (or default), clock offset from cache (or zero), and configured role-switch policy.
  - Track a connect timeout.
- On `Connection Complete`:
  - Success: allocate a connection, record handle/address/encryption state, emit `Event::Connected { handle, addr, role }`, then queue link-information discovery.
  - Failure: release the pending state and emit `Event::ConnectionFailed { addr, status }`.
- `cancel_connect(addr)` sends `Create Connection Cancel` and tolerates a late `Connection Complete`.

**Inbound**

- `Connection Request` includes address, CoD, and link type.
- If the link type is not ACL (e.g., SCO), reject or ignore per scope.
- If the stack is not connectable or the connection table is full, reject with a meaningful HCI reason.
- Otherwise:
  - Auto-accept if configured by policy; or
  - Emit `Event::ConnectionRequest { addr, cod }` and wait for `accept_connection` / `reject_connection`.
- The controller may time out if the host does not respond; document that applications should respond promptly.

**Disconnection**

- `disconnect(handle, reason)` sends `Disconnect`.
- `Disconnection Complete` releases the connection, cleans up L2CAP channels, and emits channel-closed events followed by `Event::Disconnected { handle, addr, reason }`.
- A disconnect during connection setup/configuration must clean up all partial state.

**Roles**

- Track the requested role and update it on `Role Change`.
- Use `Role Discovery` if the controller/connection setup does not provide a reliable initial role.
- Role switching policy is out of scope; only observe/record role changes.

### 8.6 Link information

After a successful connection, queue:

1. `Read Remote Supported Features`
2. `Read Remote Extended Features` (page 0, then additional pages if indicated)
3. `Read Remote Version Information`
4. Optionally `Read Clock Offset` if needed for future paging optimizations.

Cache the results in the connection and expose them via events or accessors. These are needed later for ERTM capability and for profiles that check remote features.

### 8.7 Security

The stack implements the host side of the HCI security flow; cryptographic operations remain in the controller.

**State per connection**

```rust
struct SecurityState {
    authenticated: bool,
    encrypted: bool,
    mitm_protected: bool,
    key_size: u8,
    bonded: bool,
}
```

**Link key handling**

- `Link Key Request` is address-based. Emit `Event::LinkKeyRequest { addr }`.
- Application calls `reply_link_key(addr, key)` or `reject_pairing(addr, status)`.
- `Link Key Notification` is address-based. Emit `Event::LinkKeyNotification { addr, key, key_type }` so the application can persist it.
- `Authentication Complete` and `Simple Pairing Complete` update security state and emit results.
- The stack does **not** store link keys; persistence is application policy. A future optional `LinkKeyStore` trait can be added, but it must remain free of I/O and blocking.

**Secure Simple Pairing**

- Enable SSP/secure connections during init when configured.
- Handle:
  - `IO Capability Request`: auto-reply from configuration if enabled; otherwise emit `Event::IoCapabilityRequest { addr }`.
  - `IO Capability Response`: store remote capabilities.
  - `User Confirmation Request`: emit `Event::UserConfirmationRequest { addr, numeric_value }`; application calls `reply_user_confirmation(addr, accept)`. Display the numeric value as six digits with leading zeros.
  - `User Passkey Request`: emit `Event::UserPasskeyRequest { addr }`; application calls `reply_passkey(addr, passkey)`.
  - `User Passkey Notification`: emit `Event::UserPasskeyNotification { addr, passkey }` for display-only devices.
  - `Remote OOB Data Request`: emit an event or reject if OOB is not configured.
  - `Simple Pairing Complete`: final pairing result.
  - `Keypress Notification`: expose or ignore safely.
- Do not log keys, PINs, or passkeys.

**Legacy pairing**

- Handle `PIN Code Request` with `Event::PinCodeRequest { addr }`; application calls `reply_pin(addr, pin)`.
- Keep `Write Authentication Enable` and `PIN Code Request Negative Reply` available for legacy interoperability.
- Legacy pairing and SSP share the same `SecurityState` update path.

**Encryption**

- `encrypt(handle, enable)` sends `Set Connection Encryption`.
- `Encryption Change` (v1/v2) updates `encrypted` and `key_size`.
- Emit `Event::EncryptionChanged { handle, enabled, key_size }`.

**Security requirements**

- Per-PSM requirements are checked by L2CAP.
- `Event::SecurityRequired { handle, psm, requirements }` lets the application initiate authentication/encryption and retry.
- Deferred automatic acceptance while security completes is a later enhancement; the first version reports the block explicitly.

### 8.8 GAP events and accessors

Representative events:

```rust
pub enum Event<'a> {
    Ready { bd_addr: BdAddr, acl_mtu: u16 },
    InitFailed { stage: InitStage, status: Status },

    DeviceDiscovered(DeviceInfo<'a>),
    InquiryComplete { status: Status },
    RemoteName { addr: BdAddr, name: Option<&'a str>, raw: &'a [u8] },

    ConnectionRequest { addr: BdAddr, cod: ClassOfDevice },
    Connected { handle: ConnHandle, addr: BdAddr, role: Role },
    ConnectionFailed { addr: BdAddr, status: Status },
    Disconnected { handle: ConnHandle, addr: BdAddr, reason: Status },

    LinkKeyRequest { addr: BdAddr },
    LinkKeyNotification { addr: BdAddr, key: LinkKey, key_type: LinkKeyType },
    IoCapabilityRequest { addr: BdAddr },
    UserConfirmationRequest { addr: BdAddr, numeric_value: u32 },
    UserPasskeyRequest { addr: BdAddr },
    UserPasskeyNotification { addr: BdAddr, passkey: u32 },
    PinCodeRequest { addr: BdAddr },
    AuthenticationComplete { handle: Option<ConnHandle>, addr: BdAddr, status: Status },
    EncryptionChanged { handle: ConnHandle, enabled: bool, key_size: u8 },

    L2capChannelRequest { handle: ConnHandle, cid: ChannelId, psm: u16 },
    L2capChannelOpened { handle: ConnHandle, cid: ChannelId, psm: u16, mtu: u16 },
    L2capData { handle: ConnHandle, cid: ChannelId, data: &'a [u8] },
    L2capChannelClosed { handle: ConnHandle, cid: ChannelId, reason: Status },
    L2capTxReady { cid: ChannelId },
    SecurityRequired { handle: ConnHandle, psm: u16, requirements: SecurityRequirements },

    SdpServiceRecord { handle: ConnHandle, record_handle: u32, attributes: AttributeList<'a> },
    SdpComplete { handle: ConnHandle, total_records: u16 },
    SdpMore { handle: ConnHandle },
    SdpError { handle: ConnHandle, error: SdpError },

    RxOverrun { handle: ConnHandle, cid: Option<ChannelId> },
    HardwareError { code: u8 },
}
```

M1 implements the `Ready`, `InitFailed`, `HardwareError`, `DataBufferOverflow`, and `FlushOccurred` variants. M2 adds `DeviceDiscovered`, `InquiryComplete`, `RemoteName`, `ConnectionRequest`, `Connected`, `ConnectionFailed`, and `Disconnected`. The remaining variants are added with their owning milestones. The enum is `#[non_exhaustive]` and carries a hidden lifetime marker so payload-bearing variants can be added without changing the `poll_event(&mut self) -> Option<Event<'_>>` signature.

Accessors (`connections()`, `devices()`, `connection(handle)`, `peer_features(handle)`) make cached state available without forcing everything through the event queue. M1 provides the initialization/flow-control accessors (`bd_addr`, `local_version`, `local_features`, `controller_acl_mtu`, `command_credits`, `outstanding_acl_packets`, `events_dropped`, `init_stage`); M2 adds the connection and device accessors. `LinkKey`, PINs, and passkeys must be redacted in `Debug`/`defmt` output; the application still receives the actual values through the event/reply APIs.

## 9. SDP

### 9.1 Scope

- SDP server and client over L2CAP PSM `0x0001`.
- Basic-mode L2CAP is sufficient; SDP does not require ERTM.
- Initial server database is static (`&'static [ServiceRecord]`) with a bounded number of records/attributes. Dynamic registration can be added later.
- Initial client API covers the three request/response pairs and app-driven continuation.

### 9.2 Data elements and UUIDs

**Encoding types** (for application-provided service records):

```rust
pub enum Value<'a> {
    Nil,
    Uint(u64),
    Int(i64),
    Uuid(Uuid),
    Text(&'a [u8]),        // UTF-8, exposed as str when valid
    Bool(bool),
    Sequence(&'a [Value<'a>]),
    Alternative(&'a [Value<'a>]),
    Url(&'a [u8]),
}
```

**Decoding** must be zero-copy and non-recursive:

```rust
pub struct Element<'a> { /* raw slice + type */ }

impl<'a> Element<'a> {
    pub fn element_type(&self) -> ElementType;
    pub fn as_uuid(&self) -> Option<Uuid>;
    pub fn as_uint(&self) -> Option<u64>;
    pub fn as_int(&self) -> Option<i64>;
    pub fn as_bool(&self) -> Option<bool>;
    pub fn as_text(&self) -> Option<&'a [u8]>;
    pub fn as_str(&self) -> Option<&'a str>;
    pub fn sequence(&self) -> Option<ElementIter<'a>>;
    pub fn alternative(&self) -> Option<ElementIter<'a>>;
}
```

- The decoder enforces a maximum nesting depth (e.g., 8) and a maximum element count to prevent stack/CPU abuse. Use an explicit stack or recursive calls with a depth parameter; do not rely on unbounded recursion.
- Type descriptor: 5-bit type, 3-bit size index.
- Size index 0–4 mean 1, 2, 4, 8, 16 bytes. Size index 5–7 mean an additional 1, 2, or 4-byte length follows.
- Reject truncated elements and invalid size/type combinations.
- Text/URL are byte slices; `as_str` validates UTF-8. Invalid UTF-8 is surfaced as raw bytes rather than causing a parse failure.

**UUIDs**

```rust
pub enum Uuid {
    Uuid16(u16),
    Uuid32(u32),
    Uuid128([u8; 16]),
}
```

- Encode 16/32-bit UUIDs compactly; encode custom UUIDs as 128-bit.
- Expand 16/32-bit UUIDs to 128-bit for comparison using the Bluetooth base UUID `00000000-0000-1000-8000-00805F9B34FB`.
- Provide constants for common UUIDs used by GAP/SDP records (Public Browse Group, L2CAP, RFCOMM, SDP, etc.) in a `uuid::well_known` module.

### 9.3 SDP PDUs

Common header: `PDU ID (1) | Transaction ID (2) | Parameter Length (2) | Parameters`.

| PDU ID | PDU |
|---:|---|
| `0x01` | Error Response |
| `0x02` | Service Search Request |
| `0x03` | Service Search Response |
| `0x04` | Service Attribute Request |
| `0x05` | Service Attribute Response |
| `0x06` | Service Search Attribute Request |
| `0x07` | Service Search Attribute Response |

Request/response details:

- **Service Search Request**
  - Service search pattern: sequence of UUIDs.
  - Maximum service record count (u16).
  - Continuation state (1-byte length + up to 16 bytes).
- **Service Search Response**
  - Total service record count (u16).
  - Current service record count (u16).
  - Service record handle list (u32 each).
  - Continuation state.
- **Service Attribute Request**
  - Service record handle (u32).
  - Maximum attribute byte count (u16).
  - Attribute ID list: sequence of 16-bit IDs or 32-bit ID ranges.
  - Continuation state.
- **Service Attribute Response**
  - Attribute list byte count (u16).
  - Attribute list: sequence of `(attribute ID u16, data element)`.
  - Continuation state.
- **Service Search Attribute Request**
  - Service search pattern.
  - Maximum attribute byte count.
  - Attribute ID list.
  - Continuation state.
- **Service Search Attribute Response**
  - Attribute lists byte count (u16).
  - Attribute lists: sequence of `(service record handle u32, attribute list)`.
  - Continuation state.
- **Error Response**
  - Error code (u16).
  - Optional additional info.

Implementation notes:

- Transaction IDs are client-selected and echoed by the server.
- Continuation state length is at most 16 bytes. It is opaque to the client; the client must echo it unchanged.
- The server retains the original request context for a transaction because continuation requests do not repeat the search pattern/attribute list. Store it in a bounded per-channel transaction entry.
- The client retains its request context as well, so it can validate the response and issue continuation requests.
- The server may return fewer attributes than requested to fit `MaximumAttributeByteCount`; it must include a continuation state if more remain.
- Attribute ID `0x0000` (`ServiceRecordHandle`) is always available and is synthesized from the record handle if not explicitly stored.
- Service search matching: a record matches when its `ServiceClassIDList` (`0x0001`) contains every UUID in the search pattern. Document this and test it. Attribute-based search beyond `ServiceClassIDList` is not part of SDP's search semantics.
- Attribute ID list may contain individual IDs and ranges; expand ranges when generating attribute lists, but enforce a maximum expansion/count.

### 9.4 Server

```rust
pub struct ServiceRecord {
    pub handle: u32,
    pub attributes: &'static [Attribute],
}

pub struct Attribute {
    pub id: u16,
    pub value: Value<'static>,
}
```

- `StackConfig` carries `sdp: Option<&'static [ServiceRecord]>` or a dedicated `SdpServerConfig`.
- The server is registered on L2CAP PSM `0x0001` automatically when enabled.
- Per SDP channel, the server stores:
  - current transaction ID
  - request kind
  - retained request parameters (bounded UUID list / attribute range list)
  - continuation cursor (record index, attribute index, byte offset)
  - response continuation state bytes
- Request processing happens synchronously when a complete SDP PDU arrives on the server channel:
  1. Validate PDU size and transaction ID.
  2. Parse the request (and continuation state).
  3. Run the search/attribute query against the static database.
  4. Encode the response into the L2CAP channel TX buffer, capped by `MaximumAttributeByteCount` and the channel MTU.
  5. If more data remains, store/emit continuation state.
  6. Queue the L2CAP send.
- Respond with `ErrorResponse` for invalid record handles, malformed request syntax, invalid continuation state, oversized PDUs, and insufficient resources.
- A record with an invalid or duplicate handle is a configuration error; validate the static DB at startup/init and emit a configuration error rather than misbehaving at runtime.
- The server must tolerate a client that sends a continuation request with a stale/unknown continuation state: return “Invalid Continuation State”.
- Bound the number of simultaneous server transactions per connection (one per SDP channel is sufficient because SDP requests on a channel are sequential).

### 9.5 Client

State per connection:

```text
Idle
ConnectingL2cap
WaitingResponse { transaction_id, request_kind }
Parsing
EmittingEvents
WaitingForContinue
```

- `sdp_connect(handle)` opens an L2CAP channel to PSM `0x0001`.
- Once open, `sdp_search`, `sdp_get_attributes`, or `sdp_search_attributes` encode a request into the L2CAP TX buffer and send it.
- Incoming responses are validated:
  - transaction ID matches
  - PDU type matches the request
  - length fields are consistent
  - continuation state is within bounds
- Emit results as `Event::SdpServiceRecord` / `Event::SdpComplete` / `Event::SdpMore`.
- If `SdpMore` is emitted, the application calls `sdp_continue(handle)`; the client resends the original request with the returned continuation state.
- Enforce a configurable response timeout and a maximum number of continuation rounds (to prevent a malicious peer from keeping a transaction alive forever).
- `sdp_disconnect(handle)` closes the L2CAP channel.
- Provide a raw escape hatch for advanced users: `sdp_send_raw_pdu(handle, pdu_bytes)` and raw response access, while keeping the typed helpers as the primary API.

### 9.6 Memory and continuation

- SDP request/response PDUs fit within the L2CAP MTU. The client uses the L2CAP channel TX/RX buffers; no separate large SDP buffers are required.
- The server generates responses directly into the channel TX buffer.
- The server’s retained request context and continuation cursor are small (bounded UUID/attribute lists).
- If a response cannot fit `MaximumAttributeByteCount` or the channel MTU, return fewer complete attributes and a continuation state. Never emit a truncated data element.
- Default SDP max attributes response size should be chosen to fit the default 672-byte L2CAP MTU; applications can request more via larger L2CAP MTU configuration.

### 9.7 Robustness

- Enforce PDU/parameter length consistency exactly.
- Reject nested data elements beyond the configured depth.
- Reject UUID lists/attribute lists beyond configured counts rather than allocating.
- Reject continuation state longer than 16 bytes.
- Treat unknown PDU IDs as an error response or drop with a counter, per spec.
- Fuzz all SDP parsers with arbitrary bytes; the stack must never panic.

## 10. Testing and CI

### 10.1 Test layers

Implemented in M1:

- Codec unit tests for every M1 HCI command, the full M1 event subset, ACL headers, and malformed/truncated input.
- Stack unit tests for initialization, command timeout, event-queue overflow, ACL credits, and ACL fragmentation.
- Fake-controller integration tests in the `bt-classic-tests` crate (`bt-classic-tests/tests/`) for init sequence/`Ready`, required and optional command failures, command status, wrong-opcode completion, malformed events, ACL credits, and segmentation.

The layers below describe the full target suite; items not present yet belong to later milestones. M6 adds the independent golden-vector layer; it is test-only and does not change the core crate's normal dependencies. M6.1 through M6.4 are implemented.

1. **Codec unit tests**
   - HCI commands/events against spec examples.
   - L2CAP signaling PDUs, including command reject, pending connection responses, config options, and malformed lengths.
   - SDP data elements (all types, all size encodings, nested sequences/alternatives, invalid/truncated encodings).
   - SDP PDUs against independent golden byte vectors.
2. **Independent golden-vector corpus (M6; M6.1–M6.4 implemented)**
   - New unpublished `bt-classic-test-vectors/` crate with JSONL vectors, a std-only loader, and schema validation.
   - Expected bytes and decoded fields come from the Bluetooth Core Specification, BlueZ/BTstack tests, `bt-hci`, and `tshark`/Scapy where applicable.
   - Vectors cover HCI command encoding, HCI event parsing, ACL headers, EIR, L2CAP signaling, SDP data elements/PDUs, and SDP server responses. The corpus files are `hci_commands.jsonl`, `hci_events.jsonl`, `acl.jsonl`, `eir.jsonl`, `l2cap_signaling.jsonl`, `l2cap_stack.jsonl`, `sdp_elements.jsonl`, `sdp_pdus.jsonl`, and `sdp_server.jsonl`.
   - Encode vectors must not be generated by our own encoder; round-trip tests are supplementary. The committed corpus and the development-only generator are independent of the Rust encoder under test.
   - Default tests are hermetic: the corpus is embedded and `tshark`/Scapy are optional generation/audit tools.
   - Because `l2cap::signal` is crate-private, its vectors run as unit tests in the core crate; public codecs are tested from `bt-classic-tests`.
   - Coverage checks in `golden_hci.rs` read the `Command` and `HciEvent` variant inventory directly from the core sources, so adding a variant without a vector fails the suite.
3. **State-machine unit tests**
   - L2CAP channel FSM: outbound/inbound open, simultaneous config, config rejection, disconnect during each state, timeout.
   - GAP: inquiry dedup, connect success/failure, cancel, incoming accept/reject, disconnect cleanup.
   - Security: link key request/reply, SSP confirmation/passkey, legacy PIN, encryption change, failure paths.
   - SDP: search, attribute ranges, continuation, invalid record handles, malformed continuation state, maximum byte counts.
4. **End-to-end simulation**
   - A fake HCI controller/link harness that:
     - Responds to init commands.
     - Simulates `Create Connection`, `Connection Request`, `Connection Complete`, and `Disconnection Complete`.
     - Delivers ACL packets between two stack instances (or between a stack and a scripted peer).
     - Provides a deterministic virtual `Instant`.
   - Scenario tests:
     - Inquiry → connect → remote name → disconnect.
     - L2CAP open/configure/data/close with a 27-byte ACL MTU (forces fragmentation).
     - SDP client queries an SDP server over the simulated link; validate full record retrieval and continuation.
     - Security-required PSM rejection then authentication/encryption then retry.
5. **Property and fuzz tests**
   - Proptest (under `std` feature): arbitrary byte slices into every parser must not panic; encode/decode round-trips for data elements and L2CAP signaling.
   - `cargo fuzz` targets (nightly, optional CI job): HCI event parser, ACL reassembly, L2CAP signaling, SDP data/PDU parsers.
6. **No-`std` build checks**
   - `cargo build --no-default-features`
   - `cargo build --no-default-features --target thumbv7em-none-eabihf`
   - Optionally `thumbv6m-none-eabi` for a smaller target.
7. **Size check**
   - A test or example prints `size_of::<DefaultStack>()` and key buffer sizes; document the budget.

### 10.2 CI matrix

Current CI (`.github/workflows/ci.yml`):

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo build -p bt-classic-sansio --target riscv32imac-unknown-none-elf --no-default-features`

M6 adds (M6.1–M6.4 present):

- `cargo test -p bt-classic-test-vectors` for corpus metadata and schema validation, run as an explicit CI step and also by the workspace test command.
- The golden-vector tests in `bt-classic-tests` and the core unit tests for the L2CAP signaling codec and SDP server.
- Optional: a `tshark` differential job. Committed vectors remain the source of truth for default CI, so the job is not required.

Planned additions for later milestones:

- Cross-builds for one or more `thumbv*` targets.
- `cargo doc --no-deps` with `RUSTDOCFLAGS="-D warnings"` (currently verified locally, not in CI).
- Optional: `cargo deny` for licenses/advisories.
- Optional: fuzz smoke test with a time limit.

## 11. Milestones

Each milestone should be a reviewable PR (or a small series of PRs) with tests and docs.

### M0 — Workspace and skeleton

**Status:** Complete.

- Convert root to a virtual workspace; move the stub crate to `bt-classic-sansio`.
- Keep `#![no_std]` and `#![deny(unsafe_code)]`.
- Add `heapless`, feature flags, CI, rustfmt/clippy configuration.
- Add error/time/address types and empty module skeletons.
- Add a README with the sans-IO contract and a minimal usage sketch.

**Done when:** workspace builds on stable and for a `no_std` target; CI is green.

Implementation note: tests live in `bt-classic-sansio/tests/` (the Cargo crate-local location). Future module files are created with the milestone that needs them rather than as empty placeholders.

### M1 — HCI codec and Stack core

**Status:** Complete.

- Implement `hci::Command` subset + `encode`.
- Implement HCI event parsing for the subset.
- Implement ACL header/PB helpers.
- Implement `Stack` ingress/egress, command queue, command status/complete correlation, command timeout, ACL credit tracking, and event queue.
- Build the fake HCI controller harness.
- Tests: init sequence, command completion/status, ACL credits, malformed events.

**Done when:** a scripted controller can take the stack through initialization and emit `Event::Ready`; all HCI codecs have unit tests.

Implementation notes:

- Every command listed in §6.2 is encoded, and every event listed in §6.3 is parsed. `Stack` handles init, command credit/correlation/timeout, completed-packet accounting, hardware errors, data-buffer overflow, and flush events.
- ACL egress is available through the low-level `Stack::queue_acl()` and a 2-entry TX queue. Fragmentation respects the runtime `min(ACL_MTU, controller ACL MTU, output buffer)` limit.
- Current suite (after M3): 60 unit tests, 48 integration tests, and 1 doctest, all passing under `--all-features`.

### M2 — GAP connectivity and discovery

**Status:** Complete.

- Local configuration commands (name, CoD, scan enable, timeouts).
- Inquiry + result/EIR parsing + device cache.
- Remote name request/cancel.
- Outbound connect/cancel; inbound accept/reject; disconnect cleanup.
- Link feature/version discovery.
- Role tracking.
- Tests: simulated inquiry, connection, failure, cancel, and disconnect scenarios.

**Done when:** a simulated peer can be discovered, connected, named, and disconnected, with bounded caches and correct events.

Implementation notes:

- `start_inquiry`/`cancel_inquiry` use the HCI `Inquiry`/`Inquiry Cancel` commands. Inquiry results are deduplicated in a 16-entry device cache and exposed both as `Event::DeviceDiscovered` and through `Stack::devices()`.
- EIR is parsed with a bounds-checked record iterator. Flags, local names, TX power, Class of Device, 16/32/128-bit service UUID lists, service data, and manufacturer data have convenience accessors; unknown records remain available through `Eir::records()`.
- Device names are bounded at 64 octets. Truncation respects UTF-8 boundaries when the input is valid UTF-8; the `RemoteName` event retains up to 248 raw octets. When the cache is full the least-recently-seen entry is evicted unless it is referenced by an unconsumed event.
- Outbound connections use a conservative ACL packet-type mask, cached page-scan/clock-offset information, and a host safety timeout. `cancel_connect` sends `Create Connection Cancel` but still handles a late `Connection Complete`.
- Incoming requests are accepted, rejected, or auto-accepted according to `StackConfig::auto_accept_connections` and the page-scan bit in `scan_enable`. Non-ACL completions and connections that do not fit the table are disconnected immediately.
- After a connection, `Read Remote Supported Features`, `Read Remote Extended Features` (page 0 and page 1 when indicated), and `Read Remote Version Information` run sequentially. `Role Change` updates the recorded local role.
- Tests cover simulated inquiry/EIR, remote names, outbound connect/failure/cancel/timeout, inbound accept/reject/auto-accept, non-ACL rejection, link-information discovery, role change, disconnection, and local configuration setters.

### M3 — L2CAP basic mode

**Status:** Complete.

- Signaling command codec and transaction state.
- Channel table, CID allocation, PSM registry.
- Channel FSM and configuration.
- Segmentation/reassembly with small ACL MTUs.
- Echo and information requests.
- Application data events and TX backpressure.
- Tests: outbound/inbound open, simultaneous config, config rejection, unknown PSM/CID, disconnect in each state, fragmentation, malformed PDUs.

**Done when:** two stack instances (or a stack and a scripted peer) can open a channel, exchange an SDU larger than the ACL MTU, and close it cleanly.

Implementation notes:

- `l2cap::signal` implements the command codec, strict signaled-length iteration, and configuration-option parsing. ERTM flow-control options are rejected; unknown options are echoed in a `Unknown Options` response.
- Dynamic local CIDs start at `0x0040` and wrap safely, skipping CIDs in use. PSMs must be odd and nonzero; `register_psm` updates an existing policy in place.
- Each connection keeps one outstanding outbound signaling request with identifier wrapping and response-type matching. Inbound requests are answered independently, and one PDU may contain several commands.
- The channel FSM covers wait-connect, wait-connect-response, configuration, open, and wait-disconnect. Inbound requests are auto-accepted or surfaced as `L2capChannelRequest`, then accepted or rejected by the application.
- Configuration is symmetric: both sides may send Configure Requests simultaneously. MTU is recorded for TX sizing; flush timeout and QoS are accepted for interoperability; malformed option lengths and ERTM are rejected.
- TX PDUs are emitted directly from the channel buffers and respect `min(ACL_MTU, controller MTU, caller buffer)`. RX reassembly is per connection; the four-byte L2CAP header may itself span fragments.
- Application SDUs are surfaced as borrowed `L2capData` events. A new PDU that would overwrite an unconsumed SDU is dropped and reported as `RxOverrun`. `L2capTxReady` provides backpressure relief.
- Echo and information requests (extended features and fixed channels) are answered. Unknown command codes and unknown CIDs produce Command Reject responses.
- Timeouts use `StackConfig::l2cap_rtx` (default 30 s) and close the affected channel with `Status::HOST_TIMEOUT`.
- Integration tests drive two stacks over a simulated ACL link with a 27-byte ACL MTU, covering open, simultaneous configuration, rejection, fragmentation, data delivery, backpressure, overrun, rejection, timeouts, and clean disconnect.

### M4 — GAP security

**Status:** Complete.

- Security state tracking per connection.
- Link key request/reply and notification events.
- SSP IO capability, confirmation, passkey, OOB, and completion flows.
- Legacy PIN flow.
- Authentication and encryption commands/events.
- Per-PSM security requirements and `SecurityRequired` event.
- Tests: successful/failed pairing, confirmation/passkey paths, encryption state, key request before connection, redacted logging.

**Done when:** scripted SSP and legacy pairing flows complete through the public API; no key material is logged; security failures are reported deterministically.

Implementation notes:

- `gap::security` defines `SecurityState`, `SecurityRequirements`, and redacted `OobData`. Each connection carries its security snapshot; `ConnectionInfo` exposes it and `Stack::security(handle)` returns it directly.
- `Link Key Request`, `PIN Code Request`, `IO Capability Request`, `User Confirmation Request`, and `User Passkey Request` are recorded as bounded pending requests and surfaced as events. Replies are validated against the pending request kind, and `reject_pairing` selects the matching negative reply.
- `IO Capability Request` can be answered automatically from `SecurityConfig`; `Remote OOB Data Request` is answered from configured OOB data or rejected automatically. `Link Key Notification`, `IO Capability Response`, and `Keypress Notification` are handled without storing link keys.
- `Simple Pairing Complete` and `Authentication Complete` update `authenticated`/`mitm_protected` and emit `AuthenticationComplete`; `Encryption Change` (v1/v2) updates `encrypted`/`key_size` and emits `EncryptionChanged`. Authentication and encryption procedures have configurable host-side timeouts and report `HOST_TIMEOUT` deterministically.
- `PsmPolicy` carries `SecurityRequirements`. Inbound requests that do not satisfy them receive a Security Block response plus `SecurityRequired`; outbound `l2cap_connect` returns `Error::InsufficientSecurity` and emits the same event. The link security snapshot is mirrored into L2CAP on every change.
- Secret values are redacted in `Debug`/`defmt`: `LinkKey`, `PinCode`, `OobData`, and passkeys surfaced in events. The stack never persists link keys.

### M5 — SDP

**Status:** Complete.

- Data-element encode/decode with depth/count limits.
- UUID types and well-known constants.
- PDU codec for all three request/response pairs and error responses.
- Static service-record database, search matching, attribute ranges, continuation.
- SDP server on PSM `0x0001`.
- SDP client transaction FSM with app-driven continuation.
- Tests: locally authored golden vectors, malformed data, continuation, end-to-end query over simulated L2CAP; M6 adds independently sourced vectors.

**Done when:** a client can retrieve a complete, valid service record from the server over the simulated link, including a response that requires continuation.

Implementation notes:

- `sdp::element` encodes `Value` and decodes `Element` zero-copy with big-endian integers and UUIDs. Decoding enforces the SDP size/type table, a nesting limit of 8, and a per-sequence element limit.
- `sdp::uuid` expands 16/32-bit UUIDs to the Bluetooth base UUID and includes a `well_known` module for common SDP/GAP/profile UUIDs.
- `sdp::pdu` exposes the common header, all three request/response pairs, error responses, service-search patterns, attribute ID/ranges, and attribute-list iterators. All length fields must match exactly.
- `sdp::server` validates the static database, synthesizes `ServiceRecordHandle` on request, matches records by `ServiceClassIDList`, expands attribute ranges, and emits self-contained continuation chunks that never split a data element. Each channel retains one bounded transaction.
- `sdp::state` implements the client FSM (`Connecting`, `Idle`, `WaitingResponse`, `WaitingForContinue`, `WaitingRaw`), transaction IDs, response validation, app-driven continuation, response timeouts, a continuation-round limit, and a raw PDU escape hatch.
- `StackConfig::sdp` carries the static database and client limits. A valid database registers PSM `0x0001` automatically. An invalid database leaves the server disabled and emits `Event::SdpServerConfigError`.
- Integration tests drive two stacks over a simulated ACL link for search, complete attribute retrieval, per-attribute continuation, per-record search-attribute continuation, malformed requests, invalid handles, configuration errors, and timeouts.

### M6 — Independent golden-vector verification

**Status:** Complete.

Add a new unpublished workspace crate, `bt-classic-test-vectors/`, containing a data-driven corpus of packet-level vectors whose expected bytes and decoded fields come from independent sources. The crate is test-only and must never become a normal dependency of `bt-classic-sansio`.

- Create the crate with `publish = false`, a std-only JSONL loader, schema validation, and a `README.md` describing how to add and update vectors. **Complete.**
- Add it as a dev-dependency of `bt-classic-sansio` and `bt-classic-tests`. **Complete.**
- M6.1 — HCI and ACL: one encode vector per command in §6.2, one decode vector per event in §6.3, malformed/truncated/trailing-byte variants, and ACL header/PB/BC/length vectors. **Complete.**
- M6.2 — EIR: BlueZ/BTstack-derived records for flags, complete/shortened names, TX power, CoD, 16/32/128-bit UUID lists, service/manufacturer data, unknown records, and malformed length chains. **Complete.**
- M6.3 — L2CAP signaling: codec-level vectors in `l2cap/signal.rs` unit tests and stack-level golden PDUs through the fake controller, covering every command/response, config options, unknown codes/CIDs, ERTM rejection, and length errors. **Complete.**
- M6.4 — SDP: data elements for every type and size encoding, nested sequences/alternatives, depth/count limits; all three request/response pairs and error responses; server responses including continuation. **Complete.**
- Add corpus validation and the vector tests to CI, and document the layer in §10. **Complete.**

**Done when:** every HCI command and event in §6.2/§6.3 has at least one independent vector; L2CAP signaling, SDP data elements/PDUs, and SDP server responses are covered; every vector records provenance; no encode vector is generated by our own encoder; and `cargo test --workspace --all-features` passes without network access or external tools.

Implementation notes:

- M6.1 adds 45 command-encode vectors (one per `Command` variant), 41 event vectors covering every `HciEvent` variant plus malformed/truncated/trailing/unknown cases, and 13 ACL vectors covering every PB and BC value, header length fields, valid packets, trailing bytes, and truncation.
- M6.2 adds 33 EIR vectors covering flags, complete/shortened/empty/non-UTF-8 names, TX power, Class of Device, complete and incomplete 16/32/128-bit UUID lists, service data, manufacturer data, unknown records, zero-length termination, and malformed length chains.
- The loader (`bt-classic-test-vectors/src/lib.rs`) parses JSONL with a small std-only parser (`json.rs`), rejects duplicate keys/ids, validates per-kind fields and nested expectation objects, and cross-checks command packet headers against the declared opcode and parameters.
- `golden_hci.rs` compares encoded packets, decodes events and ACL packets, and derives command/event coverage from the core sources with `include_str!` (`tests/support/source_inventory.rs`) instead of maintaining a second variant list.
- `golden_eir.rs` asserts every EIR accessor and the complete record sequence from the corpus. `bt-classic-test-vectors/tests/corpus.rs` validates corpus metadata and family coverage.
- `l2cap::signal` is `pub(crate)`, so its codec vectors run as `#[cfg(test)]` unit tests in the core crate (M6.3). Public HCI, EIR, and SDP codecs are exercised from `bt-classic-tests`.
- M6.3 adds 11 command-encode and 5 decode vectors, 12 configuration-option vectors, and 29 stack-level exchanges. The stack vectors drive scripted scenarios (connected link, registered auto-accept and manual-accept PSMs, inbound configuration and open channels, and an outbound pending request) and compare complete outgoing L2CAP PDUs, protocol-error counts, and L2CAP event tags.
- M6.4 adds 55 data-element encode/decode vectors (all types, non-canonical widths, nesting and count limits, malformed encodings), 11 request/response vectors including an error response, and 4 server exchanges. The server vectors run as a unit test in `sdp::server` so continuation tokens can be fed back exactly.
- The existing `bt-classic-tests/tests/hci_codec.rs` assertions remain as focused unit-style tests; the corpus is the independent layer rather than a replacement.

### M7 — Hardening and release readiness

- Fuzz/property tests for all parsers.
- no_std cross-build CI.
- Memory budget documentation and size test.
- rustdoc examples, architecture notes, adapter integration guide.
- Address clippy/docs warnings.
- Optional: benchmark fragmentation/reassembly throughput on a host.

**Done when:** no panics on fuzzed inputs, no_std CI green, documented memory/feature matrix.

### M8 — `bt-classic-embassy` adapter

- Async runner task with `select` between HCI input and stack deadlines.
- Raw `Transport` adapter path (preferred).
- `Controller`-based adapter path, including command-completion synthesis if needed.
- Example: inquiry + SDP query on a supported controller.
- Tests: adapter loop with a fake transport.

**Done when:** the core can be driven unchanged by both an embassy async adapter and a blocking/simulated adapter.

### M9 — Post-core extensions

- L2CAP ERTM/streaming.
- Fixed-channel registration for ATT/SMP.
- Dynamic SDP record registration.
- Profile crates (RFCOMM, HID, etc.).
- Optional `alloc` feature or shared buffer pool.

## 12. Adapter plan for `bt-hci` / embassy

The core must not depend on `bt-hci`. The adapter translates at the packet boundary.

### Preferred path: `bt_hci::transport::Transport`

- Read `ControllerToHostPacket` directly:
  - `Event(EventPacket { kind, data })` → `stack.handle_hci_event(now, kind.0, data)`
  - `Acl(AclPacket)` → `stack.handle_acl_data(now, packet.handle(), packet.boundary_flag(), packet.data())`
- Write commands:
  - Either map `hci::Command` to `bt_hci::cmd::*` types, or define a small `RawCommand<'_>` implementing `bt_hci_transport::PacketToController` and write the encoded bytes.
- Write ACL:
  - Build `bt_hci::data::AclPacket::new(handle, pb, bt_hci::data::AclBroadcastFlag::PointToPoint, data)` from the stack’s `AclTx`.
- This path preserves all HCI packets, including `Command Complete`/`Command Status`, so the stack owns command correlation and flow control.

Some GAP-required commands (for example `Write Local Name`, `Write Class Of Device`, `Write Scan Enable`, and `Write Simple Pairing Mode`) are not present in `bt-hci`’s typed `cmd` modules in the version reviewed. The `Transport` path plus `Command::encode` avoids that gap; a `Controller`-based path would need upstream command additions or a raw-command escape hatch.

### Alternative path: `bt_hci::Controller`

Important caveat found in `bt-hci`: `Controller::read()` consumes `Command Complete` and `Command Status` events internally to complete its command slots. It does not return them to the caller. Therefore an adapter built on the `Controller` trait cannot simply forward HCI events to the sans-IO stack.

Options:

1. Use `ControllerCmdSync::exec` / `ControllerCmdAsync::exec` for each stack command, then synthesize a completion for the stack:
   - Sync command: map the typed return value back into HCI return-parameter bytes, or have the stack accept a typed completion. This requires a mapping layer for every command.
   - Async command: `exec` resolves on `Command Status`; then the stack proceeds to wait for the asynchronous event, which still arrives through `read()`.
2. Or use the lower-level `Transport` path above.

Recommendation: implement the `Transport` path first; treat the `Controller` path as a convenience wrapper only if needed. Do not weaken the core API to accommodate the `Controller` semantics.

### Async runner shape

```text
select {
    packet = controller.read()       => stack.handle_*;
    _ = timer(next_deadline)         => stack.handle_timeout(now);
    _ = outbound_ready               => drain poll_command/poll_acl;
}
```

- Because the stack has no internal clock, the runner must pass `now` consistently from `embassy_time`.
- `poll_acl` borrows a caller buffer; write it to the controller before the next poll.
- Backpressure: if the controller write queue is full, do not poll new actions until it drains.

### Blocking adapter shape

- A simple loop with `try_read`/`try_write` and a monotonic timer demonstrates that the core is not async-specific.
- This adapter is also useful as a test/simulation backend.

## 13. Risks and open decisions

1. **No-alloc vs. optional alloc.** The plan assumes no-alloc by default. Confirm whether an `alloc` feature is acceptable for desktop users or whether all capacity must remain const-generic.
2. **ERTM.** Deferred, but profiles may require it. Confirm that basic mode is acceptable for the first SDP/GAP milestone.
3. **Security depth.** SSP Secure Connections, OOB, and legacy pairing have many edge cases. Confirm whether M4 should cover only “just works”/numeric comparison and defer OOB/secure-connections policy.
4. **SDP database model.** Static `&'static` records are simple and embedded-friendly but not runtime-dynamic. Confirm whether dynamic registration is needed early.
5. **Buffer strategy.** Per-channel RX/TX buffers are simple but memory-heavy (≈10.7 KiB at the defaults). Consider a shared pool or caller-provided buffers after the first working version.
6. **HCI command concurrency.** One command in flight is simple but may reduce throughput during security/connection setup. Revisit if profiling shows a problem.
7. **Event payload lifetime.** The “borrow stable internal storage” model is efficient but requires applications to drain events promptly. Validate this ergonomics choice with a small example; if it is awkward, consider a caller-provided event buffer instead.
8. **HCI feature variability.** Not every controller supports SSP, secure connections, or all link commands. The init sequence must tolerate “unsupported” responses where safe and report the capability state to the application.
9. **Role discovery.** The exact initial role reporting varies. Confirm whether `Role Discovery` is needed for all supported controllers.
10. **Rust/MSRV.** Edition 2024 requires a recent toolchain. Decide whether to support an older MSRV for embedded users.

## 14. Suggested first implementation steps

- [x] 1. Create M0: workspace split, crate skeleton, features, CI, and the `Stack` type with no-op ingress/egress.
- [x] 2. Implement `hci::codes`, `hci::Command::encode`, and HCI event parsing with unit tests.
- [x] 3. Implement the Stack command scheduler and the fake HCI controller harness; make `init()` reach `Event::Ready`.
- [x] 4. Implement GAP inquiry + device cache; add a scripted inquiry test.
- [x] 5. Implement GAP connect/disconnect; add a simulated connection test.
- [x] 6. Implement L2CAP signaling and the channel FSM; test with a small ACL MTU.
- [x] 7. Implement SDP data elements and the server; test with golden vectors.
- [x] 8. Implement the SDP client and the end-to-end query test.
- [x] 9. Add `bt-classic-test-vectors` and the independent HCI/ACL/EIR/L2CAP/SDP corpus.
- [ ] 10. Harden with fuzz/property tests and no_std CI (M7).
- [ ] 11. Build the `bt-classic-embassy` adapter and an example (M8).
- [ ] 12. Post-core extensions (M9).

Steps 1–8 are complete (M0–M5). Step 9 (M6) is the next implementation step.

This order keeps each step testable and avoids building SDP before L2CAP and GAP are stable.
