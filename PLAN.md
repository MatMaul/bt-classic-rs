# `bt-classic-rs` — Implementation Plan

**Status:** The core, A2DP, SBC/mSBC, RFCOMM, HSP, HFP, AVCTP/AVRCP through 1.6, OBEX/BIP cover art, HID, the `bt-hci` adapter, and live profile interoperability layers are implemented. The next track is interoperability and conformance completion.

**Target:** BR/EDR (“Bluetooth Classic”) host stack, no LE.

**Primary crate:** `bt-classic-core`

**Profile crates:** `bt-classic-a2dp` (implemented), `bt-classic-rfcomm` (implemented), `bt-classic-hfp` (HFP + HSP, implemented), `bt-classic-obex` (OBEX/GOEP + BIP, implemented), `bt-classic-avrcp` (implemented), and `bt-classic-hid` (HIDP host/device, implemented).

**Adapter:** `bt-classic-embassy` (implemented), built on `bt-hci` with async and blocking runners.

## 0. Current state and roadmap

### 0.1 Implemented baseline

The repository is a Cargo workspace with `bt-classic-core`, `bt-classic-a2dp`, `bt-classic-sbc`, `bt-classic-rfcomm`, `bt-classic-hfp`, `bt-classic-avrcp`, `bt-classic-obex`, `bt-classic-hid`, `bt-classic-embassy`, `bt-classic-tests`, `bt-classic-interop-tests`, and `bt-classic-test-vectors`.

Implemented in the core:

- HCI command encoding and event parsing for the BR/EDR subset used by GAP, L2CAP, SDP, and A2DP, including command scheduling, command timeouts, command credits, ACL flow control, and bounded event queues.
- GAP local configuration, inquiry and EIR parsing, local EIR construction and advertisement (`Write Extended Inquiry Response`), bounded device cache, remote names, ACL connection management, link feature/version discovery, role tracking, SSP/legacy pairing, authentication, and encryption.
- L2CAP basic mode and ERTM: signaling, dynamic CIDs, PSM registry, symmetric configuration, ACL segmentation/reassembly, multiple channels per PSM, retransmission/reliability state, FCS, and per-channel cleanup.
- Synchronous audio: SCO/eSCO setup, accept/reject, enhanced eSCO coding formats, voice settings, per-link TX/RX buffers, and SCO packet-credit flow control.
- SDP: data elements and UUIDs, all request/response PDUs, a static server with continuation, a client transaction FSM, profile UUID constants, and static multi-profile record composition with `sdp_records!`.
- A fake HCI controller, a two-stack simulated ACL link, and an independently sourced golden-vector corpus.

Implemented in the profiles:

- `bt-classic-sbc`: fixed-point, allocation-free SBC encoder/decoder, AVDTP SBC capability negotiation, bitpool policy, mSBC (HFP wideband speech) encoding with H2 framing and packet-loss concealment, and golden vectors.
- `bt-classic-a2dp`: AVDTP signaling and stream endpoints, RTP framing, Audio Source/Sink SDP records, `A2dpSource`/`A2dpSink` facades, bounded PCM rings, pacing, delay reporting, and RTP loss/reorder/validation.
- `bt-classic-rfcomm`: TS 07.10 frame/MCC coding, the multiplexer and DLC state machines, parameter and port negotiation, modem status, credit-based flow control, bounded TX/RX buffers, timers, and RFCOMM SDP server-channel helpers.
- `bt-classic-hfp`: HSP 1.2 Headset and Audio Gateway facades, the bounded AT engine (`AT+CKPD`, `AT+VGS`, `AT+VGM`, `RING`), HSP SDP records, link security gating, and 8 kHz PCM rings over SCO audio. The same crate implements HFP: Hands-Free unit and Audio Gateway facades, the SLC state machine, feature/indicator negotiation, call control, CVSD and mSBC codec negotiation, HFP SDP records, and bounded narrowband/wideband PCM rings over SCO/eSCO.
- `bt-classic-avrcp`: AVCTP over L2CAP PSMs `0x0017` and `0x001B` with transaction labels, packet types, fragmentation, reassembly, and timeouts; the AV/C frame codec; AVRCP control PDUs (capabilities, player application settings, element attributes, play status, notifications, absolute volume, addressed player) and browsing PDUs; `AvrcpController`/`AvrcpTarget` facades with automatic target responses and a controller fallback to the well-known control PSM when SDP discovery fails; controller/target SDP records through AVRCP 1.6; and AVRCP 1.6 cover art over an embedded OBEX/BIP Image Pull client/server. The application supplies and consumes image bytes in bounded chunks.
- `bt-classic-obex`: OBEX/GOEP header and packet codecs, CONNECT/DISCONNECT/GET/PUT/ABORT/SETPATH, single-response mode, bounded body streaming, BIP Image Pull client/server helpers, image-properties parsing, and BIP Imaging Responder SDP records.
- `bt-classic-hid`: HIDP host/device facades over the control (`0x0011`) and interrupt (`0x0013`) channels, the HIDP message codec, boot and report protocols, input/output/feature reports, GET/SET report, protocol, and idle requests, HID_CONTROL and HANDSHAKE handling, bounded multi-device host tracking, a bounded report-descriptor walker, and HID Device SDP records.
- `bt-classic-embassy`: async and blocking `bt-hci` adapters. The async `Runner` selects between controller input, core/profile deadlines, and outbound writes; the blocking `BlockingRunner` mirrors it with a non-blocking `step` loop. Both translate at the packet boundary and leave the core and profiles unchanged.
- `examples-embassy`: A2DP source (pairing, encryption, and AVRCP before streaming) plus HFP and HSP Audio Gateway applications over `bt-hci-linux`, intended for a real headset in the Hands-Free/Headset role. The applications use the profile crates' `Input::from_event` adapters, the shared `L2capAction::apply` helper, the profile-local PSM registration helpers, and the core's bounded `PendingActions` retry bundle. Unpublished.
- Live A2DP, HSP, HFP, and AVRCP interoperability against Bumble, BlueKitchen BTstack, and Zephyr's classic host, plus HID against BTstack. HSP and HID run only against BTstack, the only peer with native implementations. A2DP covers encrypted links and raw L2CAP ERTM exchanges; HSP and HFP cover SDP discovery, the service-level AT exchange, call/audio setup and teardown, with HSP (against BTstack) and HFP (against Bumble) also covering bidirectional PCM over the virtual SCO link; AVRCP covers SDP discovery, the AVCTP control channel, capabilities, metadata, play status, passthrough, absolute volume, notifications, teardown, and (against BTstack) browsing over ERTM in both roles. AVRCP 1.6 cover art is covered live with our controller against Zephyr's BIP responder, and with our target against BTstack's cover-art client and Zephyr's cover-art controller. The Zephyr peer runs on `native_sim/native/64` over the rootless `BT_USERCHAN` Unix-socket transport.

Current validation:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo build -p bt-classic-core --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p bt-classic-rfcomm --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p bt-classic-hfp --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p bt-classic-avrcp --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p bt-classic-obex --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p bt-classic-hid --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p bt-classic-embassy --target riscv32imac-unknown-none-elf --no-default-features`
- `cargo build -p examples-embassy --examples`
- Optional live interop as described in `testing/bt-classic-interop-tests/README.md`.

### 0.2 Roadmap

| Milestone | Area | Status |
|---|---|---|
| M1 | Core SCO/eSCO synchronous transport | Implemented |
| M2 | Profile infrastructure: SDP composition, UUIDs, EIR, harness | Implemented |
| M3 | RFCOMM | Implemented |
| M4 | HSP 1.2 | Implemented (simulated and live interop) |
| M5 | HFP (CVSD and mSBC) | Implemented (simulated and live interop) |
| M6 | AVCTP, AVRCP 1.6, and cover art (OBEX/BIP) | Implemented (simulated and live interop, including BTstack browsing and BTstack/Zephyr cover art) |
| M7 | HID profile (HIDP host/device) | Implemented (simulated and live interop against BTstack) |
| M8 | Interoperability and conformance completion | Planned |
| M9 | Hardening and release readiness | Planned |
| M10 | `bt-classic-embassy` adapter | Implemented |
| M11 | Post-core extensions and remaining classic profiles | Planned |

M6 and M7 are independent of SCO and RFCOMM. M6.1 implements the AVCTP/AVRCP control and browsing path with live interop against Bumble and BTstack, including BTstack browsing. M6.2 wires the `bt-classic-obex` OBEX/GOEP and BIP Image Pull transport through the AVRCP facades and adds live cover-art interop against BTstack's cover-art client and both Zephyr cover-art roles. M10 drives the core and profiles unchanged over `bt-hci` transports from both an embassy async runner and a blocking step loop. M7 is implemented: `bt-classic-hid` covers boot and report protocols, reports, protocol/idle control, HID_CONTROL, bounded multi-device host tracking, and HID SDP records, with live interoperability in both directions against BTstack.

### 0.3 Standing conventions and deviations

- The core is `no_std`, allocation-free by default, sans-IO, and denies `unsafe_code`. Profile crates follow the same rules.
- One `Stack` represents one BR/EDR controller. The application owns the HCI transport, the clock, link keys, PCM capture/playback, and application policy.
- The core keeps at most one HCI command in flight. L2CAP keeps one SDU buffered per channel and direction.
- The SDP server database is static (`&'static [ServiceRecord]`). The `sdp_records!` macro composes records from several profile crates into one static database, and local EIR advertisement is implemented. Full dynamic registration remains a post-core extension (M11). Profiles must work with static records until then.
- L2CAP basic mode is sufficient for SDP, RFCOMM, and OBEX/BIP. AVCTP uses L2CAP basic mode. ERTM is available for A2DP media and for applications that request it.
- AVRCP 1.6 cover art is not an AVCTP extension: it uses BIP Image Pull over OBEX/GOEP on a separate L2CAP channel discovered through SDP.
- Secret material (`LinkKey`, `PinCode`, OOB data, passkeys) is redacted in `Debug`/`defmt`.
- Milestone numbers below describe planned work only. Completed per-milestone history is intentionally not retained in this document; see `AGENTS.md` for the feature-to-file map and working notes.
- The mSBC codec, H2 framing, sequence tracking, and concealment live in `bt-classic-sbc`. HFP owns codec negotiation, SCO/eSCO routing, and PCM pacing.

## 1. Scope

### In scope

- The implemented BR/EDR core: HCI, GAP connectivity/security, L2CAP basic/ERTM, and SDP.
- The implemented A2DP track: AVDTP, SBC, RTP, source/sink facades, and Audio Source/Sink SDP records.
- **Synchronous audio:** SCO and eSCO setup/teardown, voice settings, voice PCM transport, SCO buffer flow control, and transparent eSCO data for host-side codecs.
- **RFCOMM:** the TS 07.10 multiplexer, DLCI state machines, modem status, parameter negotiation, and credit-based flow control over L2CAP PSM `0x0003`.
- **HSP 1.2:** Headset and Audio Gateway roles, RFCOMM, SCO audio, and the HSP SDP record.
- **HFP:** Hands-Free and Audio Gateway roles, SLC establishment, indicators, call control, volume, CVSD audio, and optional mSBC/wideband speech. The baseline target is HFP 1.5; mSBC is the extension toward HFP 1.6/1.7.
- **AVRCP through 1.6:** AVCTP over L2CAP PSM `0x0017`, optional browsing over PSM `0x001B`, AV/C frames, passthrough, capabilities, player settings, metadata, play status, notifications, absolute volume (1.4+), browsing (1.4+), and AVRCP 1.6 cover art through BIP Image Pull over OBEX/GOEP. AVRCP 1.0, 1.3, 1.4, 1.5, and 1.6 are the target versions.
- **OBEX/GOEP and BIP:** the OBEX session layer and BIP Image Pull client/server needed for AVRCP 1.6 cover art, including image handles, image-property/type headers, chunked transfers, and Single Response Mode.
- **HID:** the HID Profile (HIDP) host and device roles over L2CAP control (`0x0011`) and interrupt (`0x0013`) channels, boot and report protocols, input/output/feature reports, virtual cable, reconnect handling, and HID SDP records with report descriptors.
- Separate `no_std`, allocation-free, sans-IO profile crates that compose the core through its public L2CAP/SDP/HCI APIs.
- Hardware-free simulation tests, golden vectors, and live Bumble/BTstack interoperability where the peer supports the profile.

### Out of scope

- LE, LE Audio, ISO, and dual-mode controller management.
- PAN, OBEX profiles other than the BIP Image Pull used by AVRCP cover art, and other profiles not listed above.
- Audio resampling, mixing, acoustic echo cancellation, and audio device drivers. The application supplies and consumes PCM.
- Host-side cryptographic pairing computations. BR/EDR pairing remains controller-assisted.
- Persistent link-key storage. The application owns persistence.
- Link policy (sniff, park, role-switch policy) and general power management. Role switching is observed but not driven by the stack.
- HCI transport framing (UART, USB, SDIO, Linux sockets). The adapter owns framing, CRC, and packet boundaries.
- Multiple simultaneous SCO links per ACL connection. The first implementation supports one active synchronous link per ACL connection.
- Dynamic SDP registration, fixed ATT/SMP channels, and an `alloc` feature are not required for the first profile milestones; see M11 for the intended sequencing.

### Deferred classic profiles

The following common BR/EDR profiles are not in the first roadmap and remain candidates for M11 or later:

- **SPP (Serial Port Profile):** RFCOMM plus the Serial Port SDP record (`0x1101`) and a small serial-port facade. RFCOMM itself is in scope, but SPP is not a separate milestone.
- **PAN/BNEP:** Bluetooth Network Encapsulation Protocol over L2CAP PSM `0x000F`, with NAP/PANU/GN roles and SDP records (`0x1115`/`0x1116`/`0x1117`). Common for tethering.
- **OBEX profiles:** OPP (`0x1105`), FTP (`0x1106`), PBAP (`0x1130`/`0x1131`), MAP (`0x1132`/`0x1133`), and SYNC. The OBEX layer is in scope for AVRCP cover art, but these profile facades are not.
- **DUN:** Dial-up Networking over RFCOMM (`0x1103`). Mostly legacy, but still used by some modems and automotive units.
- **SAP:** SIM Access Profile over RFCOMM (`0x112D`). Automotive telematics use it.
- **Device ID / PnP:** the SDP Device ID service record (`0x1200`) with vendor/product/version attributes. Simple and commonly used for identification.
- **Optional A2DP codecs:** AAC, aptX, and LDAC are outside the SBC-first implementation.
- **GATT over BR/EDR:** ATT fixed-channel support (`0x0004`) and GATT-over-BREDR profiles. The plan currently defers fixed ATT/SMP channels.

### Assumptions

- One `Stack` instance represents one BR/EDR controller/host.
- A controller can have multiple simultaneous ACL connections, bounded by configuration.
- The application drives the stack from a single task/thread. No internal locking or interior mutability.
- Time is supplied by the caller. The core never reads a clock.
- The application owns PCM capture/playback, the audio clock, resampling, and codec/device policy.
- A2DP signaling uses L2CAP basic mode. Media defaults to basic mode for BlueZ/BTstack compatibility and can opt into ERTM.
- HFP/HSP audio uses SCO or eSCO depending on the negotiated codec and controller support. CVSD is controller-side; mSBC is host-side.
- RFCOMM and AVCTP use L2CAP basic mode.
- AVRCP 1.6 cover art uses BIP Image Pull over OBEX/GOEP. OBEX may run over L2CAP (including ERTM) or RFCOMM depending on the peer's SDP record; the first implementation should support the L2CAP bearer and follow the PSM/application parameters discovered through SDP.
- SDP records are static and selected at build/config time.

## 2. Design principles

1. **Sans-IO, always.** Core and profile APIs are synchronous functions over `&mut self`. No `async`, no futures, no blocking calls, no callbacks into user code.
2. **Deterministic and testable.** All output is a function of inputs and supplied time. A simulated HCI link produces reproducible tests.
3. **`no_std`, no heap by default.** `heapless` collections and const generics provide bounded storage. An optional `alloc` feature may be added later without changing the protocol API.
4. **HCI-implementation agnostic.** The core does not depend on `bt-hci`, `embassy`, or any transport crate.
5. **No panics on untrusted input.** Malformed packets, invalid CIDs, overflowing lengths, and bad SDP data are rejected and reported.
6. **No `unsafe` in protocol crates.** Dependencies may use `unsafe` internally; the protocol code must not.
7. **Bounded resource use.** Every queue, table, buffer, and parser depth has a compile-time limit.
8. **Layered, but not over-abstracted.** HCI, L2CAP, GAP, and SDP are internal core modules; the public `Stack` is the primary API. Profile crates use the public core APIs.
9. **Profiles are additive.** A2DP, RFCOMM, HSP/HFP, and AVRCP live in separate crates. Transport features that belong to the radio (ERTM, SCO/eSCO) live in the core, not in a profile.
10. **Codecs are deterministic and bounded.** SBC and mSBC use fixed-point arithmetic, fixed-size state, and no heap.

## 3. Workspace and crate layout

Current workspace:

```text
bt-classic-rs/
├── Cargo.toml
├── PLAN.md
├── README.md
├── AGENTS.md
├── bt-classic-core/
├── bt-classic-a2dp/
├── bt-classic-sbc/
├── bt-classic-rfcomm/
├── bt-classic-hfp/
├── bt-classic-avrcp/
├── bt-classic-obex/
├── bt-classic-embassy/       # bt-hci async and blocking adapters
└── testing/
    ├── bt-classic-tests/
    ├── bt-classic-interop-tests/
    └── bt-classic-test-vectors/
```

Planned additions:

```text
└── bt-classic-hid/          # HIDP host/device over L2CAP
```

Dependency direction:

```text
bt-classic-core
├── bt-classic-sbc
│   ├── bt-classic-a2dp
│   └── bt-classic-hfp        (mSBC via bt-classic-sbc)
├── bt-classic-rfcomm
│   └── bt-classic-hfp
├── bt-classic-obex
├── bt-classic-avrcp        (will use bt-classic-obex for cover art)
└── bt-classic-hid
```

- Profile crates do not depend on each other’s profile logic; shared lower-level crates (`bt-classic-rfcomm`, `bt-classic-sbc`, `bt-classic-obex`) are dependencies where appropriate.
- `bt-classic-hfp` may depend on `bt-classic-rfcomm` and `bt-classic-sbc`.
- `bt-classic-obex` does not depend on any profile; it uses only the core's L2CAP and SDP APIs. `bt-classic-avrcp` will depend on it once cover-art events are wired through the AVRCP facade.
- `bt-classic-hid` depends only on `bt-classic-core` (L2CAP and SDP).
- `bt-classic-embassy` depends on `bt-classic-core` and `bt-hci`; its tests use the profile crates and the shared harness support. The core never depends on `bt-hci` or `embassy`-anything.
- `examples-embassy` depends on the profile crates and `bt-classic-embassy` and is not published. It keeps its own event/action adapters so it does not depend on the test harness in `testing/`.
- HSP and HFP share RFCOMM, SCO, and AT infrastructure, so they start in one crate with separate `hsp` and `hfp` modules. Split HSP into `bt-classic-hsp` if the shared code does not justify combining them.
- `bt-classic-a2dp` and `bt-classic-avrcp` remain independent; an application can compose them.
- `bt-classic-tests`, `bt-classic-interop-tests`, and `bt-classic-test-vectors` are unpublished test-only crates.

Root `Cargo.toml` currently has:

```toml
[workspace]
members = [
    "bt-classic-core",
    "bt-classic-a2dp",
    "bt-classic-sbc",
    "bt-classic-rfcomm",
    "bt-classic-hfp",
    "bt-classic-avrcp",
    "bt-classic-obex",
    "bt-classic-embassy",
    "examples-embassy",
    "testing/*",
]
resolver = "3"
```

Add the planned crates to `members` as they are created. Do not add a planned crate until its skeleton compiles.

Each library crate is `no_std` and denies `unsafe_code`. Test-only crates may use `std`.

## 4. Sans-IO API

### 4.1 Contract

The core consumes:

- HCI events: `(event_code: u8, params: &[u8])`
- HCI ACL data: `(handle: ConnHandle, pb: PbFlag, data: &[u8])`
- HCI synchronous data: `(handle: ConnHandle, packet_status: u8, data: &[u8])`
- Time: `now: Instant`
- Application requests through `Stack` methods

The core produces:

- HCI commands: typed `hci::Command` values, encodable to bytes or mappable to an HCI library.
- HCI ACL fragments: `AclTx { handle, pb, data }`, borrowing a caller buffer.
- HCI synchronous packets: `ScoTx { handle, data }`, borrowing a caller buffer.
- Application events: `Event<'_>`, borrowing stable internal storage.
- Timer state: `next_deadline() -> Option<Instant>`.

No method calls into the application, the controller, or a clock.

### 4.2 Core `Stack` API

The current API includes:

```rust
pub struct Stack<const MAX_CONNECTIONS: usize = 4, ...> { /* private */ }
pub type DefaultStack = Stack<4, 8, 1024, 672, 16>;

impl Stack<...> {
    pub fn new(config: StackConfig) -> Self;
    pub fn init(&mut self, now: Instant);

    pub fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), Error>;
    pub fn handle_acl_data(&mut self, now: Instant, handle: ConnHandle, pb: PbFlag, data: &[u8]) -> Result<(), Error>;
    pub fn handle_timeout(&mut self, now: Instant);

    pub fn next_deadline(&self) -> Option<Instant>;
    pub fn poll_command(&mut self) -> Option<hci::Command>;
    pub fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>>;
    pub fn poll_event(&mut self) -> Option<Event<'_>>;
    pub fn max_acl_fragment(&self) -> usize;
}
```

The synchronous-audio extension adds:

```rust
pub struct ScoParams {
    pub link_type: ScoLinkType,          // SCO or eSCO
    pub packet_type: u16,
    pub voice_setting: VoiceSetting,
    pub esco: Option<EscoParams>,
}

pub struct ScoTx<'a> {
    pub handle: ConnHandle,
    pub data: &'a [u8],
}

impl Stack<...> {
    pub fn handle_sco_data(&mut self, now: Instant, handle: ConnHandle, packet_status: u8, data: &[u8]) -> Result<(), Error>;
    pub fn setup_sco(&mut self, now: Instant, handle: ConnHandle, params: ScoParams) -> Result<(), Error>;
    pub fn accept_sco(&mut self, now: Instant, handle: ConnHandle, params: ScoParams) -> Result<(), Error>;
    pub fn reject_sco(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error>;
    pub fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error>;
    pub fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>>;
    pub fn max_sco_packet(&self) -> usize;
    pub fn sco_connection(&self, handle: ConnHandle) -> Option<ScoInfo>;
    pub fn sco_connections(&self) -> impl Iterator<Item = ScoInfo> + '_;
}
```

`AclTx` remains unchanged. `ScoTx` is data-only because HCI synchronous packets have no packet-boundary flag.

The existing GAP, security, L2CAP, and SDP request methods remain available. Local GAP configuration includes `set_local_name`, `set_class_of_device`, `set_scan_enable`, `set_eir(EirAdvertisement)`, `set_page_timeout`, `set_connection_accept_timeout`, `set_voice_setting`, and `set_link_supervision_timeout`. New profile crates should use these public APIs rather than adding profile-specific hooks to the core.

### 4.3 Driving loop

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

Actions returned by `poll_*` must be delivered before polling again. The caller should drain events promptly.

### 4.4 Time and timers

- `Instant` is a `u64` microsecond counter since an arbitrary epoch; `Duration` is `u64` microseconds.
- Deadline comparisons are wrap-safe.
- Internal timers cover HCI command completion, GAP connect/security procedures, L2CAP signaling RTX, SDP responses, AVCTP/AVRCP transactions, RFCOMM response timers, and profile pacing.
- `next_deadline()` returns the minimum active deadline; `handle_timeout(now)` expires all due timers.
- The stack records the most recent `Instant` supplied to ingress or request methods because `poll_command()` has no `now` parameter.

### 4.5 Event delivery and borrow model

- The event queue stores small metadata only.
- Variable payloads live in stable internal storage (device cache, per-channel RX buffer, SDP response buffer, SCO RX buffer, AVCTP/AVRCP message buffer).
- `poll_event(&mut self) -> Option<Event<'_>>` resolves metadata into a borrowed view.
- While an event is pending, the owning buffer is not reused. If new ingress would overwrite an unconsumed payload, the new data is dropped and an overrun counter/event records it.
- The borrow checker prevents ingress while a returned event is alive.
- For L2CAP application data, one complete PDU per channel is held at a time.
- SDP continuation is application-driven.

### 4.6 Backpressure and error semantics

- `l2cap_send` returns `Error::WouldBlock` when the channel TX buffer is busy.
- `l2cap_connect` returns `Error::NoResources` when the channel table is full.
- `sco_send`/`poll_sco` use controller SCO credits and a bounded TX queue; no silent drops.
- Malformed input returns `Err` without corrupting unrelated state.
- Event queue overflow is observable through `events_dropped` and coalescing where possible.
- Unknown HCI events, L2CAP signaling commands, and unsupported SDP/AVCTP/RFCOMM PDUs are handled per spec (ignore or reject), not treated as fatal.

### 4.7 A2DP profile API (implemented)

`bt-classic-a2dp` is sans-IO: the caller supplies time, core events, and PCM; the profile returns AVDTP/L2CAP actions and RTP media packets. The core never depends on the profile crate.

Representative types:

```rust
pub struct A2dpSource<...>;
pub struct A2dpSink<...>;

// Shared by A2DP, AVRCP, OBEX, and RFCOMM.
pub enum L2capAction<'a> {
    SdpConnect { handle: ConnHandle },
    SdpSearch { handle: ConnHandle, pattern: &'a [Uuid], attributes: &'a [AttributeRange], max_bytes: u16 },
    SdpContinue { handle: ConnHandle },
    SdpDisconnect { handle: ConnHandle },
    Connect { handle: ConnHandle, psm: u16, params: L2capChannelParams },
    Accept { cid: ChannelId, params: L2capChannelParams },
    Reject { cid: ChannelId, result: ConnectionResult },
    Send { cid: ChannelId, data: &'a [u8] },
    Disconnect { cid: ChannelId },
}

pub enum A2dpEvent {
    Connected { handle: ConnHandle, addr: BdAddr },
    Configured { handle: ConnHandle, codec: CodecConfig },
    Streaming { handle: ConnHandle },
    Suspended { handle: ConnHandle },
    DelayReported { handle: ConnHandle, delay: u16 },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    PcmUnderrun { handle: ConnHandle, frames: usize },
    PcmOverrun { handle: ConnHandle, frames: usize },
    RtpLoss { handle: ConnHandle, lost: u16 },
    Error(A2dpError),
}
```

A2DP, AVRCP, OBEX, and RFCOMM return the shared `bt_classic_core::L2capAction` type for SDP and L2CAP operations. HFP and HSP wrap it for their extra SCO operations.

Semantics:

- The application forwards relevant core events through `A2dpInput`; this avoids holding a core borrow while the profile runs.
- Actions borrow profile buffers and must be applied before the next poll.
- `A2dpSource::connect` performs SDP discovery, opens AVDTP signaling, discovers endpoints, and configures/opens/starts the stream.
- `write_pcm` fills a bounded ring; encoding is paced by supplied time and the negotiated sample rate. `poll_media` returns one RTP packet at a time.
- `A2dpSink` decodes RTP/SBC into a bounded PCM ring and reports loss, reorder, underrun, and overrun.
- Security is checked before stream setup; the profile emits `SecurityRequired` and never pairs by itself.
- Delay Reporting is negotiated as an AVDTP service category.

### 4.8 Synchronous audio API

SCO/eSCO support belongs to the core. Profiles use it as follows:

- The application sets up or accepts an SCO/eSCO link with `ScoParams` (link type, packet type, voice setting, optional eSCO parameters).
- The controller performs CVSD encoding/decoding for CVSD links; the application/host performs mSBC encoding/decoding for mSBC links.
- HFP/HSP facades read/write 8 kHz or 16 kHz mono PCM through bounded rings and call the core's SCO send/receive APIs.
- The core exposes SCO packet credits and a `ScoTxReady`-style event so the profile can pace audio without blocking.
- The profile never reads a clock and never touches audio hardware.

### 4.9 RFCOMM API (implemented)

`bt-classic-rfcomm` exposes a sans-IO session per ACL connection:

```rust
pub struct RfcommSession<...>;

pub enum RfcommEvent<'a> {
    Connected { handle: ConnHandle, dlci: u8 },
    Incoming { handle: ConnHandle, dlci: u8, server_channel: u8 },
    ChannelOpened { handle: ConnHandle, dlci: u8 },
    Data { handle: ConnHandle, dlci: u8, data: &'a [u8] },
    Closed { handle: ConnHandle, dlci: u8, reason: Status },
    Credit { handle: ConnHandle, dlci: u8, credits: u8 },
    Error(RfcommError),
}

impl RfcommSession<...> {
    pub fn new(config: RfcommConfig) -> Result<Self, RfcommError>;
    pub fn listen(&mut self, now: Instant, handle: ConnHandle, server_channel: u8) -> Result<(), RfcommError>;
    pub fn unlisten(&mut self, server_channel: u8) -> Result<(), RfcommError>;
    pub fn connect(&mut self, now: Instant, handle: ConnHandle, server_channel: u8) -> Result<(), RfcommError>;
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), RfcommError>;
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), RfcommError>;
    pub fn send(&mut self, dlci: u8, data: &[u8]) -> Result<(), RfcommError>;
    pub fn close(&mut self, dlci: u8) -> Result<(), RfcommError>;
    pub fn disconnect(&mut self, now: Instant) -> Result<(), RfcommError>;
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>>;
    pub fn poll_event(&mut self) -> Option<RfcommEvent<'_>>;
    pub fn handle_core_event(&mut self, now: Instant, input: RfcommInput<'_>) -> Result<(), RfcommError>;
    pub fn handle_timeout(&mut self, now: Instant);
    pub fn next_deadline(&self) -> Option<Instant>;
}
```

`RfcommSession::poll_action` returns the shared `L2capAction`. The profile handles L2CAP PSM `0x0003` and passes DLCIs, server channels, credits, and data to the application. Inbound DLCs are reported with `Incoming` so the application can call `accept` or `reject`; setting `RfcommConfig::auto_accept` accepts them automatically on a listened server channel. Data larger than the negotiated frame size is fragmented across UIH frames and paced by the peer's credit grants.

### 4.10 HSP and HFP API (implemented)

`bt-classic-hfp` provides facades for both profiles. HSP 1.2 and HFP are implemented:

```rust
pub struct HspHeadset<...>;
pub struct HspAudioGateway<...>;

pub enum HspAction<'a> {
    L2cap(L2capAction<'a>),
    SetupSco { handle: ConnHandle, params: ScoParams },
    AcceptSco { handle: ConnHandle, params: ScoParams },
    RejectSco { handle: ConnHandle, reason: Status },
    SendSco { handle: ConnHandle, data: &'a [u8] },
    DisconnectSco { handle: ConnHandle },
}

pub enum HspEvent {
    ServiceLevelConnection { handle: ConnHandle },
    Ring { handle: ConnHandle },
    ButtonPressed { handle: ConnHandle, duration: u8 },
    Volume { handle: ConnHandle, speaker: u8, microphone: u8 },
    AudioConnected { handle: ConnHandle },
    AudioDisconnected { handle: ConnHandle },
    PcmUnderrun { handle: ConnHandle, frames: usize },
    PcmOverrun { handle: ConnHandle, frames: usize },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Disconnected { handle: ConnHandle, reason: Status },
    Error(HspError),
}
```

- The application owns call policy and drives `ring`, `answer`, `hang_up`, and the gain setters explicitly.
- The profile owns SDP discovery, the RFCOMM AT channel, HSP command parsing, and SCO routing.
- `SetupSco`, `AcceptSco`, and `RejectSco` carry the ACL handle; `SendSco` and `DisconnectSco` carry the SCO handle.
- HSP PCM is 8 kHz, 8-bit mono. The controller applies CVSD; the profile buffers PCM and reports underrun/overrun and audio state changes.

HFP reuses the AT engine and SCO plumbing:

```rust
pub struct HfpHandsFree<...>;
pub struct HfpAudioGateway<...>;

pub enum HfpAction<'a> {
    L2cap(L2capAction<'a>),
    SetupSco { handle: ConnHandle, params: ScoParams },
    AcceptSco { handle: ConnHandle, params: ScoParams },
    RejectSco { handle: ConnHandle, reason: Status },
    SendSco { handle: ConnHandle, data: &'a [u8] },
    DisconnectSco { handle: ConnHandle },
}

pub enum HfpEvent {
    ServiceLevelConnection { handle: ConnHandle },
    AudioConnected { handle: ConnHandle, codec: AudioCodec },
    AudioDisconnected { handle: ConnHandle },
    Indicators { handle: ConnHandle, indicators: Indicators },
    CallState { handle: ConnHandle, state: CallState },
    Volume { handle: ConnHandle, speaker: u8, microphone: u8 },
    Ring { handle: ConnHandle },
    Clip { handle: ConnHandle, number: PhoneNumber },
    Dial { handle: ConnHandle, number: PhoneNumber },
    Redial { handle: ConnHandle },
    PcmUnderrun { handle: ConnHandle, frames: usize },
    PcmOverrun { handle: ConnHandle, frames: usize },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Disconnected { handle: ConnHandle, reason: Status },
    Error(HfpError),
}
```

- The application owns telephone/call state and supplies it through explicit calls; the profile serializes AT responses and unsolicited results.
- The profile owns the SLC state machine, feature/indicator negotiation, codec negotiation, and audio routing.
- The Hands-Free unit runs `AT+BRSF`, `AT+CIND=?`, `AT+CIND?`, `AT+CMER`, `AT+CHLD=?`, the optional `AT+CLIP`/`AT+CCWA`/`AT+NREC`/`AT+CMEE` steps, and call/volume commands. The Audio Gateway answers those and publishes `+BRSF`, `+CIND`, `+CIEV`, `+CLIP`, `+BAC`, and `+BCS`.
- CVSD is controller-side. mSBC is host-side and uses the `bt-classic-sbc::msbc` encoder/decoder with H2 framing, sequence tracking, and concealment. Codec negotiation follows `AT+BAC`/`AT+BCC`/`AT+BCS` before SCO/eSCO setup.
- Audio PCM is application-owned and bounded. The facade exposes 8-bit accessors for narrowband CVSD and 16-bit accessors for wideband mSBC, and reports underrun/overrun and state changes.

### 4.11 AVCTP and AVRCP API (implemented, including AVRCP 1.6 cover art)

`bt-classic-avrcp` contains the AVCTP transport and the AVRCP protocol/facades:

```rust
pub struct AvrcpController<...>;   // CT
pub struct AvrcpTarget<...>;       // TG

// Both facades return the shared `L2capAction` from `poll_action`.

pub enum AvrcpEvent {
    Connected { handle: ConnHandle, role: AvrcpRole },
    BrowsingConnected { handle: ConnHandle },
    Passthrough { handle: ConnHandle, operation: PassthroughOperation, pressed: bool },
    Notification { handle: ConnHandle, event: NotificationEvent },
    Volume { handle: ConnHandle, absolute: u8 },
    Metadata { handle: ConnHandle, attributes: ... },
    PlayStatus { handle: ConnHandle, status: PlayStatus },
    CoverArtConnected { handle: ConnHandle },
    CoverArtRequest { handle: ConnHandle, kind: Option<CoverArtKind>, image_handle: Option<ImageHandle>, srm: bool },
    CoverArtContinue { handle: ConnHandle, kind: CoverArtKind },
    CoverArtData { handle: ConnHandle, kind: CoverArtKind, data: &'a [u8], end: bool },
    CoverArtComplete { handle: ConnHandle, kind: Option<CoverArtKind>, response: ResponseCode },
    CoverArtResponse { handle: ConnHandle, kind: Option<CoverArtKind>, response: ResponseCode, length: Option<u32> },
    CoverArtDisconnected { handle: ConnHandle, reason: Status },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(AvrcpError),
}
```

- CT and TG are separate roles but share the AVCTP transaction layer and AV/C codec.
- The control channel uses L2CAP PSM `0x0017`; browsing (AVRCP 1.4+) uses PSM `0x001B`.
- AVRCP 1.6 cover art uses a separate OBEX/BIP channel. The target returns a cover-art image handle through the `DefaultCoverArt` element attribute; the controller uses it with BIP Image Pull. The AVRCP facade exposes cover-art connection/request/data events and lets the application supply image bytes for the target role.
- Applications own the player/browsing database and cover-art image store; the facade provides defaults for common metadata and player settings.

### 4.12 OBEX/GOEP and BIP API (implemented)

`bt-classic-obex` provides a sans-IO OBEX session and BIP Image Pull client/server. AVRCP cover art is its first consumer; the layer is intentionally independent so other OBEX profiles can reuse it later. `bt-classic-avrcp` embeds a BIP client on the controller and a BIP server on the target, routes the separate OBEX PSM through the shared `L2capAction` operations, and surfaces bounded cover-art events.

```rust
pub struct ObexSession<...>;

// `ObexSession::poll_action` returns the shared `L2capAction`.

pub enum ObexEvent<'a> {
    Connected { handle: ConnHandle, connection_id: u32, max_packet: u16 },
    Request { handle: ConnHandle, request: ObexRequest },
    Response { handle: ConnHandle, response: ObexResponse },
    Data { handle: ConnHandle, data: &'a [u8], end: bool },
    Complete { handle: ConnHandle, response: ResponseCode },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(ObexError),
}
```

- Implement OBEX CONNECT, DISCONNECT, GET, PUT, ABORT, and SETPATH as needed by BIP Image Pull; reject unsupported operations with the proper OBEX response.
- Support the OBEX headers used by BIP: Name, Type, Length, Body/EndOfBody, ConnectionId, single-response-mode headers, image handle (`0x30`), and image descriptor (`0x71`).
- BIP Image Pull client: connect to the peer's BIP service, GET image properties (`x-bt/img-properties`), images (`x-bt/img-img`), and linked thumbnails (`x-bt/img-thm`) by image handle.
- BIP Image Pull server: answer CONNECT/GET, expose image properties and image bytes, and stream large objects in bounded chunks.
- Use the Cover Art OBEX target UUID `7163DD54-4A7E-11E2-B47C-0050C2490048`.
- Support Single Response Mode (SRM/SRMP) where negotiated; otherwise use normal GET continuation.
- The application supplies and consumes image data in bounded chunks; the OBEX layer never allocates an image-sized buffer.

### 4.13 HID API (implemented)

`bt-classic-hid` provides sans-IO HIDP host and device facades. It depends only on the core's L2CAP and SDP APIs. The facades return the core's shared `L2capAction` (`HidAction` is an alias) and expose `HidInput::from_event`, `register_psms`, and the usual `poll_action`/`poll_event`/`handle_timeout`/`next_deadline` surface. The host tracks a configurable number of links; each link copies a bounded report descriptor and uses the descriptor walker only to decide whether report IDs precede report data.

```rust
pub struct HidHost<...>;
pub struct HidDevice<...>;

pub enum HidAction<'a> {
    SdpSearch { handle: ConnHandle, pattern: ..., attributes: ... },
    SdpContinue { handle: ConnHandle },
    SdpDisconnect { handle: ConnHandle },
    L2capConnect { handle: ConnHandle, psm: u16, params: L2capChannelParams },
    L2capAccept { cid: ChannelId },
    L2capSend { cid: ChannelId, data: &'a [u8] },
    L2capDisconnect { cid: ChannelId },
}

pub enum HidEvent<'a> {
    Connected { handle: ConnHandle, channels: HidChannels },
    InputReport { handle: ConnHandle, report_type: ReportType, report_id: u8, data: &'a [u8] },
    OutputReport { handle: ConnHandle, report_id: u8, data: &'a [u8] },
    FeatureReport { handle: ConnHandle, report_id: u8, data: &'a [u8] },
    ReportRequest { handle: ConnHandle, request: HidReportRequest },
    Handshake { handle: ConnHandle, status: HidStatus },
    ProtocolChanged { handle: ConnHandle, protocol: HidProtocol },
    IdleChanged { handle: ConnHandle, idle: u8 },
    VirtualCableUnplug { handle: ConnHandle },
    Disconnected { handle: ConnHandle, reason: Status },
    SecurityRequired { handle: ConnHandle, requirements: SecurityRequirements },
    Error(HidError),
}
```

- Host: discover the HID Device SDP record, open the control (`0x0011`) and interrupt (`0x0013`) L2CAP channels, set boot or report protocol, request/set reports, and receive input reports.
- Device: advertise the HID SDP record, accept control/interrupt channels, answer GET/SET requests, and send input reports.
- Boot protocol and report protocol are both supported. The application owns the report descriptor and report data; a bounded descriptor walker may be provided as an optional helper, but the profile must not require a full HID parser to move bytes.
- Virtual cable, reconnect-initiate, normally-connectable, and remote-wake flags are exposed from SDP and reflected in events/accessors.
- The application owns device-specific policy (report maps, output-report handling, idle timers) and supplies reports in bounded chunks.

## 5. Core state and memory

### 5.1 Stack state

```text
Stack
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
│   ├── SCO connection table (planned)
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

SCO connections have their own HCI handles. The core must map an SCO handle to the owning ACL link/address so disconnection, security, and profile events can be attributed correctly. A separate bounded SCO table is preferable to overloading the ACL `Connection` entry.

### 5.2 HCI command scheduler

- At most one HCI command is in flight.
- A bounded command queue holds commands generated by initialization, GAP, security, SCO setup, and profile requests.
- `CommandContext` identifies the owner. Add contexts for synchronous setup/accept/reject, voice setting, and profile-initiated commands.
- On `Command Status`, record success and keep the procedure waiting for its asynchronous completion event. On error, abort and emit the corresponding failure event.
- On `Command Complete`, parse the return parameters and release the slot.
- Track `Num_HCI_Command_Packets` from both event types.
- A command completion timeout aborts the procedure and emits an error event.

### 5.3 ACL and SCO flow control

- `Read Buffer Size` supplies the controller ACL MTU, SCO MTU, ACL packet count, and SCO packet count. The stack retains all four.
- `Host Buffer Size` advertises configurable ACL and SCO buffer sizes.
- The stack maintains outstanding ACL and SCO counts. `Number Of Completed Packets` decrements the matching counter; reports for unknown handles are counted and exposed.
- `ACL_MTU` and `SCO_MTU` const generics bound host buffers. The runtime fragment/packet size is `min(const, controller limit, caller buffer)`.
- SCO packets are not fragmented by L2CAP; they are HCI synchronous data with a 2-byte handle/length header and a received packet-status byte.
- If controller-to-host flow control is configured, the host advertises both ACL and SCO buffers.

### 5.4 Connection table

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

- Allocate an ACL slot on `Connection Complete`; release on `Disconnection Complete`.
- Incoming ACL `Connection Request` uses the pending-request state until accepted/rejected or auto-accepted.
- Incoming SCO `Connection Request` is routed to the synchronous-audio path when the profile has enabled it; otherwise it is rejected.
- Reject when the relevant table is full, with the appropriate HCI status.
- On ACL disconnection, close all L2CAP channels and any associated SCO link locally, emit the corresponding events, then emit `Event::Disconnected`.

### 5.5 Memory budget

Illustrative defaults:

| Item | Default | Approx. RAM |
|---|---:|---:|
| `MAX_CONNECTIONS` | 4 | < 1 KiB |
| `MAX_L2CAP_CHANNELS` | 8 | ~10.7 KiB (8 × 2 × 672 B) |
| `MAX_DEVICES` | 16 | ~1–2 KiB |
| Event metadata queue | 16 entries | < 1 KiB |
| Command queue | 4 commands | ~1 KiB |
| ACL TX queue | 2 × `ACL_MTU` | ~2 KiB |
| SCO RX/TX buffers | 2 × `SCO_MTU` per link | ~0.3–1 KiB |
| HCI/L2CAP/GAP/SDP state | — | ~1–2 KiB |
| ERTM retransmission queue | per ERTM channel | bounded by `L2CAP_MTU` |
| RFCOMM session | 1 per ACL link, several DLCs | ~1–3 KiB + frame buffers |
| HFP/HSP state + AT buffers | 1 session | ~1–3 KiB + PCM ring |
| AVRCP state + AVCTP buffers | 1 session, control + browsing | ~2–4 KiB |
| OBEX/BIP cover-art state | 1 session, chunked object buffer | ~1–3 KiB + chunk buffer |
| HID host/device state | 1 session, control + interrupt | ~1–2 KiB + report buffers |
| A2DP profile | 1 stream | ~6–13 KiB + PCM ring |
| **Core total** | | **~16–20 KiB** |
| **Profile totals** | | application-dependent |

- Keep SDP PDU buffers within the L2CAP MTU and use continuation for larger sets.
- Per-channel RX/TX buffers dominate core memory; keep `MAX_L2CAP_CHANNELS` and `L2CAP_MTU` configurable.
- PCM rings dominate profile memory; use const-generic sizes and document latency/memory tradeoffs.
- Add a `size_of` reporting test/documentation so regressions are visible.

## 6. HCI layer

### 6.1 Boundary

The core deliberately does not define an HCI transport trait. The adapter boundary is packet-shaped:

- Ingress event: event code plus parameter bytes.
- Ingress ACL: connection handle, packet-boundary flag, data bytes.
- Ingress SCO: connection handle, packet-status byte, data bytes.
- Egress command: typed `hci::Command`.
- Egress ACL: handle, packet-boundary flag, data bytes.
- Egress SCO: handle, data bytes.

The adapter maps these to `bt-hci`, a blocking UART, or a simulator. H4 framing uses indicator `0x01` for commands, `0x02` for ACL, and `0x03` for synchronous data.

### 6.2 Command subset

Implemented controller/baseband, discovery, connection, link-information, and security commands are listed by `hci::Command` in `bt-classic-core/src/hci/cmd.rs`.

The core implements the synchronous-audio commands:

- `Setup Synchronous Connection`
- `Accept Synchronous Connection Request`
- `Reject Synchronous Connection Request`
- `Enhanced Setup Synchronous Connection` (eSCO)
- `Enhanced Accept Synchronous Connection Request` (eSCO)
- `Read Voice Setting`
- `Write Voice Setting`

`Write Extended Inquiry Response` is implemented for local EIR advertisement. `Write Link Supervision Timeout` is implemented for ACL links: `StackConfig::link_supervision_timeout` applies a timeout to every new link, and `Stack::set_link_supervision_timeout` changes an established link. Both are opt-in, so the controller keeps its own value unless the application configures one.

Use `Command` variants with fixed-size inline parameter data. Keep the command queue small; do not hide allocations.

### 6.3 Event subset

Implemented events cover inquiry, ACL connection/disconnection, authentication/encryption, remote features/version, role changes, command completion/status, completed packets, pairing, hardware errors, data-buffer overflow, and flush.

The core implements the synchronous-audio events:

- `Synchronous Connection Complete` (code `0x2C`)
- `Synchronous Connection Changed` (code `0x2D`)
- `Connection Request` with `link_type == 0x00` (SCO)
- `Disconnection Complete` for SCO handles
- `Number Of Completed Packets` for SCO handles

The default `Set Event Mask` value enables event codes `0x2C` and `0x2D`, so controllers deliver synchronous-link events without application configuration.

Parse rules:

- Little-endian multi-byte fields.
- `Command Complete`: `num_hci_cmd_pkts`, `opcode`, return parameters. Treat the first return byte as `Status` and use opcode-specific layouts where needed.
- `Command Status`: `status`, `num_hci_cmd_pkts`, `opcode`.
- Inquiry results may contain multiple fixed-size records; expose an iterator.
- Extended inquiry results carry EIR bytes; parse with bounds checks.
- Remote names are truncated at the first NUL and capped at 248 bytes.
- Connection Complete exposes the raw link type; non-ACL links are routed to the SCO path when supported, otherwise rejected.
- Unknown event codes are ignored safely. Trailing bytes are accepted; missing bytes return a parse error.

### 6.4 Initialization sequence

`Stack::init(now)` issues commands sequentially:

1. `Reset`
2. `Read Local Version Information`
3. `Read BD_ADDR`
4. `Read Buffer Size`
5. `Read Local Supported Features`
6. `Set Event Mask`
7. `Set Event Mask Page 2`
8. `Write Simple Pairing Mode` (if enabled)
9. `Write Secure Connections Host Support` (if enabled and supported)
10. `Write Local Name`
11. `Write Class of Device`
12. Optional `Write Extended Inquiry Response` (when `StackConfig::eir` is set)
13. `Write Scan Enable`
14. `Write Page Timeout`
15. `Write Connection Accept Timeout`
16. `Write Authentication Enable` (legacy policy)
17. Optional flow-control setup
18. Optional voice setting for synchronous audio
19. Emit `Event::Ready { bd_addr, ... }`

Some controllers do not support every optional command; treat “unsupported” as a warning where the spec allows it and continue. Required failures abort initialization with `Event::InitFailed`.

### 6.5 HCI status and error codes

- `Status(u8)` with well-known constants and human-readable names.
- No detailed error strings in the core; use `defmt`/`Debug` mappings.
- Redact security-sensitive values.

## 7. L2CAP

### 7.1 Scope and layering

- BR/EDR only.
- Fixed channel: signaling (`0x0001`). ATT/SMP routing hooks remain a post-core extension.
- Dynamic connection-oriented channels in basic mode and ERTM.
- One L2CAP PDU at a time per channel in each direction.
- L2CAP is the transport for SDP, A2DP/AVDTP, RFCOMM, and AVCTP.

### 7.2 CIDs and channel table

- Signaling CID: `0x0001`.
- Dynamic local CIDs: allocate from a configurable range starting at `0x0040`, avoiding CIDs in use; return `NoResources` if none are free.
- A `Channel` records local/remote CID, PSM, owner, state, MTUs, security, RX/TX state, and per-direction buffers.
- `L2CAP_MTU` is the SDU capacity, excluding the 4-byte L2CAP header.
- When a connection is disconnected, all its channels are closed locally without sending disconnection requests.

### 7.3 Signaling channel

PDU format:

```text
Command Code (1) | Identifier (1) | Length (2) | Data (Length)
```

Commands: Command Reject, Connection Request/Response, Configure Request/Response, Disconnection Request/Response, Echo Request/Response, Information Request/Response.

Implementation details:

- Command identifiers are per connection, 1–255, wrapping. Do not reuse an identifier while a response is outstanding.
- Keep one outstanding outbound signaling request per connection. Inbound requests are answered independently.
- Match responses by identifier and expected command type. Unknown identifiers are ignored and counted.
- `Connection Response` with `Pending` keeps the channel waiting; a final response completes it.
- Unknown command codes produce a Command Reject.
- Requests referencing unknown CIDs produce the appropriate Command Reject or Connection Response error.
- Multi-byte fields are little-endian; enforce the signaled length exactly.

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

- Configuration directions are independent; both sides may send Configure Requests simultaneously.
- `WaitConnect` may auto-accept (SDP, configured PSMs) or emit `Event::L2capChannelRequest`.
- Protocol violations close/reject the channel and emit an error.
- Timeouts use a configurable RTX value.

### 7.5 Configuration

- Send a Configure Request with the MTU option carrying the local RX MTU.
- Parse MTU, flush timeout, QoS, and Retransmission/Flow Control options. Basic-mode peers keep working unchanged; ERTM is requested only by callers that need it.
- Unknown option types receive an “Unknown Options” response containing the unknown bytes.
- Record the peer’s MTU for TX sizing. Validate option lengths and reject malformed options.

### 7.6 Fragmentation and reassembly

TX:

- Single-fragment PDUs use `PbFlag::Complete`.
- Multi-fragment PDUs use `FirstFlushable`/`FirstNonFlushable` followed by `Continuing`.
- Each fragment is at most `min(controller ACL MTU, output buffer, remaining L2CAP bytes)`.
- Only emit when the controller has ACL credit; if a flush discards fragments, report the loss and reset TX state.

RX:

- `Complete` carries the whole PDU.
- `First*` starts reassembly from the 4-byte L2CAP header.
- `Continuing` appends to the per-connection reassembly state.
- A new start while incomplete discards the incomplete PDU and increments an error counter.
- Reject PDUs larger than the destination channel RX capacity; never truncate silently.
- Signaling is processed immediately; application PDUs become events; SDP PDUs are routed to the SDP client/server.

### 7.7 PSM registry and data API

- `register_psm(psm, PsmPolicy)` stores a bounded entry.
- `PsmPolicy` includes auto-accept, security requirements, MTU, mode/accept-modes, ERTM parameters, and flush timeout.
- The SDP server automatically registers PSM `0x0001`.
- Add profile PSMs as they are implemented:
  - RFCOMM: `0x0003`
  - HID control: `0x0011`
  - HID interrupt: `0x0013`
  - AVCTP control: `0x0017`
  - AVCTP browsing: `0x001B`
  - AVDTP: `0x0019`
- Incoming Connection Request:
  - Unknown PSM → `PSM Not Supported`.
  - No free channel → `No Resources Available`.
  - Security not satisfied → `Security Block` plus `Event::SecurityRequired`.
  - Auto-accept → accept and configure.
  - Manual → hold and emit `Event::L2capChannelRequest`.
- `l2cap_send` copies the SDU into the channel TX buffer and returns `WouldBlock` if busy.
- `poll_acl` drains one fragment at a time.
- Received data is surfaced as `Event::L2capData`; lifecycle and backpressure use `L2capChannelOpened`, `L2capChannelClosed`, and `L2capTxReady`.

### 7.8 Security hook

- Each PSM can require authentication, encryption, MITM protection, and/or authorization.
- L2CAP checks the connection’s `SecurityState` before accepting/opening.
- Security failures are reported explicitly; automatic deferred acceptance is a later enhancement.
- RFCOMM, HFP/HSP, and AVRCP should normally require an authenticated and encrypted link.

### 7.9 ERTM (implemented)

Basic mode remains the preferred mode for signaling, SDP, RFCOMM, AVCTP, and application channels. The configuration procedure follows a peer that requests ERTM: `L2capChannelParams::accept_modes` and `PsmPolicy::accept_modes` default to both modes, so a channel upgrades when the peer asks for it and falls back to Basic when the peer rejects ERTM. ERTM is implemented as a generic L2CAP feature in `l2cap/ertm.rs` and `l2cap/reliability.rs` and is used by A2DP media when configured.

- Mode negotiation uses the Retransmission and Flow Control option (`0x04`), FCS option (`0x05`), and extended-feature advertisement.
- The frame codec supports I-frames and S-frames (RR, RNR, REJ, SREJ), the extended control field, SAR, MPS-boundary rules, and FCS.
- The reliability state machine covers sequence assignment, retransmission, duplicate discard, reordering recovery, RR/RNR, retransmission/monitor timers, maximum transmit, flush recovery, and per-channel counters.
- Several channels may share a PSM; each negotiates its own mode, parameters, windows, and timers.
- The signaling channel remains in basic mode.
- ERTM buffers are bounded by `L2CAP_MTU`; the negotiated TX window bounds outstanding frames.
- ERTM is not required for RFCOMM, HSP/HFP, or AVCTP; those channels still follow a peer that requests it.

## 8. GAP

### 8.1 Scope

GAP covers local configuration, discoverability, connectability, discovery, name discovery, connection establishment/teardown, link information, and security. Service discovery is SDP.

### 8.2 Local configuration

`StackConfig` includes:

- Local name (bounded, max 248 bytes).
- Class of Device.
- Discoverable/connectable mode.
- Page timeout and connection accept timeout.
- Security configuration (IO capability, OOB data, authentication requirements, SSP policy, optional auto-reply).
- SDP server records and whether SDP is enabled.
- L2CAP capacity/PSM configuration.
- Host ACL/SCO buffer sizes when controller-to-host flow control is enabled.
- Voice setting / synchronous-audio defaults.

Local configuration setters update state and queue the corresponding HCI command. They return `WouldBlock` or comparable if the command queue is full; they do not allocate.

`Write Scan Enable` bits: bit 0 inquiry scan, bit 1 page scan. Discoverable implies inquiry scan; connectable implies page scan.

### 8.3 Discovery

- `start_inquiry` sends `Inquiry`, tracks a safety timeout, and emits `InquiryComplete`.
- Handle `Inquiry Result`, `Inquiry Result with RSSI`, and `Extended Inquiry Result`.
- Deduplicate by `BdAddr` in the bounded device cache; update RSSI/CoD/name/EIR.
- Emit `Event::DeviceDiscovered` for new or updated entries.
- EIR parsing covers flags, 16/32/128-bit service UUIDs, names, TX power, CoD, service/manufacturer data, and unknown records.
- Expose both parsed fields and the raw EIR slice.

### 8.4 Remote names and device cache

- `remote_name(addr)` uses cached page-scan mode/clock offset when known.
- `Remote Name Request Complete` trims at the first NUL, validates UTF-8, and stores a bounded name.
- The cache is keyed by `BdAddr` and stores address, CoD, RSSI, name, last-seen time, and EIR.
- Evict the oldest/least-recently-seen entry unless it is referenced by an unconsumed event.
- Provide an iterator over discovered devices.
- Names longer than storage are truncated at a valid UTF-8 boundary with a `truncated` flag.

### 8.5 Connection management

Outbound:

- `connect(addr)` rejects duplicate pending/connected addresses, sends `Create Connection`, and tracks a timeout.
- On success, allocate a connection, emit `Event::Connected`, and queue link-information discovery.
- On failure, release pending state and emit `Event::ConnectionFailed`.
- `cancel_connect` sends `Create Connection Cancel` and tolerates a late completion.

Inbound:

- `Connection Request` includes address, CoD, and link type.
- ACL with link type `0x01` follows the normal accept/reject/auto-accept path.
- SCO with link type `0x00` is routed to the synchronous-audio path when enabled; otherwise reject it.
- If the stack is not connectable or the table is full, reject with a meaningful HCI reason.

Disconnection:

- `disconnect(handle, reason)` sends `Disconnect`.
- `Disconnection Complete` releases the connection, closes L2CAP channels and any associated SCO link, emits cleanup events, then `Event::Disconnected`.
- Partial state is cleaned up on disconnects during setup/configuration.

Roles:

- Track the requested role and update it on `Role Change`.
- Use `Role Discovery` if needed.
- Do not drive role-switch policy.

### 8.6 Link information

After a successful ACL connection, queue:

1. `Read Remote Supported Features`
2. `Read Remote Extended Features` (page 0 and additional pages when indicated)
3. `Read Remote Version Information`
4. Optionally `Read Clock Offset`

Cache results in the connection and expose them. These are used by ERTM negotiation and by profiles that check remote features (for example, eSCO support for HFP mSBC).

### 8.7 Security

The stack implements the host side of the HCI security flow; cryptographic operations remain in the controller.

Per-connection `SecurityState`: `authenticated`, `encrypted`, `mitm_protected`, `key_size`, `bonded`.

Link key handling:

- `Link Key Request` is address-based; emit `Event::LinkKeyRequest`.
- The application calls `reply_link_key` or `reject_pairing`.
- `Link Key Notification` is emitted so the application can persist the key.
- Authentication and Simple Pairing completion update state and emit results.
- The stack does not store link keys.

SSP and legacy pairing:

- Enable SSP/secure connections during init when configured.
- Handle IO capability, user confirmation, passkey, OOB, Simple Pairing Complete, and keypress notifications.
- Handle legacy PIN requests.
- Do not log keys, PINs, or passkeys.

Encryption:

- `encrypt(handle, enable)` sends `Set Connection Encryption`.
- `Encryption Change` (v1/v2) updates state and emits `Event::EncryptionChanged`.

Security requirements:

- Per-PSM requirements are checked by L2CAP.
- `Event::SecurityRequired` lets the application authenticate/encrypt and retry.
- Automatic deferred acceptance is a later enhancement.

### 8.8 GAP events and accessors

Representative events include `Ready`, `InitFailed`, `DeviceDiscovered`, `InquiryComplete`, `RemoteName`, `ConnectionRequest`, `Connected`, `ConnectionFailed`, `Disconnected`, security request/completion events, L2CAP channel/data events, SDP events, and hardware errors.

The core also emits SCO events (see §4.2): `ScoConnectionRequest`, `ScoConnected`, `ScoConnectionFailed`, `ScoDisconnected`, `ScoData`, `ScoTxReady`, `ScoRxOverrun`, and `ScoConnectionChanged`.

Accessors (`connections()`, `devices()`, `connection(handle)`, `peer_features(handle)`, and the planned SCO equivalents) expose cached state without forcing everything through the event queue. Secret material remains redacted.

### 8.9 Local EIR advertisement

The core builds and advertises a local Extended Inquiry Response with `EirAdvertisement` and `Write Extended Inquiry Response`. `StackConfig::eir` writes the configured advertisement during initialization; `Stack::set_eir` updates it at runtime. The builder covers flags, complete and incomplete 16/32/128-bit service UUID lists, local names, Class of Device, transmit power, service data, and manufacturer data. Records that do not fit the 240-octet EIR limit are rejected rather than truncated.

Local EIR is an optimization: a controller that rejects the command leaves the stack initialized, and SDP discovery remains the authoritative service-discovery path.

## 9. SDP

### 9.1 Scope

- SDP server and client over L2CAP PSM `0x0001`.
- Basic-mode L2CAP is sufficient.
- Initial server database is static (`&'static [ServiceRecord]`).
- Dynamic registration remains a post-core extension (M11).
- Client support covers the three request/response pairs and app-driven continuation.

### 9.2 Data elements and UUIDs

Encoding types for application-provided records:

```rust
pub enum Value<'a> {
    Nil,
    Uint(u64),
    Int(i64),
    Uuid(Uuid),
    Text(&'a [u8]),
    Bool(bool),
    Sequence(&'a [Value<'a>]),
    Alternative(&'a [Value<'a>]),
    Url(&'a [u8]),
}
```

Decoding is zero-copy and non-recursive:

```rust
pub struct Element<'a>;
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

- Enforce a maximum nesting depth (for example 8) and a maximum element count.
- Size index 0–4 means 1/2/4/8/16 bytes; 5–7 means an additional 1/2/4-byte length.
- Reject truncated elements and invalid type/size combinations.
- Text/URL are byte slices; `as_str` validates UTF-8 without failing the raw view.

UUIDs:

```rust
pub enum Uuid {
    Uuid16(u16),
    Uuid32(u32),
    Uuid128([u8; 16]),
}
```

- Encode 16/32-bit UUIDs compactly; encode custom UUIDs as 128-bit.
- Expand 16/32-bit UUIDs to 128-bit using the Bluetooth base UUID.
- Provide constants for common UUIDs.

The core provides these profile UUID constants:

- RFCOMM protocol `0x0003`
- HSP Headset `0x1108` and HSP Audio Gateway `0x1112`
- HFP Handsfree `0x111E` and HFP Audio Gateway `0x111F`
- AVRCP Target `0x110C`, AVRCP `0x110E`, AVRCP Controller `0x110F`
- AVCTP protocol UUID `0x0017` and the AVCTP browsing PSM `0x001B`
- A2DP Source `0x110A`, A2DP Sink `0x110B`, Advanced Audio Distribution `0x110D`
- OBEX protocol `0x0008`, BIP `0x111A`, Imaging Responder `0x111B`, Imaging Automatic Archive `0x111C`, and Imaging Referenced Objects `0x111D`
- AVRCP 1.6 Cover Art OBEX target `7163dd54-4a7e-11e2-b47c-0050c2490048`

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

- Search pattern: sequence of UUIDs; max record count (u16); continuation state.
- Search response: total/current record count, record handle list, continuation state.
- Attribute request: record handle (u32), max attribute byte count (u16), attribute ID/ranges, continuation state.
- Attribute response: attribute list byte count, `(attribute ID, data element)` list, continuation state.
- Search-attribute request/response combine the search pattern with attribute selection.
- Error response: error code (u16) plus optional info.

Implementation notes:

- Transaction IDs are client-selected and echoed.
- Continuation state is at most 16 bytes and opaque to the client.
- The server retains the original request context because continuation requests do not repeat it.
- The server may return fewer attributes to fit the maximum byte count and must include continuation state if more remain.
- `ServiceRecordHandle` (`0x0000`) is always available and synthesized from the record handle.
- A record matches when its `ServiceClassIDList` contains every UUID in the search pattern.
- Attribute ID lists may contain individual IDs and ranges; enforce expansion limits.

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

- `StackConfig` carries the static database and SDP client limits.
- The server registers on L2CAP PSM `0x0001` when enabled.
- Per SDP channel, store transaction ID, request kind, retained parameters, continuation cursor, and continuation state.
- Validate the static DB at startup; emit a configuration error rather than misbehaving at runtime.
- Respond with `ErrorResponse` for invalid record handles, malformed requests, stale continuation state, oversized PDUs, and insufficient resources.
- Bound simultaneous server transactions per connection.

### 9.5 Client

States: `Idle`, `ConnectingL2cap`, `WaitingResponse`, `Parsing`, `EmittingEvents`, `WaitingForContinue`, `WaitingRaw`.

- `sdp_connect(handle)` opens an L2CAP channel to PSM `0x0001`.
- `sdp_search`, `sdp_get_attributes`, and `sdp_search_attributes` encode requests.
- Validate transaction ID, PDU type, lengths, and continuation state.
- Emit `Event::SdpServiceRecord`, `Event::SdpComplete`, and `Event::SdpMore`.
- `sdp_continue(handle)` resends the original request with the returned continuation state.
- Enforce a response timeout and a continuation-round limit.
- `sdp_disconnect(handle)` closes the channel.
- Provide `sdp_send_raw_pdu` and raw response access as an escape hatch.

### 9.6 Memory and continuation

- SDP PDUs fit within the L2CAP MTU; the client uses the channel buffers.
- The server generates responses directly into the channel TX buffer.
- Retained request context and continuation cursors are small and bounded.
- Never emit a truncated data element; use continuation instead.
- Choose the default maximum response size to fit the default 672-byte L2CAP MTU.

### 9.7 Robustness

- Enforce PDU/parameter length consistency exactly.
- Reject nesting beyond the configured depth.
- Reject oversized UUID/attribute lists rather than allocating.
- Reject continuation state longer than 16 bytes.
- Treat unknown PDU IDs as an error response or drop with a counter.
- Fuzz all SDP parsers.

### 9.8 A2DP service records (implemented)

- Audio Source: `ServiceClassIDList` contains Audio Source (`0x110A`) and Advanced Audio Distribution (`0x110D`); protocol descriptor is L2CAP with AVDTP PSM `0x0019`; profile descriptor carries the A2DP version (default 1.3); `SupportedFeatures` (`0x0311`) advertises source features.
- Audio Sink: `ServiceClassIDList` contains Audio Sink (`0x110B`) and Advanced Audio Distribution (`0x110D`); same protocol/profile descriptors with sink feature bits.
- A2DP source searches for Audio Sink; A2DP sink searches for Audio Source.
- Codec capabilities are discovered through AVDTP, not SDP.
- Records are static; runtime changes require M11 dynamic registration/composition.

### 9.9 HSP service records (implemented)

`bt-classic-hfp::hsp::sdp` provides `hsp_headset_record!`, `hsp_audio_gateway_record!`, and `hsp_records!`. Each macro takes the RFCOMM server channel and expands to a `&'static [ServiceRecord; N]` usable in a `static` initializer. The records advertise the HSP profile UUID (`0x1108`) and version 1.2, include the RFCOMM protocol descriptor, and set `RemoteAudioVolumeControl` (`0x0302`).

For an HSP Headset:

- `ServiceClassIDList` contains Headset (`0x1108`).
- `ProtocolDescriptorList` contains L2CAP + RFCOMM with the allocated server channel.
- `BluetoothProfileDescriptorList` contains the HSP UUID and version (1.2).
- `RemoteAudioVolumeControl` (`0x0302`) is set.

For an HSP Audio Gateway:

- `ServiceClassIDList` contains Headset Audio Gateway (`0x1112`).
- Same RFCOMM and profile descriptors; the volume-control attribute is included.

### 9.10 HFP service records (implemented)

For a Hands-Free unit:

- `ServiceClassIDList` contains Handsfree (`0x111E`).
- `ProtocolDescriptorList` contains L2CAP + RFCOMM with the allocated server channel.
- `BluetoothProfileDescriptorList` contains HFP (`0x111E`) and the supported version (1.5, or 1.6 when mSBC is enabled).
- `SupportedFeatures` (`0x0311`) advertises HF feature bits (echo cancellation/noise reduction, call waiting, caller ID, remote volume control, enhanced call status/control, and codec negotiation plus eSCO S4 when mSBC is enabled).

For an Audio Gateway:

- `ServiceClassIDList` contains Handsfree Audio Gateway (`0x111F`).
- The same RFCOMM and profile descriptors; `SupportedFeatures` advertises AG feature bits.
- If mSBC is supported, both feature masks carry the codec-negotiation and wideband bits, and the profile negotiates with `AT+BAC`/`AT+BCC`/`AT+BCS`.

Records are built with `hfp_hands_free_record!`, `hfp_audio_gateway_record!`, or `hfp_records!` and use the `HFP_HANDLE_RANGE` handles.

### 9.11 AVRCP service records (implemented through 1.6)

For an AVRCP Controller (CT):

- `ServiceClassIDList` contains A/V Remote Control (`0x110E`) and, as appropriate, A/V Remote Control Controller (`0x110F`).
- `ProtocolDescriptorList` contains L2CAP + AVCTP over PSM `0x0017`.
- `BluetoothProfileDescriptorList` contains AVRCP and the supported version (up to 1.6).
- `SupportedFeatures` (`0x0311`) advertises CT feature bits for the selected version. For AVRCP 1.6 cover art, advertise the CT cover-art bits: `GET_IMAGE_PROPERTIES`, `GET_IMAGE`, and `GET_LINKED_THUMBNAIL`.
- Add an `AdditionalProtocolDescriptorList` (`0x000D`) for the browsing channel (L2CAP + AVCTP over PSM `0x001B`) when AVRCP 1.4+ browsing is supported.
- When cover art is supported, add the cover-art L2CAP PSM to the additional protocol descriptor list or publish a separate BIP service record (see §9.12).

For an AVRCP Target (TG):

- `ServiceClassIDList` contains A/V Remote Control Target (`0x110C`).
- Same AVCTP protocol/profile descriptors, with TG feature bits and the browsing channel when supported.
- The target advertises only the feature bits for features it actually implements. For AVRCP 1.6 cover art, advertise the TG `COVER_ART` feature bit and expose image handles through the `DefaultCoverArt` media attribute.

### 9.12 OBEX/BIP cover-art service records (implemented)

AVRCP 1.6 cover art uses a BIP Image Pull service. Publish a BIP/Imaging Responder record when the target provides cover art:

- `ServiceClassIDList` contains Basic Imaging Profile (`0x111A`) and Imaging Responder (`0x111B`) as appropriate.
- `ProtocolDescriptorList` contains L2CAP + OBEX.
- `BluetoothProfileDescriptorList` contains BIP with the supported version.
- Advertise the OBEX-over-L2CAP PSM through the `GoepL2capPsm` attribute (`0x0200`) or through the AVRCP cover-art protocol descriptor, matching the peer convention.
- The AVRCP target's `GetElementAttributes` response for `DefaultCoverArt` returns the image handle used by BIP Image Pull.

### 9.13 HID service records (implemented)

A HID Device advertises the Human Interface Device service (`0x1124`):

- `ServiceClassIDList` contains `0x1124`.
- `ProtocolDescriptorList` contains L2CAP with the HID control PSM `0x0011`.
- `AdditionalProtocolDescriptorList` contains L2CAP with the HID interrupt PSM `0x0013`.
- `BluetoothProfileDescriptorList` contains the HID profile UUID and version (1.1).
- HID-specific attributes include the report descriptor (`HIDDescriptorList`, `0x0206`), device release number (`0x0200`), parser version (`0x0201`), device subclass (`0x0202`), country code (`0x0203`), virtual cable (`0x0204`), reconnect-initiate (`0x0205`), SDP-disable (`0x0208`), battery-power (`0x0209`), remote-wake (`0x020A`), profile version (`0x020B`), supervision timeout (`0x020C`), normally-connectable (`0x020D`), and boot-device (`0x020E`) as applicable.
- The report descriptor is a static or application-supplied SDP data element; it is not inferred from the HIDP traffic.

### 9.14 Record composition and registration

`SdpConfig.server` accepts one `&'static [ServiceRecord]`. The `sdp_records!` macro composes records exported by several profile crates into a single static database:

```rust
static DATABASE: &[ServiceRecord] = sdp_records![
    a2dp::sdp::AUDIO_SINK_RECORD,
    hfp::sdp::HANDS_FREE_RECORD,
    avrcp::sdp::TARGET_RECORD,
    bip::sdp::COVER_ART_RECORD,
];
```

`ServiceRecord::new` and `Attribute::new` are `const` constructors for application records. The server validates the database when the stack is created: handles must be unique, attribute IDs strictly ascending, and `ServiceClassIDList` well formed. Profile crates allocate handles from the disjoint ranges documented in `bt-classic-core::sdp` (`A2DP_HANDLE_RANGE`, `HSP_HANDLE_RANGE`, `HFP_HANDLE_RANGE`, `AVRCP_HANDLE_RANGE`, `OBEX_HANDLE_RANGE`, `RFCOMM_HANDLE_RANGE`, and `HID_HANDLE_RANGE`).

Dynamic SDP registration remains a post-core extension (M11).

## 10. Profile designs

### 10.1 RFCOMM (implemented)

RFCOMM provides serial-port emulation over L2CAP PSM `0x0003`, based on TS 07.10.

Required behavior:

- L2CAP channel establishment to PSM `0x0003`; inbound and outbound roles.
- Multiplexer control channel DLCI 0 and data DLCIs 2–61.
- Frame coding: address, control, length (1- or 2-octet), optional credits, information, FCS.
- Link control commands: SABM, UA, DM, DISC, and unnumbered UIH data.
- MCC commands: Parameter Negotiation (PN), Remote Port Negotiation (RPN), Modem Status (MSC), Flow Control (FC), and Non-Supported Command (NSC).
- DLC state machine: disconnected, connecting, connected, disconnecting.
- Credit-based flow control when negotiated; bounded TX queue and credit accounting.
- Server channel allocation and SDP RFCOMM protocol descriptor support.
- Per-DLC RX/TX buffers and backpressure; no silent drops.
- Security: RFCOMM sessions can require authentication/encryption through the L2CAP PSM policy.
- Timers for SABM/UA/DISC responses and multiplexer startup.
- Robustness: malformed frames, unknown MCC commands, invalid DLCIs, FCS errors, and credit exhaustion are reported without panicking.

### 10.2 HSP (implemented)

HSP 1.2 has two roles: Headset (HS) and Audio Gateway (AG). It uses RFCOMM for AT commands and SCO for audio.

Headset:

- Connect to the AG's RFCOMM server channel found through SDP.
- Send `AT+CKPD=200` for button presses and `AT+VGS=` / `AT+VGM=` for volume.
- Handle `RING`, `+VGS=`, and `+VGM=`.
- Set up SCO audio when the AG indicates an active call; the application supplies 8 kHz PCM.

Audio Gateway:

- Listen on an RFCOMM server channel and accept SLC-less HSP connections.
- Send `RING` for incoming calls and `+VGS=` / `+VGM=` for volume.
- Respond to `AT+CKPD` and volume commands.
- Set up SCO audio for the active call.

HSP needs no codec negotiation and no indicators beyond volume/ring.

### 10.3 HFP (implemented)

The baseline is HFP 1.5 with CVSD; mSBC/wideband speech is implemented as the HFP 1.6 extension.

Hands-Free (HF) role:

- Connect to the AG, establish the Service Level Connection (SLC), and negotiate features.
- AT commands include `AT+BRSF`, `AT+CIND=?`, `AT+CIND?`, `AT+CMER`, `AT+CHLD=?`, `AT+CLIP`, `AT+CCWA`, `AT+NREC`, `AT+CMEE`, `AT+BIA`, `AT+VGS`, `AT+VGM`, `AT+CHUP`, `AT+ATA`, `AT+BDD`, `AT+BCC`, `AT+BAC`, and `AT+BCS`.
- Handle AG responses and unsolicited results: `+BRSF`, `+CIND`, `+CMER`, `+CHLD`, `+CLIP`, `+CCWA`, `+NREC`, `+VGS`, `+VGM`, `+BAC`, `+BCS`, `+BIA`, `+CIEV`, `RING`, `OK`, `ERROR`, and `+CME ERROR`.
- Maintain indicators: service, call, call setup, battery, signal, roam, and call held.
- Support call answer, hang up, dial, redial, hold, and multi-party operations.
- Negotiate CVSD or mSBC; set up SCO/eSCO and route PCM.
- Optional HF indicators (`AT+BIND`, `AT+BIEV`, `+BIND`) for later HFP versions.

Audio Gateway (AG) role:

- Listen on an RFCOMM server channel, accept the SLC, and respond to HF commands.
- Advertise features and indicators consistent with the application's telephony capabilities.
- Emit `RING`/`+CIEV` based on application call state.
- Negotiate codecs and set up SCO/eSCO.
- Handle volume and microphone gain commands.

Audio:

- CVSD is controller-side; configure the voice setting and SCO/eSCO parameters.
- mSBC is host-side: 16 kHz mono, 8 subbands, bitpool 26, 15 blocks, H2 framing, CRC, and packet-loss concealment.
- `bt-classic-sbc` implements the fixed mSBC configuration, the H2 packet layout, sequence-gap reporting, and simple concealment in its `msbc` module. HFP only has to negotiate the codec, route SCO/eSCO packets, and pace PCM.
- PCM rings are application-owned and bounded; report underrun/overrun.

Combined HFP/HSP Audio Gateway (implemented):

- HFP and HSP share the RFCOMM L2CAP PSM (`0x0003`) and demultiplex by server channel.
- `bt_classic_hfp::AudioGateway` owns one `RfcommSession`, registers one server channel per profile, and routes each inbound DLCI to the HFP or HSP engine. The two channels must differ, and the SDP records advertise them.
- The shared session is built with `auto_accept = false` so the gateway accepts inbound DLCs itself and reports `RfcommEvent::Incoming` with the server channel. SCO events go to the profile whose SLC opened first, because the core has one synchronous link per ACL connection.

### 10.4 AVCTP and AVRCP (implemented, including AVRCP 1.6 cover art)

AVCTP:

- L2CAP PSM `0x0017` for the control channel and `0x001B` for browsing.
- Frame header with transaction label, packet type (single/start/continue/end), and profile identifier (`0x110E` for AVRCP).
- Command/response bit and response matching.
- Fragmentation/reassembly with bounded buffers and transaction timeouts.
- One or more outstanding transactions per role, bounded by configuration.

AVRCP:

- AV/C frame codec: `ctype`, subunit type/ID, opcode, and operands.
- Unit Info and Subunit Info.
- Passthrough commands: play, pause, stop, next, previous, fast-forward, rewind, volume up/down.
- AVRCP PDUs:
  - Get Capabilities
  - List/Get/Set Player Application Setting attributes and values
  - Get Element Attributes
  - Get Play Status
  - Register Notification
  - Set Absolute Volume (AVRCP 1.4+)
  - Set Addressed Player
  - Browsing PDUs for AVRCP 1.4+: SetBrowsedPlayer, GetFolderItems, ChangePath, GetItemAttributes, GetTotalNumberOfItems, Search
- Roles:
  - Controller (CT): sends commands, receives responses and notifications.
  - Target (TG): receives commands, sends responses and notifications.
- Applications own the player state, metadata, play status, browsing database, and cover-art image store. The facade provides default target behavior for common cases.
- Security: require an authenticated/encrypted link before control/browsing/cover-art channels open.

Cover art (AVRCP 1.6):

- The TG advertises the `COVER_ART` feature and returns a `DefaultCoverArt` image handle in `GetElementAttributes`.
- The CT advertises `GET_IMAGE_PROPERTIES`, `GET_IMAGE`, and `GET_LINKED_THUMBNAIL` and uses BIP Image Pull to fetch images by handle.
- Cover art travels over a separate OBEX/GOEP session, not over AVCTP. The OBEX layer is implemented in `bt-classic-obex` and embedded in the AVRCP facades.
- The application provides/consumes image bytes in bounded chunks; the profile does not allocate image-sized buffers.

### 10.5 OBEX/GOEP and BIP Image Pull (implemented)

- OBEX session over L2CAP (preferred) or RFCOMM when the peer's SDP record selects it.
- Operations: CONNECT, DISCONNECT, GET, ABORT, and the subset of PUT/SETPATH needed for interoperability.
- Headers: Name, Type, Length, Body/EndOfBody, ConnectionId, SRM/SRMP, image handle (`0x30`), image descriptor (`0x71`), and target UUID.
- BIP Image Pull client: connect to the BIP/Imaging Responder service, request image properties (`x-bt/img-properties`), images (`x-bt/img-img`), and linked thumbnails (`x-bt/img-thm`).
- BIP Image Pull server: answer CONNECT/GET, expose image properties and image bytes, and stream large objects in bounded chunks.
- Cover Art OBEX target UUID: `7163DD54-4A7E-11E2-B47C-0050C2490048`.
- Single Response Mode is supported when negotiated; otherwise use normal GET continuation.
- Bounded state: header parser, object buffer, and per-connection queues all have compile-time limits. Large images are streamed, not buffered whole.
- Security: cover art requires an authenticated/encrypted link.

### 10.6 HID (implemented)

HIDP uses two L2CAP channels:

- Control channel PSM `0x0011` for HID_CONTROL transactions.
- Interrupt channel PSM `0x0013` for HID_DATA transactions and input reports.

Host role:

- Resolve the HID Device SDP record, read the report descriptor and device flags, then open the control and interrupt channels.
- Send GET_REPORT, SET_REPORT, GET_PROTOCOL, SET_PROTOCOL, GET_IDLE, and SET_IDLE requests as needed.
- Set boot protocol or report protocol; handle protocol-change responses and idle behavior.
- Receive input reports and surface them to the application; handle HANDSHAKE and HID_CONTROL responses.
- Support virtual-cable unplug, reconnect-initiate, normally-connectable, remote-wake, and supervision-timeout policy.

Device role:

- Advertise the HID SDP record with the report descriptor, subclass, country code, boot-device flag, and virtual-cable/reconnect flags.
- Accept control and interrupt channels and respond to GET/SET requests.
- Send input reports on the interrupt channel; apply output and feature reports supplied by the application.
- Support boot protocol and report protocol, including the standard boot keyboard/mouse report formats.

Protocol details:

- HIDP header: transaction type and parameter, with the report type, report ID, and data size where applicable.
- HANDSHAKE responses: success, not-ready, invalid report ID, unsupported request, invalid parameter, unknown, and fatal.
- HID_CONTROL operations: NOP, HARD_RESET, SOFT_RESET, SUSPEND, EXIT_SUSPEND, and VIRTUAL_CABLE_UNPLUG (the profile follows the HIDP 1.1 operation values used by BTstack).
- Report descriptor parsing is application-owned. Optionally provide a bounded descriptor walker for common usages, but never require a heap or an unbounded parser.
- Security: HID normally requires an authenticated/encrypted link; apply the configured PSM policy.
- Bound the number of HID devices a host can track and the report size per channel.

## 11. Testing and CI

### 11.1 Test layers

1. **Codec unit tests**
   - HCI commands/events, ACL and SCO headers, L2CAP signaling/ERTM, SDP elements/PDUs, AVDTP, RTP, SBC, RFCOMM frames, AT commands, AVCTP, AVRCP, OBEX headers/operations, BIP image pull, HIDP messages, and mSBC.
   - Malformed/truncated/oversized inputs must never panic.

2. **Independent golden-vector corpus**
   - `bt-classic-test-vectors` is test-only and embedded with `include_str!`.
   - Existing corpus: HCI commands/events, ACL, EIR, L2CAP signaling/ERTM, SDP elements/PDUs/server, AVDTP, SBC, mSBC, RTP, A2DP SDP, RFCOMM frames/MCC commands.
   - HIDP control/data/handshake messages and the boot keyboard/mouse descriptors are asserted as literal byte vectors in `bt-classic-hid`'s codec tests and the two-stack HID suite.
   - Planned corpus: SCO connection packets, HFP/HSP AT sequences, AVCTP frames, AVRCP AV/C and AVRCP PDUs, OBEX messages, and BIP image-pull exchanges.
   - Encode vectors must not be generated by our own encoder; round-trip tests are supplementary.

3. **State-machine unit tests**
   - L2CAP channel FSM, GAP discovery/connection/security, SDP server/client, AVDTP/A2DP, RFCOMM multiplexer/DLC/credit states.
   - Implemented: HFP SLC/indicators/codec negotiation, HSP call/audio states, AVCTP transaction matching, AVRCP CT/TG command/notification states, OBEX/BIP cover-art transfer states, and HID host/device transaction states.

4. **End-to-end simulation**
   - Fake HCI controller responds to init, ACL, SCO, and synchronous connection commands.
   - Two-stack simulated links cover L2CAP, SDP, A2DP, RFCOMM, HFP/HSP, AVRCP, OBEX/BIP, and HID.
   - Scenario tests include inquiry/connect/disconnect, RFCOMM channel setup and data, HSP ring/audio, HFP SLC/call/audio, AVRCP passthrough/volume/notifications, AVRCP 1.6 cover-art image transfer, and HID keyboard/mouse boot/report traffic.

5. **Property and fuzz tests**
   - Proptest under `std`: arbitrary bytes into every parser.
   - `cargo fuzz` targets for HCI, ACL/SCO, L2CAP, SDP, AVDTP, SBC, RTP, RFCOMM, AT, AVCTP, AVRCP, OBEX/BIP, HIDP, and mSBC.

6. **No-`std` build checks**
   - Core, profiles, and codec crates on `thumbv7em-none-eabihf` and/or `riscv32imac-unknown-none-elf`.

7. **Size checks**
   - Report `size_of::<DefaultStack>()` and profile facade sizes.

8. **Live interoperability**
   - Existing: Bumble and BTstack A2DP, plus Zephyr A2DP streaming, lifecycle,
     reverse-direction, multi-endpoint, injected-media, RTP-header, and
     signaling coverage. The rootless Zephyr peer runs the BR/EDR host on
     `native_sim/native/64` and connects through `BT_USERCHAN` over a Unix HCI
     endpoint. Zephyr's AVDTP server requires `BT_SECURITY_L2`, so its A2DP
     scenarios authenticate and encrypt the link first. Zephyr's SDP client uses
     a 64-byte receive MTU, so the SDP server fragments Service Search Attribute
     responses with continuation state. RFCOMM and HFP interop cover both roles
     against Bumble, BTstack, and Zephyr; HSP interop covers both roles against
     BTstack and exchanges PCM over the raw SCO HCI path. AVRCP control covers
     Bumble and BTstack, BTstack browsing covers both roles over ERTM, and AVRCP
     1.6 cover art is covered against Zephyr's BIP responder and
     BTstack's/Zephyr's cover-art clients. See
     `testing/bt-classic-interop-tests/README.md`.
   - HID is covered live in both roles against BTstack, the only pinned peer
     with a native HID implementation. Bumble and Zephyr do not run HID tests.
     Bumble has no BIP/OBEX implementation, so it does not run cover-art tests.
   - Add SCO data support to the H4 shim (`0x03` indicator) and the interop harness.
   - Assertions are semantic, not byte-identical across stacks.

### 11.2 CI matrix

Current CI:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features`
- `cargo build -p bt-classic-core --target riscv32imac-unknown-none-elf --no-default-features`

Planned additions:

- Golden-vector and profile tests as crates land.
- Cross-builds for profile crates on a `thumbv*` target.
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`.
- Optional fuzz smoke job.
- Pinned interoperability job for Bumble/BTstack, including new profile scenarios.
- Optional rootless Zephyr `native_sim/native/64` job with a cached west workspace, venv, and build directory; it needs no `/dev/vhci` or privileged runner.
- Optional BlueZ peer job for A2DP; this one requires `/dev/vhci` and `CAP_NET_ADMIN`.

## 12. Milestones

Each milestone should be a reviewable PR (or a small series) with tests and docs. Completed milestones are removed from this section once landed; `AGENTS.md` keeps the feature-to-file map.

### M4 — HSP 1.2

**Status:** Library and simulated tests implemented. Live HSP interop is implemented.

- Add the `bt-classic-hfp` crate with an `hsp` module.
- Implement Headset and Audio Gateway roles, minimal AT command handling (`AT+CKPD`, `AT+VGS`, `AT+VGM`, `RING`), and volume control.
- Integrate RFCOMM and SCO: audio setup/teardown, PCM rings, and underrun/overrun reporting.
- Add HSP SDP records with the RFCOMM server channel and volume-control attribute.
- Tests: simulated HS↔AG ring/answer/audio flows, volume changes, disconnect, and security gating.
- Interop: HSP peer for all possible interops (deferred to M8).

**Done when:** a simulated headset and audio gateway can establish RFCOMM, exchange HSP AT commands, set up SCO audio in both directions, and tear down cleanly; the same flows interoperate with one or several independent peers.

### M5 — HFP

**Status:** Library and simulated tests implemented. Live HFP interop is implemented.

- Implement the HF and AG roles and the SLC state machine.
- Implement the shared AT parser/emitter with bounded buffers.
- Implement feature/indicator negotiation, call control, volume, and codec negotiation.
- Implement CVSD audio first; add mSBC/wideband speech as a second step.
- Wire the existing `bt-classic-sbc::msbc` encoder/decoder (H2 framing, CRC, sequence tracking, and concealment) into codec negotiation and SCO routing.
- Add HFP SDP records with RFCOMM channel, profile version, supported features, and wideband-speech bits when applicable.
- Tests: SLC establishment, indicators, call lifecycle, codec negotiation, SCO/eSCO audio, mSBC encode/decode, disconnect, and security gating.
- Interop: HFP HF/AG peer for all possible interops.

**Done when:** a simulated HF and AG establish an SLC, negotiate indicators and CVSD, place/answer/hang up a call with SCO audio, and optionally negotiate mSBC; the same flows interoperate with a or serveral independent peer(s).

### M6 — AVCTP and AVRCP 1.6

**Status:** Implemented. Simulated CT/TG tests cover both roles, live Bumble/BTstack interop covers the control channel, BTstack covers browsing over ERTM, and Zephyr covers AVRCP 1.6 cover art over BIP Image Pull in both roles.

#### M6.1 — AVCTP and AVRCP control/browsing through 1.5

**Status:** Implemented for simulated controllers and targets, with live Bumble and BTstack interoperability.

- Add the `bt-classic-avrcp` crate.
- Implement AVCTP over L2CAP PSM `0x0017`, including transaction labels, packet types, fragmentation, response matching, and timeouts.
- Implement optional AVCTP browsing over PSM `0x001B`.
- Implement the AV/C frame codec for CT and TG roles.
- Implement passthrough, unit/subunit info, capabilities, player application settings, metadata, play status, notifications, absolute volume (1.4+), and browsing PDUs (1.4+).
- Add AVRCP CT/TG SDP records through version 1.5, including the browsing channel in the additional protocol descriptor list.
- Target AVRCP 1.0, 1.3, 1.4, and 1.5 for the control and browsing channel behavior.
- Tests: AVCTP golden frames, transaction matching, fragmentation, AV/C/AVRCP PDU golden vectors, CT→TG control and notifications, browsing, absolute volume, malformed messages, and disconnect.
- Interop: AVRCP CT/TG peer for all possible interops.

**Done when:** a simulated controller and target exchange AVRCP 1.4/1.5 commands, notifications, absolute volume, and browsing messages, and the same flows interoperate with a or serveral independent peer(s).

#### M6.2 — AVRCP 1.6 cover art (OBEX/BIP)

**Status:** Implemented. Depends on M6.1.

- Add the `bt-classic-obex` crate with OBEX/GOEP sessions and BIP Image Pull client/server. **Implemented.**
- Implement OBEX CONNECT/DISCONNECT/GET/ABORT plus the headers and SRM/SRMP behavior needed by BIP Image Pull. PUT and SETPATH are also available for the generic session. **Implemented.**
- Discover the peer's BIP/Imaging Responder service through SDP, including the OBEX-over-L2CAP PSM. RFCOMM fallback is optional and follows M3. **Implemented for OBEX-over-L2CAP; direct connect to a known PSM is also supported.**
- Add the AVRCP 1.6 SDP profile version and feature bits: TG `COVER_ART`; CT `GET_IMAGE_PROPERTIES`, `GET_IMAGE`, and `GET_LINKED_THUMBNAIL`. **Implemented.**
- Return/expose the `DefaultCoverArt` image handle through `GetElementAttributes`. **Implemented.**
- Implement BIP Image Pull for image properties, images, and linked thumbnails, with bounded chunked transfers and application-supplied/consumed image data. **Implemented.**
- Wire cover-art actions/events through the AVRCP facade without putting image bytes in AVCTP messages. **Implemented.**
- Tests: OBEX header/operation codecs, BIP image-property/image/thumbnail exchanges, large-image chunking, malformed headers, SRM/no-SRM paths, direct-PSM connect, security gating, and disconnect. **Implemented in `bt-classic-obex` unit tests, `testing/bt-classic-tests/tests/stack_obex.rs`, and the cover-art cases in `testing/bt-classic-tests/tests/stack_avrcp.rs`.**
- Interop: cover-art client against our target; our controller against a peer with cover-art support. Document any peer that implements only the AVCTP side. **Implemented for our controller against Zephyr's BIP Image Pull responder, and for our target against BTstack's and Zephyr's cover-art clients. BTstack has no BIP Image Pull responder; Bumble has no BIP/OBEX implementation.**

**Done when:** a simulated AVRCP 1.6 controller fetches cover art from our target and our controller fetches cover art from a BIP Image Pull server; image handles, properties, chunked bodies, and teardown are covered by tests, and at least one independent peer path is exercised. **Done.**

### M7 — HID profile (HIDP host/device)

**Status:** Implemented. Depends only on L2CAP and SDP.

- Add the `bt-classic-hid` crate. **Implemented.**
- Implement HIDP over L2CAP control PSM `0x0011` and interrupt PSM `0x0013`. **Implemented.**
- Implement HID_CONTROL and HID_DATA transactions, HANDSHAKE responses, GET/SET report, GET/SET protocol, and GET/SET idle. **Implemented.**
- Implement boot protocol and report protocol for host and device roles. **Implemented.**
- Add HID SDP records with the report descriptor, subclass, country code, boot-device, virtual-cable, reconnect-initiate, remote-wake, and normally-connectable attributes. **Implemented with `hid_device_record!` plus boot keyboard and mouse records.**
- Model input, output, and feature reports with bounded report buffers. **Implemented.**
- Implement virtual-cable unplug, reconnect-initiate, and host-side multi-device tracking within configured bounds. **Implemented.**
- Provide an optional bounded report-descriptor walker for common usages; keep the profile usable without a full HID parser. **Implemented in `bt-classic-hid::descriptor`.**
- Tests: HIDP golden messages, HID SDP records, boot keyboard/mouse reports, report-protocol input/output/feature reports, GET/SET report and protocol, idle handling, handshake paths, virtual-cable unplug, reconnect, malformed messages, and disconnect. **Implemented in the crate's codec tests and `testing/bt-classic-tests/tests/stack_hid.rs`.**
- Interop: HID host/device where practical for all possible interops. **Implemented in both directions against BTstack's HID Device and HID Host.**

**Done when:** a simulated HID host and device exchange boot and report-protocol traffic over control/interrupt L2CAP channels, output/feature reports and handshakes are handled, and at least one independent peer path is exercised. **Done.**

### M8 — Interoperability and conformance completion

**Status:** Planned.

- Complete the remaining A2DP interoperability work: pinned CI job, hermetic transcript replay, optional BlueZ peer, and AVDTP/SBC/RTP fuzzing.
- Extend the rootless Zephyr peer (`native_sim/native/64` plus `BT_USERCHAN` over a Unix HCI endpoint) from A2DP stream/lifecycle coverage to the reverse SDP path, source lifecycle, encryption variants, and RFCOMM/HFP/AVRCP/HID/OBEX as those land. RFCOMM, HFP, and AVRCP are now covered. The design and remaining phases are in `testing/bt-classic-interop-tests/interop/ZEPHYR.md`.
- Add AVRCP interop scenarios to the BTstack, Bumble, and Zephyr harnesses. RFCOMM and HFP scenarios are now covered against every peer; HSP is covered against BTstack.
- Add AVRCP 1.6 cover-art interop: use BTstack's cover-art client against our target and Zephyr's BIP Image Pull responder for our controller.
- Add SCO data support to the live HCI harness.
- Add golden vectors for all new protocols and cross-check against independent dissectors where applicable.
- Document known peer quirks and configuration knobs.

**Done when:** the supported profiles pass live interoperability in both directions with at least one independent peer, the hermetic suite covers the same protocol paths, and the rootless Zephyr peer covers A2DP in both directions.

### M9 — Hardening and release readiness

**Status:** Planned.

- Fuzz/property tests for every parser: HCI, ACL/SCO, L2CAP, SDP, AVDTP, SBC/mSBC, RTP, RFCOMM, AT, AVCTP, AVRCP, OBEX, and BIP.
- `no_std` cross-build CI for all library crates.
- Memory budget documentation and size tests.
- Rustdoc examples, architecture notes, and usage examples for A2DP, HFP/HSP, and AVRCP 1.6 cover art.
- Address clippy/docs warnings.
- Optional benchmarks for RFCOMM throughput, SBC/mSBC, and SCO pacing.

**Done when:** no panics on fuzzed inputs, `no_std` CI is green for all library crates, and memory/feature matrices are documented.

### M10 — `bt-classic-embassy` adapter

**Status:** Implemented.

- Async runner task with `select` between HCI input (events, ACL, SCO), stack deadlines, and profile/media pacing. **Implemented in `bt-classic-embassy::Runner`.**
- Raw `Transport` adapter path. **Implemented: `ControllerToHostPacket` ingress and `PacketToController` egress for commands, ACL, and synchronous data.**
- Examples: inquiry + SDP query + A2DP streaming; HFP/HSP audio session. **Implemented in the separate `examples-embassy` crate against the `bt-hci-linux` transport. The A2DP example authenticates and encrypts the ACL link, answers SSP/legacy pairing prompts, opens the AVRCP control channel, and only then starts A2DP SDP/AVDTP. The examples use the profile crates' event/action adapters and do not depend on the test harness.**
- Tests: adapter loop with a fake transport; profile examples over the simulated link. **Implemented: async and blocking fake `Transport`s, stack initialization, an A2DP SDP test through the runner, and busy-write backpressure.**

**Done when:** the core and profile crates can be driven unchanged by both an embassy async adapter and a blocking/simulated adapter. **Done: the adapter crate contains no profile logic; it forwards events and applies only the application-provided actions.**

### M11 — Post-core extensions and remaining classic profiles

**Status:** Planned.

- Dynamic SDP record registration.
- Fixed-channel registration for ATT/SMP.
- A2DP multi-stream/bidirectional audio and runtime role changes.
- Remaining classic profiles: SPP, PAN/BNEP, OPP, FTP, PBAP, MAP, SYNC, DUN, SAP, and Device ID/PnP.
- Optional A2DP codecs beyond SBC (AAC, aptX, LDAC).
- Optional `alloc` feature or shared buffer pool.
- AVRCP versions above 1.6, if a future specification requires them.

## 13. Adapter plan for `bt-hci` / embassy

The core must not depend on `bt-hci`. `bt-classic-embassy` translates at the packet boundary.

### `bt_hci::transport::Transport` path (implemented)

- Ingress reads `ControllerToHostPacket`:
  - `Event(EventPacket { kind, data })` → `stack.handle_hci_event(now, kind.0, data)`.
  - `Acl(AclPacket)` → `stack.handle_acl_data(now, handle, boundary_flag, data)`. The adapter reads the raw header and rejects reserved handles (`0xF00`–`0xFFF`) before calling `bt-hci`'s asserting accessor.
  - `Sync(SyncPacket)` → `stack.handle_sco_data(now, handle, packet_status, data)`. `SyncPacket` has no raw header accessor, so the adapter serializes the header into a small scratch buffer to recover the handle and status bits without triggering `bt-hci`'s handle assertion.
  - Isochronous packets are ignored because the BR/EDR core does not consume them.
- Egress types implement `bt_hci_transport::PacketToController`:
  - `RawCommand<'_>` wraps the bytes from `Command::encode`.
  - `RawAcl<'_>` writes the handle/boundary header and payload; the host-side `PbFlag::Complete` is encoded as `FirstFlushable`, matching the core's ACL header encoder.
  - `RawSync<'_>` writes the synchronous handle/status header and payload.
- Transports that need the H4 packet indicator (for example `bt-hci-serial`) add it themselves; the adapter writes packet bodies only.
- This path preserves all HCI packets, including `Command Complete`/`Command Status`, so the stack owns command correlation and flow control.
- The `bt_hci::Controller` path is intentionally not implemented: `Controller::read()` consumes command completions internally and would require synthesizing them for the sans-IO stack.

### Async runner shape

`Runner<S, T, A, B>` owns the stack, transport, application hooks, and fixed buffers. Each pass drains events, applies profile actions from `Application::service`, writes every pending command/ACL/SCO packet, then selects between controller input and the earliest core/profile deadline.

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
- `poll_acl`/`poll_sco` borrow the runner buffers; each packet is written before the next poll.
- `Application` supplies event handling, optional profile deadlines/timeouts/actions, a core-error hook, and a `finished` predicate.
- `Buffers` is const-generic; `DefaultBuffers` matches `DefaultStack` (1028-byte receive, 259-byte command, 1024-byte ACL, 64-byte SCO).

### Blocking adapter shape

`blocking::BlockingRunner` exposes a non-blocking `step(now)` loop over `bt_hci::transport::blocking::Transport`. A write that reports `TryError::Busy` keeps the encoded command or ACL/SCO bytes pending in the runner, and the runner does not poll a second outbound packet until that one is delivered.

### Media and audio pacing

- A2DP media and HFP/HSP audio both use profile timers and bounded rings.
- The adapter drains media through `poll_acl` and voice through `poll_sco`; no special transport support is required beyond SCO framing.
- The profile’s `next_deadline` covers media/RTP/AVDTP pacing and HFP/HSP audio timers.
- PCM capture/playback is application-owned. The core and profiles never touch audio hardware.
- Backpressure: keep PCM rings bounded and report underrun/overrun rather than blocking the executor.

## 14. Risks and open decisions

1. **SCO/eSCO controller variability.** Voice setting, eSCO support, packet types, and transparent-mode behavior vary. Mitigation: feature checks from local/remote features, conservative defaults, configurable `ScoParams`, and live interop.
2. **HFP scope.** HFP is much larger than HSP. The plan targets HFP 1.5 CVSD first, then mSBC/wideband. Confirm whether HFP 1.6/1.7 features (HF indicators, link-loss handling, etc.) are required.
4. **RFCOMM interoperability.** Credit-based flow control, PN/RPN defaults, and multiplexer startup ordering vary across stacks. Mitigation: conservative defaults, explicit credit accounting, and BTstack interop.
5. **AVRCP version/features.** The target is AVRCP 1.6. Browsing and absolute volume are 1.4+ features; cover art is 1.6 and uses BIP/OBEX rather than AVCTP. Do not advertise cover art unless the OBEX/BIP path is implemented and the image store is available.
6. **OBEX/BIP complexity.** Cover art adds an OBEX session layer, BIP Image Pull semantics, image handles, SRM, chunked transfers, and a second L2CAP connection. Mitigation: keep the OBEX/BIP layer independent, bound every buffer, stream images in chunks, and test SRM and non-SRM paths.
7. **Cover-art memory.** Image data can be much larger than audio/control PDUs. Mitigation: never buffer a whole image; expose bounded chunks and let the application own the image store.
8. **HID report descriptors.** A full HID parser can be large and stateful. Mitigation: treat descriptors as application data, provide an optional bounded walker, and keep the transport usable without one.
9. **HID interoperability.** Boot protocol, report IDs, virtual cable, reconnect, output reports, and remote wake vary across devices. Mitigation: implement boot and report modes, expose SDP flags, and test against a real host/device where possible.
10. **SDP record composition.** The static single-slice database makes multi-profile devices awkward. Mitigation: the `sdp_records!` composition macro and per-profile handle ranges; dynamic registration remains available in M11.
11. **Local EIR advertisement.** Controllers may reject `Write Extended Inquiry Response`. Mitigation: initialization treats the stage as optional and SDP remains authoritative.
12. **Buffer strategy.** Per-channel and per-DLC buffers are memory-heavy. Mitigation: const-generic capacities, shared pools/`alloc` later, and documented memory profiles.
13. **HCI command concurrency.** One command in flight may slow SCO/call setup. Revisit if profiling shows a problem.
14. **Event payload lifetime.** The borrow model requires prompt event draining. Validate with examples; consider a caller-provided event buffer if awkward.
15. **Role and link policy.** HFP/HSP may benefit from role switching and sniff mode, but these are out of scope initially. Observe role changes and leave policy to the application.
16. **Audio pacing in sans-IO.** The application owns the clock and PCM. Expose `next_deadline`, document buffer sizing, and report underrun/overrun.
17. **Profile memory.** PCM rings, codec state, OBEX/BIP buffers, and HID report buffers dominate small-MCU budgets. Keep them const-generic and document tradeoffs.

## 15. Suggested first implementation steps

Baseline (complete):

- [x] Workspace, core HCI/L2CAP/GAP/SDP, A2DP/AVDTP/SBC/RTP, mSBC codec and H2 framing, golden vectors, and A2DP interop.

Next:

- [x] 1. M1: Add SCO/eSCO HCI commands/events, data path, credits, voice setting, and fake-controller support.
- [x] 2. M2: Add profile UUIDs, SDP record composition, EIR advertisement, and test-vector plumbing.
- [x] 3. M3: Implement RFCOMM frame/multiplexer/DLC/credit handling with golden vectors.
- [x] 4. M4: Implement HSP Headset/Audio Gateway on RFCOMM + SCO.
- [x] 5. M5: Implement HFP HF/AG with CVSD, then mSBC/wideband.
- [x] 6. M6: Implement AVCTP and AVRCP 1.6, including cover art. M6.1 (control/browsing through 1.5) and M6.2 (AVRCP 1.6 cover art over OBEX/BIP) are implemented with simulated and live interop.
- [ ] 7. M7: Implement HIDP host/device, boot/report protocols, and HID SDP records.
- [ ] 8. M8: Complete the remaining A2DP interop work (pinned CI, transcript replay, BlueZ peer, fuzzing), extend the Zephyr peer, and add RFCOMM/HSP/HFP/AVRCP/HID interop.
- [ ] 9. M9: Harden, fuzz, cross-build, document memory/size.
- [x] 10. M10: Build the embassy adapter and examples.
- [ ] 11. M11: Post-core extensions and remaining classic profiles (SPP, PAN/BNEP, OBEX profiles, DUN, SAP, Device ID).

Recommended dependency order: M3 → M4 → M5, with M6 and M7 in parallel with the RFCOMM track, and M8–M11 once the profile stack is functional.
