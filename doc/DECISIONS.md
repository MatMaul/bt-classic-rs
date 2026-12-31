# Decisions

Lightweight architecture decision records (ADRs). Each entry explains why a
non-obvious constraint exists, so a future change does not remove it by
accident. The design overview is in [Architecture](ARCHITECTURE.md); protocol
behavior is in the layer and profile documents.

Each entry is **Accepted** unless noted otherwise. To change a decision, update
this document, the affected design document, and the tests in the same change.

## D1 — Sans-IO, caller-driven core

**Context:** The stack targets `no_std` embedded systems and must be
deterministic and testable without a real controller.

**Decision:** The core and profiles never perform I/O, never block, never read a
clock, and never call into application code. The caller supplies `Instant`,
delivers HCI input, and drains output. Actions returned by `poll_*` are delivered
before polling again.

**Consequences:** There is no transport or executor dependency in the protocol
crates. Adapters live in `bt-classic-embassy`. The application owns the
transport, clock, link keys, PCM, and policy. Do not add a hidden clock read, a
blocking helper, or an async API to a protocol crate.

**Alternatives rejected:** an internal async runtime, a transport trait in the
core, or callbacks into application code would couple the stack to an executor
or transport and make deterministic tests harder.

## D2 — Bounded storage; `alloc` changes location, not limits

**Context:** Every queue, table, buffer, and parser must have a compile-time
bound, and the default build must not allocate.

**Decision:** Use `heapless` collections and const-generic capacities with
fallible APIs. The `alloc` feature swaps the storage behind the
`bt_core::collections` wrapper types for heap-backed containers, but keeps the
same API surface, capacity `N`, error values, and overflow behavior.

**Consequences:** `size_of` is a worst-case budget in the default build. Capacity
exhaustion is observable (`NoResources`, `WouldBlock`, or a dropped event), and
wire parsers rely on push failure to reject oversized input. Do not make a bound
growth-dependent without auditing those parsers.

**Alternatives rejected:** always allocating, or switching to unbounded `Vec`,
would remove the embedded footprint guarantee.

## D3 — One `Host` per controller; application owns policy

**Context:** A host stack can either be an OS-like daemon or a library that the
application composes.

**Decision:** One `Host` instance represents one BR/EDR controller. The
application owns the HCI transport, time source, link-key persistence, PCM
capture/playback, role and power policy, and profile choice.

**Consequences:** The stack does not persist link keys, drive audio hardware, or
implement sniff/park/role-switch policy. Those are application responsibilities.

**Alternatives rejected:** an OS-like host daemon with persistence and policy
would be much larger and would not fit the embedded, `no_std` target.

## D4 — Serialize HCI commands and L2CAP signaling

**Context:** Controller command credits and deterministic correlation are easier
to reason about with one outstanding transaction.

**Decision:** Keep at most one HCI command in flight. Keep at most one
outstanding outbound L2CAP signaling request per connection. Keep one SDU
buffered per channel and direction.

**Consequences:** Call setup can be slower than a pipelined implementation. The
command queue and per-channel buffers are bounded. Do not assume concurrent
command completion. Revisit only with profiling and a design update.

**Alternatives rejected:** pipelining HCI commands or multiple outstanding
signaling requests adds correlation, timeout, and backpressure complexity
without a demonstrated need.

## D5 — Static service registry with composition

**Context:** SDP records are needed by every profile, profiles live in separate
crates, and the default build cannot allocate a dynamic database. A record and
the bearer a profile registers must describe the same endpoint.

**Decision:** `SdpConfig.services` is one `ServiceSet`. A `Service` wraps a
`ServiceRecord` and derives the L2CAP PSMs and RFCOMM channels from that record;
the same set drives the SDP database and the composed stack's bearer
validation. The `sdp_services!` macro composes profile `*_SERVICE` values, and
`sdp_services_from_records!` wraps records. Each profile uses a disjoint
record-handle range. Dynamic registration remains a post-core extension.

**Consequences:** Records are selected at build time. A multi-profile device
composes services statically. The registry is validated at startup (unique
handles, ascending attribute IDs, well-formed `ServiceClassIDList`). When the
composed stack receives a non-empty registry, it rejects a configuration whose
RFCOMM channels or PSMs are not advertised by a service. Do not allocate the
server registry in a library crate.

**Alternatives rejected:** a dynamic registration API is deferred to M11 because
it needs allocation and would complicate the static, bounded server. A bare
`&'static [ServiceRecord]` registry was rejected because it does not expose the
bearer endpoints and cannot be checked against the stack configuration.

## D6 — Shared `L2capAction` and `PendingActions`

**Context:** Every profile needs SDP and L2CAP operations, actions borrow
profile buffers, and operations can return `WouldBlock`.

**Decision:** The core owns `L2capAction` and its `apply` helper. Profiles with
extra operations (HFP/HSP SCO) wrap it in their own action enum. The core also
owns the bounded `PendingActions` bundle (`PendingL2cap`, `PendingSco`, and
`PendingSdp`) for operations that returned `WouldBlock`.

An apply loop polls a facade only while `PendingActions::can_defer` allows it
for the owner, which means that the send queue has a free slot and holds no SDU
of that owner. Until then, every further action of the owner stays in its
facade. Waiting audio does not count.

**Consequences:** There is one way to apply SDP/L2CAP actions to a `DefaultHost`.
Every service pass must call `retry` or a deferred operation is dropped. Do not
duplicate the action enum or the retry logic in a profile.

One owner uses at most one of the send slots (two, or four with `alloc`), so its
frames stay in order and a busy facade leaves room for the others. The price is
that a deferred SDU holds back everything that its owner wants to do on any
channel, including accept, reject, connect, and disconnect. Facades that share
`OwnerId::UNOWNED` wait for each other.

A facade with several channels avoids this wait if it hands out one SDU per
channel and the next one after `L2capTxReady`. AVDTP signaling and AVRCP do so.
HID and the OBEX servers over L2CAP do not. In basic mode this makes no
difference, because all channels wait for the same ACL buffers. In ERTM mode, a
channel whose peer is not ready also holds back the other channels and the
disconnect of its facade. An application that cannot wait ends the ACL link.

**Alternatives rejected:** a per-profile action type would duplicate the apply
logic and drift between profiles. An apply loop that polls without asking loses
an SDU when the send queue is full, because `poll_action` hands an action over
for good.

## D7 — Core independent of `bt-hci`; adapter at the packet boundary

**Context:** HCI transports vary (UART, USB, Linux user channel), and
`bt_hci::Controller` consumes command completions internally.

**Decision:** The core exposes a packet-shaped boundary (event code + params,
ACL handle + PB flag + data, SCO handle + status + data, typed commands). The
`bt-classic-embassy` adapter maps those to `bt-hci`'s `Transport` path. The
`Controller` path is intentionally not implemented. Transports add the H4
packet indicator; the adapter writes packet bodies only.

**Consequences:** The stack owns command correlation and flow control. The
adapter masks and preserves reserved handles via `ConnHandle::from_bits` and
reconstructs the synchronous header. Do not make the core depend on `bt-hci`
or move H4 framing into the adapter.

**Alternatives rejected:** depending on `bt-hci` in the core would couple the
protocol crates to a transport crate and its MSRV.

## D8 — Basic L2CAP by default; ERTM follows the peer

**Context:** SDP, RFCOMM, and AVCTP interoperate with basic-mode-only peers, while
A2DP media and some browsing channels benefit from ERTM.

**Decision:** Signaling, SDP, RFCOMM, and AVCTP use basic mode by default.
`L2capChannelParams::accept_modes` and `PsmPolicy::accept_modes` default to both
modes, so a channel follows a peer's ERTM request and falls back to basic when
the peer rejects ERTM. ERTM is opt-in for callers that need it.

**Consequences:** The mode-switch precedence rules exist to prevent crossed
requests from settling on different modes. Do not force ERTM on every channel,
and do not let a responder downgrade while the initiator can still upgrade.

**Alternatives rejected:** ERTM everywhere breaks basic-only peers and adds
retransmission complexity to channels that do not need it.

## D9 — Synchronous audio in the core; one SCO/eSCO link per ACL

**Context:** SCO/eSCO is a controller transport feature used by HSP and HFP, not
a profile-specific protocol.

**Decision:** The core owns SCO/eSCO setup, accept/reject, data, packet credits,
voice settings, and the bounded link table. Profiles own codec negotiation, PCM
rings over caller-provided storage, and pacing. Each ACL link has at most one
synchronous link.

**Consequences:** HFP and HSP share the one synchronous link, so SCO events are
routed to the first profile whose SLC opened. Opening a second SCO link returns
`WouldBlock`. Profiles must pace audio from `next_deadline`. Do not add a second
SCO link per ACL without revisiting routing.

**Alternatives rejected:** multiple simultaneous SCO links per ACL is out of
scope for the current targets.

## D10 — mSBC lives in `bt-classic-sbc`; HFP owns negotiation and routing

**Context:** mSBC shares the SBC codec core with A2DP, but its framing and
concealment are HFP-specific.

**Decision:** `bt-classic-sbc` implements the SBC codec, the fixed mSBC
configuration, H2 framing, sequence tracking, and packet-loss concealment. HFP
negotiates the codec, routes SCO/eSCO packets, and paces PCM.

**Consequences:** A2DP and HFP share one codec implementation. Do not duplicate
mSBC state or framing in `bt-classic-hfp`.

**Alternatives rejected:** implementing mSBC in the HFP crate would duplicate
the codec and drift from the A2DP SBC implementation.

## D11 — Prefer enhanced eSCO, keep the legacy fallback

**Context:** Controllers vary in enhanced synchronous-command support,
transparent coding, and packet types.

**Decision:** Use `Enhanced Setup Synchronous Connection` when the controller
advertises it, with the transparent eSCO parameters and the T2 packet mask for
mSBC. If the controller rejects the parameters with `Invalid HCI Command
Parameters`, retry once with the legacy transparent setup. The legacy command
needs `VoiceSetting::TRANSPARENT` (`0x0063`: transparent air coding with
linear 16-bit input).

**Consequences:** The fallback is deliberate: a `ScoLinkType::Sco` plus an eSCO
mask still lets the controller report an eSCO link. Do not remove the fallback,
and keep input coding (bits 8–9) at 0: `0x0303` sets the reserved value 3, and
`0x0003` switches to 8-bit input. Both transport unit sizes are `0` because the
data path is HCI, as Vol 4 Part E §7.1.45 requires.

**Alternatives rejected:** always using the legacy command loses 2M/transparent
support; always using the enhanced command fails on controllers that reject the
parameters.

## D12 — HFP and HSP are separate crates; the stack composes them

**Context:** HSP and HFP both use RFCOMM, SCO, and AT command framing. A device
that implements both must share one RFCOMM multiplexer per ACL link. The
protocol engines are independent. The one genuinely shared helper, the bounded
byte queue, now lives in `bt_core::collections`; each profile crate
keeps a private error enum and RFCOMM session alias.

**Decision:** Ship `bt-classic-hfp` and `bt-classic-hsp` as separate crates.
Each exposes a session-less core (`HfpCore`/`HspCore`) plus standalone facades
that own their own multiplexer. `bt-classic-stack` owns the one shared
`RfcommSession` and composes the cores when an application enables both
features.

**Consequences:** The two server channels must differ and the SDP records must
advertise them. Do not create two owned RFCOMM facades for one link; each owns a
multiplexer and both would accept the same L2CAP channel. The stack is the only
place that composes profiles over one session; it routes RFCOMM events by slot
and arbitrates the single SCO link between HFP and HSP.

**Alternatives rejected:** keeping a combined gateway core inside the profile
crate duplicated the stack's DLCI/server-channel routing and made profile
selection a feature matrix. Adding a third helper crate for the error enum and
session alias was not worth the extra dependency; each profile crate keeps its
private copy, while the reusable byte queue lives in the core.

## D13 — AVRCP 1.6 cover art over BIP/OBEX, not AVCTP

**Context:** AVRCP 1.6 defines cover art in terms of BIP Image Pull, not an AVCTP
PDU.

**Decision:** Run cover art as BIP Image Pull over an OBEX/GOEP L2CAP channel
discovered through SDP. A separate `AvrcpCoverArt` facade owns the
`bt-classic-obex` client/server and streams image bytes in bounded chunks; the
core `AvrcpController`/`AvrcpTarget` carry no cover-art state or buffers. Image
bytes never enter AVCTP messages.

**Consequences:** Applications forward every core event to the AVRCP facade and,
when used, to `AvrcpCoverArt`, and apply actions from both. AVRCP and BIP share
the core's single per-link SDP client, so their discoveries must not start
simultaneously. Do not advertise the cover-art PSM unless the BIP path and
image store are available. Because cover art is optional at the type level, an
application that never instantiates `AvrcpCoverArt` pays no storage for it.

**Alternatives rejected:** tunneling images through AVCTP is not the specified
transport and would break peer interoperability.

## D14 — Controller-assisted security; application owns keys

**Context:** BR/EDR pairing cryptography is controller-assisted, and persistent
link-key storage is application policy.

**Decision:** The host drives authentication, encryption, SSP/legacy pairing
prompts, and security state through HCI. It does not compute keys. The
application owns persistence and supplies/records link keys. `SecurityManager`
is the bounded application-facing state machine. Secret material is redacted in
`Debug`/`defmt` and logs.

**Consequences:** There is no link-key database in the stack. A new
secret-carrying command or event needs a redaction predicate. Do not add host
cryptography or persistence to the library crates.

**Alternatives rejected:** host-side pairing computations and key storage are
out of scope and would pull in cryptographic dependencies and policy.

## D15 — Logging is compile-time gated; one HCI byte dump

**Context:** Logging must cost nothing when disabled and must not leak secrets.

**Decision:** Without `log` or `defmt` the level macros type-check their
arguments behind a statically false branch that release builds eliminate;
`record` and `emit` are compiled only with a backend. Packet bytes are dumped
once, at the HCI boundary. Higher layers log decisions, negotiations,
deferrals, rejections, and lifecycle transitions. Secret-carrying HCI commands
and events log `<redacted>`.

**Consequences:** Call sites stay unconditional and variables used only in log
arguments do not trigger unused warnings. Log argument expressions must be
side-effect-free because a backend build evaluates them. Adding another hex dump
of the same packet at a higher layer is redundant. A new secret-carrying command
or event needs matching entries in `hci::event::carries_secret` or
`Command::carries_secret`.

**Alternatives rejected:** runtime-selected logging would add code size and a
global configuration dependency to every crate.

## D16 — Interop peers are comparison targets

**Context:** Live tests need independent implementations, but the repository
must not turn a peer into a second implementation of the profiles.

**Decision:** Peer drivers and the Rust harness may contain controller,
transport, and media-fixture shims only. A missing profile or protocol feature
is skipped for that peer and documented in the peer module and coverage matrix.

**Consequences:** Do not implement missing profile logic in a peer driver to make
a test pass. Prefer a minimal upstream or configuration change. Coverage gaps are
explicit.

**Alternatives rejected:** using a peer as a reference implementation hides
interoperability bugs and makes the harness maintainable only by reimplementing
the profile.

## D17 — Codec through shared bounded cursors, not a codec crate

**Context:** The protocol decoders repeat the same bound checks and offset
arithmetic by hand. A general-purpose codec crate was evaluated, but it grew
`.text` on the bare-metal target, pulls in an `unsafe`-using dependency, and
hides endianness behind an argument whose default is host-endian.

**Decision:** `bt_core::wire::Reader` and `Writer` are the shared cursors. They
keep the unconsumed input or output as a slice, return `Incomplete` or `Full` at
the boundary, and name endianness in each accessor
(`le_u16`, `be_u16`). The core maps the boundary errors to `Error::Malformed`
and `Error::BufferTooSmall`; profile crates map them to their own errors. The
core and profile codecs use the reader for decoding, and use the writer for
encoders that already write into a caller-supplied `&mut [u8]`. Encoders that
append to a bounded `Vec` or fill a literal fixed-size array keep their direct
form.

**Consequences:** New decode paths use `Reader` instead of indexing and
`read_u16`-style offset helpers. New slice encoders use `Writer` instead of a
hand-maintained position. Do not add `scroll` or another codec crate to the
dependency graph. Do not route a `Vec`-backed or fixed-array encoder through a
slice writer only for symmetry: it adds a stack scratch buffer and a copy
without saving `.text`.

**Alternatives rejected:** a third-party codec crate was measured as larger,
adds a public conversion from its error type, and makes host-endian reads a
default rather than a compile-time impossibility.

## D18 — Audio PCM rings borrow caller-provided storage from `bt-classic-core`

**Context:** The A2DP, HFP, and HSP PCM rings are the largest buffers in their
facades, and embedded applications often need audio buffers in a fixed region:
DMA-capable RAM, a linker section, or a dedicated audio pool. An inline
const-generic array forces the whole facade into that region, and an
`alloc`-gated heap ring allocates inside the audio path. All three profiles need
the same primitive.

**Decision:** `bt_classic_core::pcm` provides the shared storage types.
`PcmRing<'a, T>` is the bounded FIFO over one caller slice, and `PcmBuffers<'a,
T>` groups a transmit and receive pair for the full-duplex HFP/HSP rings. The
capacity is the slice length, the profile never allocates or relocates the
storage, and a zero-length slice is valid (writes fail, reads return nothing).
HFP uses an `i16` pair for CVSD and mSBC, HSP uses a `u8` pair, and A2DP uses one
`i16` ring. With `alloc`, `PcmRing::leaked` and `PcmBuffers::leaked` allocate a
process-lifetime slice pair so applications do not have to declare buffers.

**Consequences:** The facades carry a lifetime parameter. A facade and the
buffers it borrows cannot be fields of the same struct without self-reference;
keep the buffers in a `static`, a `StaticCell`, or a separate owner. The
profiles' `DEFAULT_PCM_SAMPLES` constants are suggested lengths, not bounds, and
the `alloc` feature no longer changes where the PCM rings live. The type lives
in core because two independent profile crates need it; it is a generic bounded
container, not profile policy.

**Alternatives rejected:** heap allocation under `alloc` is unpredictable in
the pacing loop, inline arrays cannot be placed in a DMA region without moving
the entire facade, and duplicating the ring in each profile crate would let the
storage semantics drift.

## D19 — L2CAP legacy and extended-window modes are non-goals

**Context:** Vol 3 Part A marks every channel mode beyond Basic and Enhanced
Retransmission as optional. No profile in this workspace (SDP, RFCOMM, AVCTP,
A2DP, HFP, HID, OBEX, PAN) negotiates Streaming, legacy Retransmission, or Flow
Control mode, and a 63-frame ERTM window covers the throughput they need.

**Decision:** Basic and Enhanced Retransmission modes (D8) are the only L2CAP
channel modes. The Extended Window Size option / Extended Control Field (§5.7,
§3.3.2), legacy Retransmission mode (0x01, §8.4), and Flow Control mode (0x02,
§8.5) are non-goals and will not be implemented. They are unadvertised and
rejected during configuration; Basic mode remains the fallback for peers that
cannot negotiate ERTM. Streaming mode remains unimplemented but is tracked
separately, not as a non-goal.

**Consequences:** The transmit window stays within 1–63 frames and the 6-bit
Enhanced Control Field is always used. `doc/L2CAP.md` records the same scope
under `## Non-goals`.

**Alternatives rejected:** The legacy modes add ARQ variants for peers that are
rare today, and the Extended Control Field doubles the sequence-space
bookkeeping; both expand the bounded reliability state for no workspace interop
benefit.

## D20 — Lenient receive against buggy peers

**Context:** Real controllers and BR/EDR peers sometimes set reserved/RFA bits,
send malformed or truncated optional records, omit optional fields, or use
reserved enum values. Rejecting the whole packet or tearing down a link for
harmless nonconformance hurts interoperability, while blindly accepting
unbounded or state-corrupting input is unsafe.

**Decision:** Be lenient on receive and strict on transmit/local configuration.
Within the fixed-size bounds, accept harmless peer nonconformance: ignore
reserved/RFA bits where the specification says receivers shall ignore them, skip
malformed or truncated optional records and continue parsing, preserve
reserved/unknown values for inspection, and tolerate missing or unknown optional
fields. Keep outbound encoders and locally configured values conformant (reject
reserved handles/flags/reason codes, validate local EIR and configuration).
Never let leniency bypass bounds checks or corrupt local state; malformed input
must not panic.

**Consequences:** Do not tighten peer parsing merely because the specification
forbids the sender from producing a value; check the reference stacks and the
conformance audit reports first. Preserve raw reserved values in decoded types
instead of rejecting them, and keep validation at construction/encode
boundaries. Real defects (outgoing wire bugs, state corruption, dropped
data/events, missing responses, unvalidated local configuration) remain bugs.
Tests should cover both accepted leniency and rejection of unsafe input.

**Alternatives rejected:** strict spec-only parsing breaks real peers and
controllers; unbounded permissive parsing risks memory/state corruption and
hides real defects.

## Changing a decision

If a decision needs to change:

1. Explain the new constraint in the PR.
2. Update this entry and the affected design document.
3. Add or update the test that would catch a regression.
4. Update [Status](STATUS.md) if the change affects implemented behavior.
