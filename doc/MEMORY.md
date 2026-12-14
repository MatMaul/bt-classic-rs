# Memory footprint

The default build stores every collection inline, so a type's size is a
complete worst-case RAM budget: `size_of::<App>()` is what the application
reserves. The one exception is the HFP/HSP PCM rings, which the facades borrow
from the caller; size those slices explicitly and add them to the budget. The
numbers below are `size_of` measurements on x86_64. A 32-bit MCU is typically
5–10% smaller (halved `usize` lengths and deque indices); nothing here is a
pointer that grows on 32-bit.

Enable the heap-backed build on each crate you use:

```toml
bt-classic-core = { version = "0.0", features = ["alloc"] }
bt-classic-a2dp = { version = "0.0", features = ["alloc"] }
```

Each profile crate forwards `alloc` to its dependencies, `bt-classic-core`
forwards it to `bt-core`, and the default build keeps every buffer inline except
the caller-provided PCM rings.

## Core (`DefaultHost` = 37,320 B, 36.4 KiB)

| Component | Bytes | Notes |
|---|---:|---|
| `L2capState<4, 8, 672>` | 16,184 | 8 channels × 1,704 + 4 connections × 568 + PSM table |
| `SdpState<4, 8, 672>` | 7,888 | 4 clients × 1,080 + server transactions + TX scratch |
| `GapState<4>` | 6,376 | 16 cached devices × 344 + connection/pending tables |
| `ScoState<4, 64>` | 2,480 | 4 links × 424 |
| `AclTxState<1024>` | 2,120 | 2 queued ACL messages × 1,048 |
| Command queue | ~1,088 | 4 × 272 (every slot sized for `WriteLocalName`) |
| `HostConfig` | 632 | local name (248) + EIR (242) + policy |
| Event queue | 408 | 16 × 24 |
| HCI state, timers, padding | ~136 | |

Per-unit costs:

| Unit | Bytes | Composition |
|---|---:|---|
| One L2CAP channel (672 MTU) | 1,704 | RX 680 + TX 680 + ERTM state |
| One L2CAP connection | 568 | 64-B signaling RX + 4 × 64-B TX + reassembly |
| One SDP client | 1,080 | 672-B response buffer + request context |
| One SDP transaction | 352 | 12-UUID pattern (248) + 16 ranges (72) |
| One cached device | 344 | 64-B name (72) + 240-B EIR (248) |
| One SCO link | 424 | 2 × 64 TX + 64 RX + 64 delivered |
| One queued ACL message | 1,048 | 1,024 payload + header |

## Profiles (default capacities)

| Type | Bytes | Dominant cost |
|---|---:|---|
| `A2dpSource` | 7,008 | SBC encoder 2,432 + AVDTP 2,824 + media buffer; PCM ring is caller-provided |
| `A2dpSink` | 5,552 | SBC decoder 1,632 + AVDTP 2,824; PCM ring is caller-provided |
| `RfcommSession` | 14,424 | 8 × 1,024-B DLC TX + 1,024 RX backlog + 2,048 action scratch |
| `Spp` | 10,384 | RFCOMM 2 × 1,024-B DLC TX + 1,024 RX backlog + event queue |
| `HfpHandsFree` / `HfpAudioGateway` | 12,336 | RFCOMM + SBC 4,064 + AT TX 512; PCM rings are caller-provided |
| `HspHeadset` / `HspAudioGateway` | 6,512 | RFCOMM + AT TX 128; PCM rings are caller-provided |
| `HfpCore` / `HspCore` | engine only | The composed stack holds one core per configured profile plus one shared `RfcommSession`; PCM pairs are caller-provided |
| `AvrcpController` / `AvrcpTarget` | 9,072 | metadata 2 × 512 + two AVCTP channels; no cover-art state |
| `AvrcpTarget` with `SmallBufferProfile` | 5,072 | 256-B messages, 336-B packets, 256-B metadata |
| `AvrcpCoverArt` | 7,904 | 8 × 512-B event bodies + 4 × 512-B out packets |
| `AvrcpCoverArt` with `SmallCoverArtProfile` | 2,624 | 4 × 256-B event bodies + 2 × 256-B out packets |
| `ObexSession` | 7,552 | 8 × 512-B event bodies + 4 × 512-B out packets |
| `ObexL2capTransport` | 304 | L2CAP policy/lifecycle only; no session |
| `ObexRfcommTransport` | 656 | Reassembly buffer and RFCOMM policy only; no session |
| `DualBearer` | 968 | Two transports plus active-bearer state; no session |
| `BipClient` | 6,944 | `ObexSession` + `ObexDiscovery` |
| `BipServer` | 6,832 | `ObexSession` |
| `PbapClient` | 8,784 | One `ObexSession` + two transports + `ObexDiscovery` |
| `PbapServer` (dual) | 8,528 | One `ObexSession` + `DualBearer` + profile state |
| `PbapL2capServer` | 7,864 | One `ObexSession` + L2CAP transport |
| `PbapRfcommServer` | 8,216 | One `ObexSession` + RFCOMM transport |
| `MapClient` | 8,784 | One `ObexSession` + two transports + `ObexDiscovery` |
| `MapServer` (dual) | 8,528 | One `ObexSession` + `DualBearer` + profile state |
| `MapL2capServer` | 7,864 | One `ObexSession` + L2CAP transport |
| `MapRfcommServer` | 8,216 | One `ObexSession` + RFCOMM transport |
| `MapNotificationClient` | 8,648 | One `ObexSession` + two transports + `ObexDiscovery` |
| `MapNotificationServer` (dual) | 8,528 | One `ObexSession` + `DualBearer` + profile state |
| `MapNotificationL2capServer` | 7,864 | One `ObexSession` + L2CAP transport |
| `MapNotificationRfcommServer` | 8,216 | One `ObexSession` + RFCOMM transport |
| `HidHost` | 5,976 | 4 devices × (256-B descriptor + 256-B report) |
| `HidDevice` | 4,120 | descriptor + report + out queue |
| SBC `Encoder` / `Decoder` | 2,432 / 1,632 | codec state |
| `PendingActions` | 3,664 | deferred L2CAP/SCO/SDP operations |
| `SecurityManager` | 720 | readiness level, requirements, and an 8-peer link-key store |
| Embassy `Buffers` | ~2,376 | RX 1,028 + command 259 + ACL 1,024 + SCO 64 |

The PBAP and MAP facades own exactly one `ObexSession` regardless of bearer.
`ObexL2capTransport` and `ObexRfcommTransport` carry only transport state and
take `&mut ObexSession` in the operations that need it. The dual `PbapServer`,
`MapServer`, and `MapNotificationServer` aliases hold the two transports plus
one shared session, so enabling both bearers no longer doubles the protocol
core. Use the L2CAP-only or RFCOMM-only aliases to omit the unused transport.

### Estimated totals

Core and adapter state is `DefaultHost` + `Buffers` + `PendingActions` +
`SecurityManager` = **44,072 B (43.0 KiB)**.

| Configuration | Default | With `alloc` (object) |
|---|---:|---:|
| Core only (stack + HCI buffers) | 38.8 KiB | 3.4 KiB |
| Core + profile adapters | 42.8 KiB | 4.1 KiB |
| A2DP source | 49.6 KiB | 9.2 KiB |
| A2DP source + AVRCP target | 58.5 KiB | 13.4 KiB |
| Combined A2DP + AVRCP target + HFP/HSP Audio Gateway | 72.4 KiB | 24.0 KiB |

`AvrcpTarget`/`AvrcpController` are generic over `CONTROL_MESSAGE`,
`BROWSING_MESSAGE`, `PACKET`, `METADATA`, and `EVENTS`; `AvrcpCoverArt` is
generic over `PACKET`, `BODY`, `ACTIONS`, `EVENTS`, and `OUT`. The aliases in
`DefaultBufferProfile`/`SmallBufferProfile` and
`DefaultCoverArtProfile`/`SmallCoverArtProfile` select the rows above. A
cover-art-free application never instantiates `AvrcpCoverArt`, so the BIP
storage does not exist in the binary.

With `alloc`, the core's connection, channel, SCO, SDP-client, and device-cache
tables are growable vectors. The `Host` object is 1,136 B regardless of the
configured `N`, and a slot is allocated the first time it is used. Live memory
is therefore proportional to the connections, channels, and queued events in
use, up to the configured caps. The caps are still enforced: growth past `N`
reports `NoResources`.

| `Host` | Bounded build | `alloc` object |
|---|---:|---:|
| `<4, 8, 1024, 672, 16, 64>` | 37,320 | 1,136 |
| `<16, 64, 1024, 672, 128, 64>` (alloc default) | 183,656 | 1,136 |
| `<32, 128, 1024, 672, 256, 64>` | 356,328 | 1,136 |

The audio facades do not embed their PCM rings. A2DP borrows one `PcmRing`,
HFP/HSP borrow a `PcmBuffers` pair, so the ring cost moves to whatever storage
the application passes: `capacity` × `size_of::<i16>()` for A2DP, 2 × `capacity`
× `size_of::<i16>()` for HFP, and 2 × `capacity` × `size_of::<u8>()` for HSP.
The facades themselves still keep the SBC codec state and the AT buffers
inline, which is why `HfpHandsFree` is 8.6 KiB with `alloc` (8,648 B) and
`A2dpSource` is 5.1 KiB (5,248 B) even though their PCM storage lives elsewhere.

## Tuning

The capacities are const generics and facade parameters, and the PCM ring sizes
are the lengths of the slices passed to the facade:

| Variant | Bytes |
|---|---:|
| `Host<1, 4, 256, 256, 8, 64>` | 16,080 (vs 37,320) |
| `HfpHandsFree<60, 8>` | 12,016 (vs 12,336) |
| `HidHost<2, 128, 128, 8, 8, 2>` | 2,720 (vs 5,976) |
| `ObexSession<256, 256, 8, 2>` | 2,648 (vs 7,552) |

With `alloc`, the `Host` row is 1,136 B for every capacity combination: the
capacities act as caps on demand-grown heap tables, so they cost nothing until
the slots are used. The profile rows still include their fixed arrays.

For the audio profiles, the rows no longer include PCM: reserve the slice
storage on top of the facade size. HFP/HSP take a `PcmBuffers` pair and A2DP
takes one `PcmRing`; pick a capacity near the crate's `DEFAULT_PCM_SAMPLES`
(1024 HFP samples is 128 ms at 8 kHz or 64 ms at 16 kHz; 8,192 A2DP samples is
about 93 ms at 44.1 kHz stereo) for a useful latency margin.

The A2DP ring is the largest caller-provided buffer: 8,192 interleaved `i16`
samples costs 16,384 B and covers about 93 ms of 44.1 kHz stereo audio. Drop it
to 1,024 samples for ~12 ms if the application feeds the encoder promptly. A
sink that writes decoded PCM to a DMA engine can size the slice to one DMA
transfer instead.

The default-build figures are statics (`.bss`), not stack. Constructing a
facade as a local inside an async task puts it on that task's stack; use a
`StaticCell` or a global. They exclude application state, the executor, and the
allocator's own metadata. With `alloc`, the object sizes above stay resident
while table storage moves to the heap and is counted separately.

## Known pitfalls

- **PCM storage is caller-provided:** the facades borrow a `PcmBuffers` pair for
their whole lifetime, so a facade and its buffers cannot live in the same
struct without self-reference. Keep the buffers in a `static`, a `StaticCell`,
or a separate field owner, and pass `PcmBuffers::new(&mut tx, &mut rx)` to
`new`. The rings are bounded by the slices, not by a const generic, so a shorter
slice is the sizing knob; an empty slice is safe and simply rejects writes.
- **Alloc mode keeps the capacity bounds:** the `alloc` feature changes where
  collection storage lives, not how much is allowed. `push`,
  `extend_from_slice`, `resize`, and `insert` still fail at `N`, so overflow
  tests and `NoResources` paths behave identically in both builds. An allocation
  failure is reported through the same capacity error, and the final binary
  needs a global allocator. The `DefaultHost` alias itself differs: the `alloc`
  build uses 16/64/128 table capacities instead of 4/8/16, so code that names
  the concrete `Host<...>` parameters must not assume the bounded defaults.
  Read `Host::*_CAPACITY` instead of duplicating the numbers. Do not make the
  bound growth-dependent without auditing the wire parsers (AT lines, SDP
  responses, L2CAP reassembly, PCM rings), which rely on push failure to reject
  oversized input.
- **Slot tables grow on demand:** `L2capState`, `GapState`, `SdpState`, and
  `ScoState` store `Vec<Option<T>, N>` rather than `[Option<T>; N]`. Their
  vectors start empty and gain a `None` slot only when a new connection,
  channel, or link is allocated, so under `alloc` their memory tracks live
  slots. Iterate `0..table.len()`, never `0..MAX_*`, and allocate a slot through
  the `free_*_slot`/`evictable_slot` helpers before indexing; growth failure
  (capacity or allocation) maps to `NoResources`/`None`. Do not switch to
  `Vec<T>` plus `swap_remove`, because `PendingKind` and device-slot events keep
  the slot indices stable.
