# Memory footprint

The default build stores every collection inline, so a type's size is a
complete worst-case RAM budget: `size_of::<App>()` is what the application
reserves. The numbers below are `size_of` measurements on x86_64. A 32-bit
MCU is typically 5–10% smaller (halved `usize` lengths and deque indices);
nothing here is a pointer that grows on 32-bit.

Enable the heap-backed build on each crate you use:

```toml
bt-classic-core = { version = "0.0.1", features = ["alloc"] }
bt-classic-a2dp = { version = "0.0.1", features = ["alloc"] }
```

Each profile crate forwards `alloc` to its dependencies, and the default build
keeps every buffer inline.

## Core (`DefaultStack` = 37,312 B, 36.4 KiB)

| Component | Bytes | Notes |
|---|---:|---|
| `L2capState<4, 8, 672>` | 16,184 | 8 channels × 1,704 + 4 connections × 568 + PSM table |
| `SdpState<4, 8, 672>` | 7,888 | 4 clients × 1,080 + server transactions + TX scratch |
| `GapState<4>` | 6,376 | 16 cached devices × 344 + connection/pending tables |
| `ScoState<4, 64>` | 2,480 | 4 links × 424 |
| `AclTxState<1024>` | 2,120 | 2 queued ACL messages × 1,048 |
| Command queue | ~1,088 | 4 × 272 (every slot sized for `WriteLocalName`) |
| `StackConfig` | 632 | local name (248) + EIR (242) + policy |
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
| `A2dpSource` | 23,384 | PCM ring 16,408 + SBC encoder 2,432 + AVDTP 2,824 |
| `A2dpSink` | 21,928 | PCM ring 16,408 + SBC decoder 1,632 + AVDTP 2,824 |
| `RfcommSession` | 14,424 | 8 × 1,024-B DLC TX + 1,024 RX backlog + 2,048 action scratch |
| `HfpHandsFree` / `HfpAudioGateway` | 16,400 | RFCOMM + 2,048-B PCM ring + SBC 4,064 + AT TX 512 |
| `HspHeadset` / `HspAudioGateway` | 8,528 | RFCOMM + 1,024-B PCM ring + AT TX 128 |
| `AudioGateway` (combined) | 20,320 | shared RFCOMM + HFP engine + HSP engine |
| `AvrcpController` / `AvrcpTarget` | 16,968 | embedded BIP 6,816 + metadata 2 × 512 + out queues |
| `ObexSession` | 6,808 | 8 × 512-B event bodies + 2 × 512-B out packets |
| `BipClient` / `BipServer` | 6,816 | wraps `ObexSession` |
| `HidHost` | 5,976 | 4 devices × (256-B descriptor + 256-B report) |
| `HidDevice` | 4,120 | descriptor + report + out queue |
| SBC `Encoder` / `Decoder` | 2,432 / 1,632 | codec state |
| `PendingActions` | 3,664 | deferred L2CAP/SCO/SDP operations |
| `SecurityManager` | 472 | |
| Embassy `Buffers` | ~2,376 | RX 1,028 + command 259 + ACL 1,024 + SCO 64 |

### Estimated totals

Core and adapter state is `DefaultStack` + `Buffers` + `PendingActions` +
`SecurityManager` = **43,824 B (42.8 KiB)**.

| Configuration | Default | With `alloc` (object) |
|---|---:|---:|
| Core only (stack + HCI buffers) | 38.8 KiB | 3.4 KiB |
| Core + profile adapters | 42.8 KiB | 4.1 KiB |
| A2DP source | 65.6 KiB | 9.2 KiB |
| A2DP source + AVRCP target | 82.2 KiB | 14.6 KiB |
| Combined A2DP + AVRCP target + HFP/HSP Audio Gateway | 102.0 KiB | 29.8 KiB |

With `alloc`, the core's connection, channel, SCO, SDP-client, and device-cache
tables are growable vectors. The `Stack` object is 1,136 B regardless of the
configured `N`, and a slot is allocated the first time it is used. Live memory
is therefore proportional to the connections, channels, and queued events in
use, up to the configured caps. The caps are still enforced: growth past `N`
reports `NoResources`.

| `Stack` | Bounded build | `alloc` object |
|---|---:|---:|
| `<4, 8, 1024, 672, 16, 64>` | 37,312 | 1,136 |
| `<16, 64, 1024, 672, 128, 64>` (alloc default) | 183,648 | 1,136 |
| `<32, 128, 1024, 672, 256, 64>` | 356,320 | 1,136 |

The profile facades still keep some fixed arrays inline, notably the HFP PCM
ring and the SBC codec state, which is why `HfpHandsFree` stays around 12.9 KiB
with `alloc`.

## Tuning

The capacities are const generics and facade parameters, so a smaller build is
usually a matter of picking smaller values:

| Variant | Bytes |
|---|---:|
| `Stack<1, 4, 256, 256, 8, 64>` | 16,072 (vs 37,312) |
| `A2dpSource<1024, 672>` | 9,048 (vs 23,384) |
| `A2dpSink<1024>` | 7,592 (vs 21,928) |
| `HfpHandsFree<256, 60, 8>` | 13,008 (vs 16,400) |
| `HidHost<2, 128, 128, 8, 8, 2>` | 2,720 (vs 5,976) |
| `ObexSession<256, 256, 8, 4, 2>` | 2,648 (vs 6,808) |

With `alloc`, the `Stack` row is 1,136 B for every capacity combination: the
capacities act as caps on demand-grown heap tables, so they cost nothing until
the slots are used. The profile rows still include their fixed arrays.

The A2DP ring is the largest single buffer: 8,192 interleaved `i16` samples
costs 16,408 B and covers about 93 ms of 44.1 kHz stereo audio. Drop it to
1,024 samples for ~12 ms if the application feeds the encoder promptly.

The default-build figures are statics (`.bss`), not stack. Constructing a
facade as a local inside an async task puts it on that task's stack; use a
`StaticCell` or a global. They exclude application state, the executor, and the
allocator's own metadata. With `alloc`, the object sizes above stay resident
while table storage moves to the heap and is counted separately.

## Known pitfalls

- **Alloc mode keeps the capacity bounds:** the `alloc` feature changes where
  collection storage lives, not how much is allowed. `push`,
  `extend_from_slice`, `resize`, and `insert` still fail at `N`, so overflow
  tests and `NoResources` paths behave identically in both builds. An allocation
  failure is reported through the same capacity error, and the final binary
  needs a global allocator. The `DefaultStack` alias itself differs: the `alloc`
  build uses 16/64/128 table capacities instead of 4/8/16, so code that names
  the concrete `Stack<...>` parameters must not assume the bounded defaults.
  Read `Stack::*_CAPACITY` instead of duplicating the numbers. Do not make the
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
