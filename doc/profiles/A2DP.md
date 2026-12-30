# A2DP (`bt-classic-a2dp` and `bt-classic-sbc`)

A2DP is split across two crates:

- `bt-classic-sbc` — the fixed-point, allocation-free SBC codec, AVDTP SBC
  capability negotiation, the bitpool policy, and mSBC for HFP wideband speech.
- `bt-classic-a2dp` — AVDTP signaling and stream endpoints, RTP framing, Audio
  Source/Sink SDP records, and the `A2dpSource`/`A2dpSink` facades.

The profile is sans-IO: the caller supplies time, core events, and PCM; the
profile returns AVDTP/L2CAP actions and RTP media packets. The core never
depends on the profile crate.

## Facade semantics

- The application passes each core `Event` to the facade by reference; the
  facade borrows the L2CAP, SDP, and link subsets it consumes only for the call,
  so no core borrow is held across polls.
- Actions borrow profile buffers and must be applied before the next poll.
- `A2dpSource::connect` performs SDP discovery, opens AVDTP signaling,
  discovers endpoints, and configures/opens/starts the stream.
- `write_pcm` fills a bounded ring borrowed from the caller (`PcmRing`);
  encoding is paced by supplied time and the negotiated sample rate.
  `poll_media` returns one RTP packet at a time.
- `A2dpSink` decodes RTP/SBC into a caller-provided `PcmRing` and reports loss,
  reorder, duplicate, malformed, underrun, and overrun through `SinkStats` and
  `A2dpEvent`. A bounded reorder hold buffer (`MAX_REORDER_PACKETS`) keeps
  out-of-order packets in sequence order until the gap is filled or the
  `SinkConfig::jitter_target` deadline expires; loss and `RtpLoss` are reported
  only after that deadline, and each packet is decoded transactionally so a
  malformed packet never leaves partial PCM or advances the receive timeline.
- The sink is a decoder into a caller ring, not a playback clock: the
  application paces `read_pcm`, compensates clock drift with `discard_pcm` or
  `discard_frames`, and reports delay (for example from `buffered_delay` plus
  its own render delay) through `queue_delay_report`. The sink does not
  automatically adjust its playback rate to the source clock (AVDTP §8.19.1
  clock-drift compensation remains an application responsibility).
- Security is checked before stream setup; the profile emits
  `SecurityRequired` and never pairs by itself. Link security state is tracked
  per ACL handle and filtered by handle; it is reset on ACL disconnect and on
  an explicit `disconnect()`, so a new link must satisfy the policy again.
- Each facade tracks one ACL link at a time. `connect(addr)` only reuses a
  tracked ACL handle when the peer address matches; a different peer's
  `Connected` event is ignored while a `connect(addr)` is pending, and
  `connect_direct` rejects a handle/address that contradicts the tracked link.
  `disconnect()` cancels pending setup flags and clears the tracked handle and
  address. Media or signaling channel loss clears the stream state and returns
  the facade to its resting state; an ACL disconnect emits `Disconnected` once.
- Delay Reporting is negotiated as an AVDTP service category. The SNK is always
  the INT and the SRC is always the ACP for Delay Reporting (A2DP §5.1.1.2); a
  source can stop offering it with `SourceConfig::delay_reporting`.
  `A2dpSink::queue_delay_report` keeps the latest latency and the sink sends the
  mandatory first report immediately after the stream is configured (before
  Open), then sends another report only when the value changes. A rejected or
  timed-out report marks Delay Reporting unsupported for the stream without
  tearing it down, a busy signaling channel is retried, and `clear_delay_report`
  forgets the requested value. Accepted reports emit
  `A2dpEvent::DelayReportAccepted`; reports received by a source emit
  `A2dpEvent::DelayReported`.
- `A2dpSink::buffered_frames` reports whole frames from the negotiated channel
  count, and `discard_pcm` drops frames for clock-drift correction without
  reporting `PcmUnderrun`.
- `A2dpSink::is_listening` mirrors the listen state that `listen` sets and
  `disconnect` clears, so callers do not track it separately. Both facades
  expose the stream lifecycle (`start`, `suspend`/`resume`, `close`, `abort`,
  `reconfigure`, `get_configuration`) and report `Closed`, `Aborted`,
  `MediaClosed`, `SignalingClosed`, and `ConfigurationReceived` events in
  addition to the setup/streaming events. Stream states follow the AVDTP SEP
  lifecycle (`Configured`, `Opening`, `Open`, `Streaming`, `Suspended`,
  `Closing`, `Aborting`).
- `close()` waits in `Closing` for the peer's release response before returning
  to a resting state; a basic signaling command that hits a busy transaction is
  deferred and retried within the session response timeout instead of stalling
  or being dropped, and a media-channel wait is bounded. SDP discovery failures
  emit `Error` and return the facade to its resting state. A listening sink
  performs SDP discovery for an inbound source on ACL connection (or when
  `listen` is called with a known handle) and keeps the discovered record in
  `remote_record()`. `PcmUnderrun`/`PcmOverrun` count PCM frames (samples per
  channel).

Representative types are in the
[`bt-classic-a2dp` rustdoc](https://docs.rs/bt-classic-a2dp/latest/bt_classic_a2dp/).

## AVDTP and RTP

- AVDTP signaling runs over L2CAP PSM `0x0019`; media runs over a separate
  L2CAP channel in basic mode by default, optionally ERTM.
- The signaling channel supports one outstanding transaction per direction and
  paces the stream lifecycle: discover, get capabilities, set configuration,
  open, start, suspend, close, reconfigure, abort.
- Inbound `SetConfiguration` and `Reconfigure` are validated against the local
  SEP before the ACP accepts them. `Reconfigure` allows only Media Codec and
  Content Protection categories and rejects transport capabilities with
  `INVALID_CAPABILITIES`. Unimplemented transport services, content protection
  (unsupported), and categories the local SEP does not advertise are rejected,
  and no stream state or `Configured` event is produced on rejection.
- `Session::set_capability_validator` lets a profile validate codec parameters
  before the ACP responds. The A2DP facades install an SBC validator that
  requires exactly one value per field and returns the GAVDP/A2DP Table 5.5
  codec-specific error codes (`0xC1`–`0xCE`, `0xDD`, `0xE0`–`0xE3`).
- Accepted peer configurations are parsed exactly (`bt_classic_sbc::Configuration`)
  instead of being re-selected with local preferences; preferences are used
  only when the local device is the INT choosing a configuration to propose.
- AVDTP capability lists are validated semantically: empty lists, duplicate
  categories (except repeated Content Protection in a Get Capabilities
  response), unknown categories in a configuration request, and category-
  specific lengths/fields are rejected with the matching AVDTP error code.
  Advertised RFD categories are ignored per AVDTP §4.17. Error codes
  0x22-0x29 and the codec-specific range 0xC1-0xE5 (excluding RFU 0xDE/0xDF)
  round-trip; unassigned/RFU codes are preserved as `Unknown`.
- `MAX_SIGNAL_MESSAGE` is derived from the signaling packet budget
  (`MAX_SIGNAL_PACKET`, 672 bytes) and `MAX_CAPABILITY_LEN` leaves room for
  the two-octet Set Configuration SEID prefix. The session validates
  `signaling_mtu` against that budget and checks §8.4.5 fragment lengths
  (equal Start/Continue length, End not larger) and §8.4.6 unexpected Starts.
- A Discover response requires at least one SEP entry, rejects duplicate
  SEIDs, and keeps the first `MAX_REMOTE_SEPS` endpoints with
  `DiscoveryComplete { truncated: true }` when a peer advertises more. A
  session with no local SEP answers Discover with a Reject.
- RTP framing carries the SBC payload; the sink validates sequence numbers and
  reports loss/reorder.
- A2DP SBC requires the RTP marker bit to be zero in every media packet. The
  media payload header carries `F`/`S`/`L` flags and a 4-bit frame count
  (`1..=15`); `SourceConfig::frames_per_packet` rejects values above 15 and the
  source never encodes a larger count.
- The AVDTP `Session` never retains media payloads: `Event::MediaData` reports
  the full SDU length, and facades decode the borrowed core L2CAP event directly.
- Delay Reporting follows AVDTP §8.19: the session requires negotiated Delay
  Reporting, the SNK local SEP for outbound reports, the SRC local SEP for
  inbound reports, and a `Configured`, `Open`, or `Streaming` stream. An ACP sink
  that supports Delay Reporting rejects a `SetConfiguration` omitting a remote
  SRC SEP's offered Delay Reporting with `UNSUPPORTED_CONFIGURATION` (§8.21.9).
  When the sink is the INT and fallback `GetCapabilities` omits Delay Reporting,
  it probes the capability in `SetConfiguration` and retries without it if the
  source rejects the category.

## SBC and mSBC

- The SBC encoder/decoder is fixed-point and allocation-free, with
  const-generic state. Configurations accept the A2DP bitpool field range
  2-250 within the Appendix B.5.1 mode/subband bounds (bitpool <= 16 * subbands
  for mono/dual channel, <= 32 * subbands for stereo/joint stereo).
  `MAX_FRAME_LEN` is sized for the largest B.5.1-valid frame (524 bytes).
  `Capabilities::a2dp_mandatory` still advertises the required High Quality
  minimum maximum of 53, while peer capability ranges above 53 are accepted.
- AVDTP SBC capability negotiation and the bitpool policy live in
  `bt-classic-sbc`.
- mSBC uses 15 blocks, 8 subbands, bitpool 26, 16 kHz mono, plus H2 framing,
  CRC, and packet-loss concealment. `Blocks::Fifteen` is mSBC-only and stays out
  of `Blocks::ALL`; the codec is reachable through `Config::msbc()` or
  `MsbcEncoder`, and H2 framing plus concealment live in
  `bt-classic-sbc::msbc`.

## Service records

`bt-classic-a2dp::sdp` provides the Audio Source and Audio Sink records:

- Audio Source: `ServiceClassIDList` contains Audio Source (`0x110A`) and
  Advanced Audio Distribution (`0x110D`); protocol descriptor is L2CAP with
  AVDTP PSM `0x0019` and AVDTP protocol version 1.3 (`0x0103`); profile
  descriptor carries the A2DP version 1.4 (`0x0104`); `SupportedFeatures`
  (`0x0311`) advertises source features. The default record advertises only
  `PLAYER` (`0x0001`) because the facade does not implement microphone, tuner,
  or mixer functions.
- Audio Sink: `ServiceClassIDList` contains Audio Sink (`0x110B`) and Advanced
  Audio Distribution (`0x110D`); same protocol/profile descriptors with sink
  feature bits. The default record advertises `HEADPHONE` (`0x0001`).
- A2DP source searches for Audio Sink; A2DP sink searches for Audio Source.
- `a2dp_audio_source_record!` and `a2dp_audio_sink_record!` build a record from
  a feature mask. Pass the bits for the features the device actually
  implements, combine them with the `source_features`/`sink_features`
  constants, and pass `name: b"..."` to override the default `ServiceName`.
  Bits 4–15 of the source and sink feature attributes are RFU and shall be
  zero.
- The shared `SERVICE_NAME`, `PROVIDER_NAME`, and `SUPPORTED_FEATURES`
attribute IDs are re-exported from `bt_classic_core::sdp`.
- Codec capabilities are discovered through AVDTP, not SDP.
- Records are static; runtime changes require M11 dynamic registration or
  static composition.

## Known pitfalls

- **AVDTP Accept and Reject bodies:** `SetConfiguration`, `Reconfigure`, `Open`,
  `Start`, `Close`, `Suspend`, `Abort`, and `DelayReporting` Accepts carry no
  body in AVDTP, but some sinks echo the ACP SEID anyway; `decode_body` ignores
  trailing Accept bytes and the session counts them as malformed. The
  `SecurityControl` Accept carries Content Protection Method Dependent Data and
  is decoded as `Body::SecurityResponse`. `SetConfiguration` and `Reconfigure`
  Rejects carry a Service Category then an error code; `Start` and `Suspend`
  Rejects carry an ACP SEID then an error code. The session always emits those
  mandatory two-octet forms (`RejectBody::Category`/`RejectBody::Seid`). Some
  peers omit the leading Service Category or ACP SEID and send only the error
  code; `decode_body` still accepts that short form as `RejectBody::Error` and
  the session counts it as malformed. Do not make either form a fatal
  `BadLength`; failing the Accept leaves the profile's transaction open and a
  Start never completes.
- **AVDTP Start/Suspend SEID lists:** A `Start` or `Suspend` command carries one
  or more ACP SEIDs (`Body::Seids`). The session processes them in order and
  stops at the first failure, replying with a two-octet Reject carrying that
  SEID; it models only one active stream, so a list with more than one distinct
  SEID is rejected on the first unsupported entry rather than as `BAD_LENGTH`.
- **Commands that cross:** either side may send Start, Suspend, or Close, so both
  can be on the air at once. A sink that opens the stream starts it itself, and
  many sources start it too as soon as it is open. The session accepts the
  peer's command and ignores the answer to its own, whether that is an Accept or
  a Bad State reject; treating it as an error aborts a stream that works.
- **mSBC:** it uses 15 blocks, 8 subbands, bitpool 26, 16 kHz mono, plus H2
  framing, CRC, and packet-loss concealment. `Blocks::Fifteen` is mSBC-only and
  stays out of `Blocks::ALL`; the codec is reachable through `Config::msbc()`
  or `MsbcEncoder`, and H2 framing plus concealment live in
  `bt-classic-sbc::msbc`. The encoder's odd/even analysis constants carry
  across frames because a 15-block frame toggles parity; do not reset that state
  per frame, and keep an FFmpeg round-trip check to catch it.
- **SBC kernel specialization:** the encoder selects a const-generic kernel at
  construction and the decoder selects one per frame from the header, for the
  A2DP 8-subband/16-block/stereo shape and the fixed mSBC shape; every other
  configuration takes the generic instantiation. On a Cortex-M33 that is worth
  about 5% of the decoded frame and about 11% of mSBC, and little more is
  available from loop-level work: splitting the 8-subband synthesis matrix into
  two passes of eight accumulators, to fit the register file, was measured at
  only 2% and 4% and was not kept. The remainder is the matrix multiply's own
  load/store traffic, so start from the data layout (narrow tables and packed
  16-bit products) rather than from the loop structure. Host benchmarks are a
  poor proxy for any of this — measure on the target with a cycle counter before
  and after a change.

A2DP and AVRCP share the core's single per-link SDP client. Start one discovery
at a time; the example's ordering is in [Examples](../EXAMPLES.md).

- **PCM storage is borrowed, not owned:** `A2dpSource::new` and `A2dpSink::new`
  take a `bt_classic_core::pcm::PcmRing<'a, i16>` wrapping a caller slice, so the
  decoded output can live in DMA-capable memory. The ring capacity is the slice
  length; an empty slice is safe and simply rejects writes. A facade and its
  buffer cannot be fields of the same struct without self-reference: keep the
  slice in a `static`, a `StaticCell`, a separate owner, or use
  `PcmRing::leaked` (with `alloc`) for a process-lifetime buffer.
