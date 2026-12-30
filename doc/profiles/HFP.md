# HSP and HFP (`bt-classic-hsp`, `bt-classic-hfp`)

HSP 1.2 and HFP are separate crates. They share RFCOMM, SCO, and AT concepts,
but their state machines are independent and the shared surface is only a small
byte queue, an error enum, and an RFCOMM session alias. Each crate keeps private
copies of those helpers.

- HSP 1.2: Headset (HS) and Audio Gateway (AG), RFCOMM AT commands, SCO audio.
- HFP: Hands-Free (HF) and Audio Gateway (AG), the Service Level Connection
  (SLC), indicators, call control, volume, and CVSD or mSBC audio.
- Each crate exposes a session-less core (`HspCore`, `HfpCore`) plus facades
  that own their own `RfcommSession`.

Profile crates expose single-profile facades and session-less cores;
combinations of profiles that share one RFCOMM multiplexer live in
`bt-classic-stack`, which composes the two cores and arbitrates the single SCO
link.

## HSP 1.2

HSP has two roles: Headset (HS) and Audio Gateway (AG). It uses RFCOMM for AT
commands and SCO for audio.

Headset:

- Connect to the AG's RFCOMM server channel found through SDP.
- Send `AT+CKPD=200` for button presses and `AT+VGS=` / `AT+VGM=` for volume.
- Handle `RING`, `+VGS=`, and `+VGM=`.
- Set up SCO audio when the AG indicates an active call; the application
  supplies 8 kHz PCM.

Audio Gateway:

- Listen on an RFCOMM server channel and accept SLC-less HSP connections.
- Send `RING` for incoming calls and `+VGS=` / `+VGM=` for volume.
- Respond to `AT+CKPD` and volume commands.
- Set up SCO audio for the active call.

HSP needs no codec negotiation and no indicators beyond volume/ring.

An Audio Gateway can also initiate the SLC (discover the peer's Headset record
and open RFCOMM), and a Headset can listen for it.

## HFP

The baseline is HFP 1.5 with CVSD; mSBC/wideband speech is implemented as the
HFP 1.6 extension.

Hands-Free (HF) role:

- Connect to the AG, establish the Service Level Connection (SLC), and
  negotiate features.
- AT commands include `AT+BRSF`, `AT+CIND=?`, `AT+CIND?`, `AT+CMER`,
  `AT+CHLD=?`, `AT+CLIP`, `AT+CCWA`, `AT+NREC`, `AT+CMEE`, `AT+BIA`, `AT+VGS`,
  `AT+VGM`, `AT+CHUP`, `AT+ATA`, `AT+BDD`, `AT+BCC`, `AT+BAC`, and `AT+BCS`.
- Handle AG responses and unsolicited results: `+BRSF`, `+CIND`, `+CMER`,
  `+CHLD`, `+CLIP`, `+CCWA`, `+NREC`, `+VGS`, `+VGM`, `+BAC`, `+BCS`, `+BIA`,
  `+CIEV`, `RING`, `OK`, `ERROR`, and `+CME ERROR`.
- Maintain indicators: service, call, call setup, battery, signal, roam, and
  call held.
- Support call answer, hang up, dial, redial, hold, and multi-party operations.
- Negotiate CVSD or mSBC; set up SCO/eSCO and route PCM.
- Optional HF indicators (`AT+BIND`, `AT+BIEV`, `+BIND`) for later HFP versions.

Audio Gateway (AG) role:

- Listen on an RFCOMM server channel, accept the SLC, and respond to HF
  commands.
- Advertise features and indicators consistent with the application's telephony
  capabilities.
- Emit `RING`/`+CIEV` based on application call state.
- Negotiate codecs and set up SCO/eSCO.
- Handle volume and microphone gain commands.

An Audio Gateway can also initiate the SLC: it discovers the peer's Hands-Free
record and opens the RFCOMM DLC on its server channel, and a Hands-Free unit can
listen for such a connection.

Audio:

- CVSD is controller-side; configure the voice setting and SCO/eSCO parameters.
- mSBC is host-side: 16 kHz mono, 8 subbands, bitpool 26, 15 blocks, H2 framing,
  CRC, and packet-loss concealment.
- `bt-classic-sbc` implements the fixed mSBC configuration, the H2 packet
  layout, sequence-gap reporting, and simple concealment in its `msbc` module.
  HFP only has to negotiate the codec, route SCO/eSCO packets, and pace PCM.
- PCM rings are caller-provided and bounded: every facade takes a
  `PcmBuffers` pair by borrow, so the application places the storage and picks
  the capacity (the slice length). The profile reports underrun/overrun.

## Composing HFP and HSP

- HFP and HSP share the RFCOMM L2CAP PSM (`0x0003`) and demultiplex by server
  channel.
- `bt-classic-stack` owns one `RfcommSession` and one `HfpCore`/`HspCore` per
  configured profile. It routes inbound DLCs by server channel and later traffic
  by DLCI. Shared RFCOMM session actions use `RFCOMM_OWNER`, while each core's
  SDP discovery actions use its own owner (`HFP_OWNER`/`HSP_OWNER`, with
  `AUDIO_OWNER` preserved when only one audio profile is compiled), so HFP and
  HSP can discover concurrently without cross-talk.
- `Config::hfp` and `Config::hsp` select which cores are constructed. The two
  server channels must differ, and the SDP records advertise them.
- The shared session is built with `auto_accept = false` so the stack accepts
  inbound DLCs itself and routes `RfcommEvent::Incoming` by server channel. SCO
  events go to the profile whose SLC is active, because there is one synchronous
  link per ACL connection.
- Profile-specific state, control, and PCM live directly on `HfpCore` and
  `HspCore`; the stack exposes them as `stack.hfp()` and `stack.hsp()`. There is
  no combined event or action enum.

## Service records

`bt-classic-hsp::sdp` provides `hsp_headset_record!`,
`hsp_audio_gateway_record!`, and `hsp_records!`. Each macro takes the RFCOMM
server channel and expands to a `&'static [ServiceRecord; N]` usable in a
`static` initializer. Pass an optional `name: b"..."` to override the default
`ServiceName`. The records advertise the HSP profile UUID (`0x1108`) and
version 1.2, include the RFCOMM protocol descriptor, and set
`RemoteAudioVolumeControl` (`0x0302`).

For an HSP Headset:

- `ServiceClassIDList` contains Headset (`0x1108`).
- `ProtocolDescriptorList` contains L2CAP + RFCOMM with the allocated server
  channel.
- `BluetoothProfileDescriptorList` contains the HSP UUID and version (1.2).
- `RemoteAudioVolumeControl` (`0x0302`) is set.

For an HSP Audio Gateway:

- `ServiceClassIDList` contains Headset Audio Gateway (`0x1112`).
- Same RFCOMM and profile descriptors; the volume-control attribute is included.

For an HFP Hands-Free unit:

- `ServiceClassIDList` contains Handsfree (`0x111E`).
- `ProtocolDescriptorList` contains L2CAP + RFCOMM with the allocated server
  channel.
- `BluetoothProfileDescriptorList` contains HFP (`0x111E`) and the supported
  version (1.5, or 1.6 when mSBC is enabled).
- `SupportedFeatures` (`0x0311`) advertises HF feature bits (echo
  cancellation/noise reduction, call waiting, caller ID, remote volume control,
  enhanced call status/control, and codec negotiation plus eSCO S4 when mSBC is
  enabled).

For an HFP Audio Gateway:

- `ServiceClassIDList` contains Handsfree Audio Gateway (`0x111F`).
- The same RFCOMM and profile descriptors; `SupportedFeatures` advertises AG
  feature bits.
- If mSBC is supported, both feature masks carry the codec-negotiation and
  wideband bits, and the profile negotiates with `AT+BAC`/`AT+BCC`/`AT+BCS`.

Records are built with `hfp_hands_free_record!`, `hfp_audio_gateway_record!`, or
`hfp_records!` and use the `HFP_HANDLE_RANGE` handles. Each record macro
accepts an optional `name: b"..."` override; `SERVICE_NAME` and
`SUPPORTED_FEATURES` are re-exported from `bt_classic_core::sdp`.

## Known pitfalls

- **HSP PCM:** the facade rings hold 8 kHz, 8-bit mono samples. The controller
  applies CVSD; do not feed 16-bit PCM without converting it and do not add a
  host-side CVSD codec for the standard HCI path. `ScoParams::cvsd()` selects
  `VoiceSetting::CVSD` (`0x0060`: linear 16-bit two's-complement PCM input,
  CVSD air coding);
  mSBC uses the transparent voice setting and a host codec instead.
  `poll_action` produces `SendSco` when the pacing deadline expires, and the
  packet is removed from the ring at that point. Call `poll_sco` to keep the
  controller queue drained; a rejected `SendSco` loses the packet.
  `PendingActions::sco` keeps a few packets that the host cannot take yet, and
  drops the oldest when it is full. A controller with a slower clock than the host
  thus costs a packet now and then.
- **HSP pacing:** audio output is paced at 8 kHz from
  `HspConfig::sco_packet_len`. `handle_timeout` must be called at
  `next_deadline`, or audio stalls until the next input event. A call that comes
  a little late does not lower the rate: the next packet is due one interval
  after the previous deadline, and only a gap of more than two packets restarts
  the schedule. HFP does the same.
- **HSP SDP records:** the record macros always include
  `RemoteAudioVolumeControl`. Attribute IDs must stay strictly ascending inside
  the record; `ServiceName` (`0x0100`) precedes the volume attribute (`0x0302`).
- **HSP Audio Gateway:** call `register_psms(stack)` to install the RFCOMM PSM
  policy, then call `listen` before the ACL link arrives (or immediately after
  `Connected`). The facade auto-accepts inbound DLCs on the configured server
  channel.
- **HSP SCO handles:** `SetupSco`, `AcceptSco`, and `RejectSco` carry the ACL
  handle; `SendSco` and `DisconnectSco` carry the SCO handle from
  `ScoConnected`. Do not mix them up.
- **SCO action deferral:** every SCO action goes through `PendingActions::sco`.
  A transient `WouldBlock` from setup, accept, reject, disconnect, or send is
  queued in submission order and retried on the next service pass; `NotFound`
  from the control operations is treated as already done. A generic `drive`
  therefore only stops on real errors.
- **HSP peer AT framing:** BTstack's HSP parsers accept one AT line per RFCOMM
  packet. The HSP engine therefore waits for the DLC transmit queue to drain and
  emits one complete line per frame; do not coalesce queued responses.
- **HFP SLC ordering:** the Audio Gateway marks the SLC established when it
  receives `AT+CMER`, then sends `AT+BAC` if both sides advertise codec
  negotiation. The Hands-Free unit finishes its optional `AT+CLIP`/`AT+CCWA`/
  `AT+NREC`/`AT+CMEE` steps before it reports `ServiceLevelConnection`. Do not
  assume the two sides emit that event on the same RFCOMM frame.
- **HFP 0.96 and rejected BRSF:** an Audio Gateway advertising HFP 0.96
  carries its features in SDP and may not implement `AT+BRSF`. The Hands-Free
  unit skips the exchange and masks the SDP feature bits to the low five. A
  missing profile version must not trigger that path (Bumble's AG record puts
  the Audio Gateway service UUID in `BluetoothProfileDescriptorList`, so the
  Hands-Free version lookup finds nothing); send `AT+BRSF`, and fall back to the
  SDP features if the gateway answers `ERROR`.
- **HFP codec negotiation:** when both sides advertise codec negotiation and
  mSBC is enabled, BOTH sides advertise their codec list with
  `AT+BAC=<codec list>`: the Hands-Free unit after `AT+BRSF`, and the Audio
  Gateway once the SLC is up (`AT+CMER` answered), which is what HFP 1.6
  section 4.11.1, BlueZ, BTstack, and Zephyr do. The Audio Gateway then selects
  a codec with the `+BCS: <id>` unsolicited result, and the Hands-Free unit
  confirms with `AT+BCS=<id>` before the gateway opens eSCO. The Hands-Free
  unit may request setup with `AT+BCC`. An unsupported `+BCS` offer makes the
  unit re-send `AT+BAC`. Some Hands-Free units also send `AT+BAC` themselves
  (Bose headsets do), so the gateway keeps accepting one; do not drop that
  path, and do not remove the gateway's own advertisement: a unit that needs
  the Audio Gateway's list keeps its narrowband audio path and plays noise
  when the host then sends mSBC frames over a transparent eSCO link.
- **HFP incoming eSCO:** when accepting an incoming eSCO request, use the codec
  selected by the `+BCS`/`AT+BCS` exchange. Re-deriving it from the peer's
  advertised codec list falls back to CVSD after a successful mSBC negotiation.
- **HFP PCM format:** `write_pcm`/`read_pcm` use 8-bit samples and are intended
  for CVSD. mSBC is 16 kHz and needs `write_pcm_i16`/`read_pcm_i16`; the ring
  stores signed 16-bit samples for both codecs. Pacing is 7.5 ms per packet
  (60 samples at 8 kHz, 120 samples at 16 kHz).
- **PCM storage is borrowed, not owned:** each facade keeps a mutable slice pair
  (`bt_classic_core::pcm::PcmBuffers`) for its whole lifetime. A facade and its
  buffers cannot be fields of the same struct without self-reference; keep the
  buffers in a `static`, a `StaticCell`, or a separate owner. With the `alloc`
  feature, `PcmBuffers::leaked(tx_len, rx_len)` allocates a process-lifetime
  pair. The ring capacity is the slice length, so a short buffer is the sizing
  knob and an empty one is safe. HFP rings are `i16`; HSP rings are `u8`.
- **HFP indicator layout:** `+CIEV` indices follow the Audio Gateway's
  `+CIND=?` declaration. The Hands-Free unit must map names to indices instead
  of assuming the fixed AG order. Track up to ten indicators so a vendor
  indicator inserted before the standard list does not discard the layout.
- **HFP boolean parameters:** `AT+CLIP`, `AT+CCWA`, and `AT+NREC` take only the
  first comma-separated field; some units append the 3GPP service class (for
  example `AT+CCWA=1,1`).
- **HFP SCO fallback:** an SCO link cannot carry mSBC. If the negotiated codec
  is mSBC but the link comes up as SCO, the profile falls back to CVSD. If the
  mSBC link cannot be set up at all, the Audio Gateway offers `+BCS: 1` and sets
  up a CVSD link before it reports an error (HFP 1.6 section 4.11.3).
- **HFP AT framing:** responses and unsolicited results use `<CR><LF>` framing;
  AT commands end with a lone `<CR>`. The Audio Gateway emits one complete AT
  line per RFCOMM frame and never appends a second line behind a frame that is
  still waiting for credits. Zephyr's HFP implementation parses only one AT
  command per RFCOMM frame, so coalescing breaks it.
- **HFP RFCOMM size:** `HfpConfig` raises the RFCOMM information-field size to
  `HFP_RFCOMM_FRAME_SIZE` (512). The generic RFCOMM default of 127 cannot carry
  the `+CIND` indicator list, and Zephyr rejects an oversized send.
- **HFP unknown commands:** syntactically valid commands the profile does not
  implement are `AtCommand::Unsupported`, not `AtCommand::Invalid`. The Audio
  Gateway answers `ERROR` without incrementing `protocol_errors`. Peers query
  optional commands such as `AT+COPS?` during SLC.
- **Shared RFCOMM session:** `bt-classic-stack` registers one server channel
  per configured audio profile over its caller-owned `RfcommSession`; the two
  channels must differ and the SDP records must advertise them. The stack builds
  the session with `auto_accept = false`, accepts inbound DLCs itself, and routes
  them by server channel (`RfcommEvent::Incoming`). Do not create two RFCOMM
  facades for one link: each owns a multiplexer and they would both accept the
  same L2CAP channel. SCO events go only to the active audio profile because
  there is one synchronous link per ACL connection.
- **Session-less cores:** `HfpCore` and `HspCore` take `&mut RfcommSession` on
  every session operation, matching the OBEX RFCOMM adapter. `bt-classic-stack`
  owns the session so HFP, HSP, SPP, and the OBEX profiles can share one
  multiplexer. The cores accept any `RfcommSession` capacities, so the composed
  stack's const generics can shrink the session for constrained targets.
- **AG-initiated SLC:** both HFP and HSP let either side open the service-level
  connection. A headset that only probes A2DP and never opens RFCOMM by itself
  is served by `HfpAudioGateway::connect` / `HspAudioGateway::connect` (or
  `HfpCore::connect` / `HspCore::connect`), which discovers the peer's
  Hands-Free (`0x111E`) or Headset (`0x1108`) record and opens the DLC on its
  RFCOMM server channel. `HfpHandsFree::listen` and `HspHeadset::listen` accept
  an Audio-Gateway-initiated SLC, and the AG's own `listen` still covers the
  headset-initiated direction. Do not page the headset to force the SLC; paging
  leaves it idle on a link it never uses for the profile.
- **HFP mSBC payload fidelity:** `wideband_pcm_round_trip_keeps_the_tone`
  (`stack_hfp.rs`) runs a tone through the Audio Gateway's encoder, the H2
  framing, the Hands-Free unit's decoder, and asserts the decoded pitch. Use it
  before blaming the payload when a real headset plays noise: a clean round trip
  means the frames are valid and the headset, the negotiation, or the air mode
  is the difference. The harness drains `Host::poll_sco` because the per-link
  synchronous queue is two packets deep; without the drain a test can only
  submit two frames. It also reports each drained packet as completed so the
  controller's advertised synchronous buffer credits are replenished.
