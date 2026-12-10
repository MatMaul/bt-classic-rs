# Examples (`examples-embassy-linux`)

The `examples-embassy-linux` crate is unpublished. It drives the profiles through
`bt-classic-embassy` over `bt-hci-linux`.

## `audio_source`

`audio_source` always advertises all four services in SDP (A2DP Audio Source,
AVRCP Target, HFP Audio Gateway on RFCOMM channel 3, and HSP Audio Gateway on
RFCOMM channel 4) and serves whichever one the peer uses. It drives the composed
`bt_classic::stack::ComposedStack`, which owns the one shared RFCOMM
multiplexer and routes core events and actions for it:

- an A2DP sink gets a 440 Hz tone for a short preview after AVDTP setup;
- a headset or speaker acting as the AVRCP controller drives the local player
  through the target (served in every profile selection, because the record is
  always advertised and phones are the target side of AVCTP);
- an HFP Hands-Free unit gets the Service Level Connection, a simulated
  incoming call, and call audio;
- an HSP headset gets the AT channel, a `RING`, and SCO audio.

The call tone is 660 Hz against A2DP's 440 Hz, so the two audio paths are
distinguishable by ear when a call takes over from the stream. The example
plays A2DP for a short preview before ringing the headset (repeating `RING`
until it is answered); answering the call switches the Audio Gateway to the
call tone, which keeps playing for as long as the call is active. HFP advertises
HFP 1.6 wideband speech and negotiates mSBC when the headset supports it
(16 kHz, 16-bit PCM over eSCO), falling back to CVSD otherwise. In-band ring
tone is not advertised, so the headset generates its own ring tone. `--cvsd`
keeps the call path narrowband (no `AT+BAC`/`+BCS` exchange), which isolates the
wideband path when a headset plays noise instead of the call tone.

```sh
cargo run -p examples-embassy-linux --example audio_source -- 0 [AA:BB:CC:DD:EE:FF]
cargo run -p examples-embassy-linux --example audio_source -- 0 --profile hfp
```

The PCM rings (the A2DP source ring and the HFP `i16`/HSP `u8` transmit and
receive pairs) are `StaticCell`s borrowed by the facades at construction. On a
target with a DMA-capable memory region, place those cells there; the profiles
never allocate or move the buffers, and the slice length is the ring capacity.

### Profile selection

`--profile a2dp|hfp|hsp` (or `--a2dp`, `--hfp`, `--hsp`) selects the profile the
example actively drives:

- `--a2dp` / `auto` page the sink, or start an inquiry when no address is given,
  because an A2DP source is the client.
- `--hfp` / `--hsp` are passive: they stay page-scannable and accept inbound ACL
  links, and the headset pages us and opens the SLC itself. Paging the headset
  from the Audio Gateway leaves it idle on a link it never opens the SLC over.

The A2DP source and the AVRCP target are served in every selection because their
records are always advertised: a headset probes A2DP and hangs up when no stream
follows, before it opens the HFP SLC. When the A2DP stream starts, the example
asks the Audio Gateway to open the HFP SLC (it discovers the headset's
Hands-Free record and opens RFCOMM), because some headsets never initiate it.
`--hsp` opens the Headset record instead. The incoming call is scheduled after
the A2DP preview starts (or after the SLC if no stream ever starts), and it
rings as soon as the SLC is up. Ringing suspends A2DP before the SCO/eSCO link
is set up, the headset's answer starts the call audio, and a failed audio setup
is retried a few times.

### Security and link setup

Before a profile starts, the example authenticates and encrypts the ACL link
(NoInputNoOutput SSP, or `BT_AUDIO_PIN`, default `0000`, for legacy pairing). A
generated link key is printed so the next run can pass it back with
`--link-key <hex>` and skip pairing. It sets a 5.12 s link supervision timeout
(`--supervision-timeout <seconds>` overrides it, `0` disables it) so the
controller tears down a link whose peer vanished instead of leaving a phantom
connection.

The HFP and HSP selections set `ScanEnable::Page`, `auto_accept_connections =
true`, `accept_incoming_sco = true`, and a smartphone Class of Device
(`0x5a020c`), because a real headset is the client in HFP/HSP. Call
`ComposedStack::listen` in the first post-`Ready` service pass,
before the ACL link arrives, or the headset's RFCOMM request can be rejected
because no server channel is registered yet.

### Logging

Set `BT_LOG` to print every core event as well as the library log records (see
[Logging](LOGGING.md) for the level and per-module syntax). The user-channel
socket needs root, and the HCI device must be down and unclaimed by BlueZ.

### USB controllers and SCO

A2DP, AVRCP, SDP, and RFCOMM work over the kernel's HCI user channel, but
**SCO/eSCO audio does not**: `btusb` sends synchronous data over the USB
isochronous endpoint and refuses it outright when the kernel does not know the
SCO connection (`btusb_send_frame()` returns `-ENODEV` while
`hci_conn_num(hdev, SCO_LINK) == 0`), which is always the case while the user
channel owns the device and the kernel stops processing HCI events. Every
`poll_sco` packet is then dropped by the driver, and inbound SCO data never
arrives because the isochronous interface is never activated. The HFP/HSP audio
path therefore stays silent on a USB controller (watch for
`hci0: sending frame failed (-19)` in `dmesg`); use a UART/serial HCI transport
or a userspace USB transport to carry SCO.

## `composed_source`

`composed_source` advertises the same four services plus SPP and drives them
through `bt_classic::stack::ComposedStack`. The application constructs one
`Config` and `Media` bundle, calls `register`, `listen`, `handle_event`,
`service`, `handle_timeout`, and `next_deadline`, and reaches the profiles
through the typed accessors. The composed stack owns the one RFCOMM
multiplexer, assigns one owner per profile, routes inbound DLCs, and aggregates
deadlines.

```sh
cargo run -p examples-embassy-linux --example composed_source -- 0 AA:BB:CC:DD:EE:FF
```

The example pages the peer, starts A2DP when the link is up, streams a 440 Hz
tone, and prints AVRCP target, Audio Gateway, and SPP events. It is a smaller
companion to `audio_source`, which now drives the same composed stack while
keeping the full call flow.

## `hid_host`

`hid_host` is the standalone-profile counterpart: it depends on
`bt-classic-core` and `bt-classic-hid` directly and never constructs the composed
stack. It pages the target, pairs, discovers the HID service, opens the control
and interrupt channels, and prints input reports. The application forwards core
events to `HidHost`, applies its queued actions with
`bt_classic_core::drive`, and reports profile events from `poll_event`.

```sh
cargo run -p examples-embassy-linux --example hid_host -- 0 AA:BB:CC:DD:EE:FF
```

See [`ENTRY_POINTS.md`](ENTRY_POINTS.md) for the HID-only and composed-stack
entry points side by side.


- **Example link security:** `bt_classic_core::SecurityManager` authenticates
  and encrypts the ACL link after it comes up. The A2DP side waits for
  `is_ready()`, which requires encryption at the default level, before starting
  the profile; the Audio Gateway listens from the first service
  pass so an early headset RFCOMM request is not rejected. It answers SSP with
  `NoInputNoOutput`, rejects a missing `LinkKeyRequest` with `PIN_OR_KEY_MISSING`
  so the controller falls back to SSP, and uses `BT_AUDIO_PIN` (default `0000`)
  for legacy PIN pairing. The generated link key is kept in memory only for the
  current run; the example prints it and accepts `--link-key <hex>` on a later
  run to answer the `LinkKeyRequest` without pairing again. A peer bonded to
  BlueZ cannot reuse BlueZ's link key; put it in pairing mode (or clear the old
  pairing) before running the example.
- **Example AVRCP role:** the `audio_source` application owns the media
  player, so it advertises the AVRCP **target** (`avrcp_target_record!`) and
  serves inbound AVCTP with `AvrcpTarget`. A headset or speaker is the AVRCP
  controller and opens the control channel to it. Advertising the controller
  side instead (`avrcp_controller_record!`) makes devices that look for a
  target (`0x110C`) get an empty SDP lookup; they may still connect because
  the generic AVRCP UUID (`0x110E`) matches, and then hang up when the channel
  is refused. The target is served in every `--profile` selection because the
  record is always advertised.
- **A2DP/AVRCP example ordering:** A2DP and AVRCP share the core's single
  per-link SDP client. `AudioSourceApp` starts AVRCP discovery first, starts
  A2DP after `AvrcpEvent::Connected` (or an AVRCP error), and retries a
  `WouldBlock` A2DP `SdpConnect` after the AVRCP SDP channel closes. Do not
  start both SDP discoveries at once.
- **Application deadlines are one-shot:** `AudioSourceApp` clears `start_at`
  once it fires. An application that keeps returning an already-expired deadline
  would otherwise keep the async `Runner` in its timeout path. The runner gives
  the application one more `service` pass, because some deadlines are advanced
  there (the A2DP media pacing deadline moves when a packet is sent), and then
  ignores a deadline that is still due, so the loop never spins. Ignoring is not
  clearing: the deadline does not fire again until it changes, so clear the
  timer when its work is done.
- **Example profile roles:** `audio_source --profile hfp` and
  `audio_source --profile hsp` drive the **Audio Gateway** side and pair with a
  headset in the Hands-Free/Headset role (`auto` serves whatever the device
  engages). A headset publishes the headset-side telephony classes (Handsfree
  `0x111E`, Headset `0x1108`); the Bose QC 35, for example, has no Handsfree
  Audio Gateway (`0x111F`) or Headset Audio Gateway (`0x1112`) record at all, so
  an HF/HS-role example pointed at it gets an empty SDP lookup (`Attribute
  bytes: 2`) and `Error::NotFound`. The gateway publishes its SDP record
  (`hfp_audio_gateway_record!`, `hsp_audio_gateway_record!`) and listens on its
  RFCOMM server channel; the headset opens the service-level connection and,
  for HFP, answers `RING` with `ATA` (HSP uses `AT+CKPD`). Call
  `ComposedStack::listen` in the first post-`Ready` service pass,
  before the ACL link arrives, or the headset's RFCOMM request can be rejected
  because no server channel is registered yet.
- **Example Audio Gateway link setup:** the `HostConfig` defaults leave the
  controller non-connectable (`scan_enable: ScanEnable::None`), reject inbound
  ACL requests (`auto_accept_connections: false`), and advertise the
  miscellaneous Class of Device `0x000000`. A real headset is the client in
  HFP/HSP: it opens the ACL link and the RFCOMM SLC on its own, and it uses the
  peer Class of Device to decide whether to reconnect for phone audio. The HFP
  and HSP examples therefore set `ScanEnable::Page`,
  `auto_accept_connections = true`, `accept_incoming_sco = true`, and a
  smartphone Class of Device (`0x5a020c`). They are **passive**: a real headset
  is the client in HFP/HSP, so it pages the computer and then opens the RFCOMM
  SLC. Do not page the headset from the Audio Gateway. A headset that is paged
  instead of paging can accept the ACL link and complete pairing, then sit idle
  without opening the SLC. Only the `--a2dp`/`auto` selections page, because an
  A2DP source is the client. The example serves the A2DP source and the AVRCP
  target in **every** selection because it always advertises them, and a headset
  that probes A2DP and finds no stream hangs up before it opens the HFP SLC.
  When the A2DP stream starts, the example asks the Audio Gateway core to open
  the HFP SLC (`HfpCore::connect`), or the HSP SLC in `--hsp` mode,
  because some headsets never open RFCOMM themselves. The example plays a short A2DP
  preview before simulating an incoming call; the call timer is anchored to the
  `A2dpEvent::Streaming` event and falls back to the SLC when no stream ever
  starts. Ringing suspends the A2DP stream before the SCO/eSCO setup, the way a
  phone pauses media for a call, repeats `RING` every few seconds while the call
  is unanswered, and retries a failed audio setup a few times. The HFP record
  advertises HFP 1.6 wideband speech, so a capable headset selects mSBC over
  eSCO; the example feeds it 16-bit PCM at 16 kHz and falls back to 8-bit CVSD
  when no codec is negotiated. In-band ring tone is not advertised because the
  example does not stream ring audio, so the headset generates its own ring
  tone. The headset's `ATA` starts the call audio, which keeps playing while the
  call is active. `--cvsd` disables the wideband advertisement and the
  `AT+BAC`/`+BCS` exchange, which is the quickest way to tell a
  transport/audio-path fault from a wideband one: if the call tone is audible
  with `--cvsd` but not without it, the SCO path works and the codec switch is
  what the peer is missing. If the headset does not connect, power-cycle it or
  press its call button. The logs to expect on a successful run are `hci rx acl`
  records for the headset's SDP query and RFCOMM connection, then `SLC
  established`.
- **Combined A2DP/HFP profile switch:** the A2DP source and the HFP Audio
  Gateway share the core's single SDP client, so start the HFP SLC only after
  A2DP discovery has finished. Suspend the AVDTP stream before the call and
  resume it afterwards; the AVDTP signaling and media channels stay open while
  SCO runs. The HFP engine ignores a `ScoConnected` event whose address does
  not match the address passed to `connect`, so a harness that fakes a link
  must use the same peer address for both profiles.
- **Full-reverse profile switch (`a2dp-source-ag`):** the peer owns the A2DP
  source and Audio Gateway, so it pages our sink and must suspend the stream
  rather than release it; resume happens only after our Hands-Free unit closes
  the HFP SLC, not when SCO audio ends. Our sink is passive: register the AVDTP
  PSM, call `listen`, and keep page scanning and inbound connections enabled.
  Do not page the peer or call `sink.connect`. The peer source's encoder
  constrains the negotiated SBC parameters (Zephyr needs 8 subbands and a
  bitpool its 229 kbps encoder can produce), so the harness takes the peer's
  `SinkConfig` instead of the narrow default. Zephyr also requires an encrypted
  link: answer its security prompts before signalling the Rust side ready.

## ESP32 (`examples-embassy-esp32`)

[`examples/examples-embassy-esp32`](../examples/examples-embassy-esp32/) holds
the ESP32 A2DP-source firmware. It is a standalone workspace that builds with
the `esp` toolchain for `xtensa-esp32-none-elf`, so it is not part of the main
`bt-classic-rs` workspace. See its
[`AGENTS.md`](../examples/examples-embassy-esp32/AGENTS.md) for build, flash,
and monitor instructions.
