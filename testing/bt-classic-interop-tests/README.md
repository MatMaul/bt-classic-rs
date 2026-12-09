# Live interoperability peers

These tests put an independent Bluetooth stack on the other side of the HCI
transport from `bt-classic-core`. They are `#[ignore]`d by default because they
need external toolchains and only run on Unix.

See [`doc/INTEROP.md`](../../doc/INTEROP.md) for the cross-repository peer
coverage, harness behavior, and peer-specific quirks. The forward-looking
interop test plan is in [`PLAN.md`](PLAN.md).

## Harness invariant

These peers are comparison targets, not alternative implementations of the
profiles under test. Do not implement a missing Bluetooth profile or protocol
feature inside a peer driver or the Rust harness because a peer stack lacks it.
If a peer does not implement a feature, do not instantiate the corresponding
test for that peer; record the gap in the `interop_*.rs` module documentation and
in the coverage matrix below. The Bumble BIP server and the Bumble/Zephyr HSP AT
engines that previously lived here were removed for this reason.

Controller, transport, and media-fixture shims are allowed. They exist only to
make the virtual link usable: HCI command emulation in `peer_common.py`, H4/PTY
bridging, SCO routing, SDP record registration required by the peer application,
and deterministic media sequences. They must not implement profile logic or
synthesize peer protocol behavior. If a peer needs an existing behavior exposed,
prefer a minimal upstream or configuration change over reimplementing the
profile in the harness.

## Parallelism

`Peer::spawn` gives every peer its own temporary socket, ready, result, and log
paths (`<pid>-<counter>`), and every peer process owns its own virtual
controllers, so the suites are isolated and can run with multiple test threads.
Run them with the default thread count for faster iteration; do not pass
`--test-threads=1` by default. CI runs them serially for stability. If a local
run fails and the failure looks timing- or pacing-related, rerun that suite or
test with `--test-threads=1` to rule out CPU contention.

## Shared test suite

The peer-independent test bodies live under
`testing/bt-classic-interop-tests/tests/support/interop_suite/`. They are split
by direction: `source.rs` (our A2DP source), `sink.rs` (our A2DP sink),
`transactions.rs` (raw AVDTP), and `ertm.rs` (raw L2CAP ERTM), with shared
session, assertion, and codec-configuration helpers in `session.rs`,
`assertions.rs`, and `config.rs`. `mod.rs` holds the `Backend` capability
description and the test macros. Each `interop_*.rs` file declares a `Backend`
(encryption requirements, optional result fields, optional peer events, and
expected protocol errors) and instantiates the subset of the suite that peer
implements. A test for an unsupported feature is not generated at all, so it
cannot silently pass; the module documentation in each `interop_*.rs` file
records why it is absent.

The suite asserts Rust-side behavior everywhere (state machines, PCM
statistics, counters, and application events). Peer-side assertions are layered
on only where the peer reports the relevant field or event.

Profile action application, deferred L2CAP/SCO queues, and `CoreEvent`
normalization live in the `bt-classic-tests` library target
(`testing/bt-classic-tests/src/support/`). The live harnesses in this crate call
that shared code so they cannot drift from the simulated suite; only the
transport loops and peer-specific setup remain here.

Coverage matrix (`yes` means the suite test is generated for that peer):

| Suite test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our source streams to the peer sink | yes | yes | yes |
| Our source streams over an encrypted link | yes | yes | yes |
| Our source retries after `SecurityRequired` | yes | yes | yes |
| Our sink connects to a peer source | yes | yes | yes |
| A peer source streams to our listening sink | yes | yes | yes |
| A peer source drives suspend/resume/close | yes | yes | yes |
| A peer source reconfigures our sink | no | yes | yes |
| A peer source aborts our sink | no | yes | yes |
| Our sink connects to an encrypted source | yes | yes | yes |
| Our source suspend/resume/close | yes | yes | yes |
| Our source connects directly to a sink | yes | yes | yes |
| Our sink connects directly to a source | yes | yes | yes |
| Our source skips an incompatible sink endpoint | yes | yes | yes |
| Our sink skips an incompatible source endpoint | no | yes | yes |
| RTP header configuration knobs | no | yes | yes |
| Maximum media packet size | no | yes | yes |
| Raw `GetConfiguration`/`Reconfigure`/`Abort` | no | yes | yes |
| `SetConfiguration` rejection | no | yes | yes |
| `Reconfigure` rejection | no | yes | no |
| Raw L2CAP ERTM (3 tests) | no | yes | no |
| Peer ERTM MTU / FCS configuration (2 tests) | no | yes | no |
| Our HID host connects to a peer HID device | no | yes | yes |
| Our HID device accepts a peer HID host | no | yes | yes |
| A peer PBAP client pulls from our PSE | no | yes | yes |
| Our PBAP client pulls from a peer PSE | no | no | yes |
| Our MAP MAS client lists messages from a peer MSE | no | no | yes |
| Our MAP MAS server serves a peer MCE | no | no | yes |
| PAN/BNEP, all four role directions | no | yes | no |

PAN/BNEP runs against BTstack in both directions: our PAN user discovers and
connects to a BTstack NAP or GN, and our NAP or GN accepts a BTstack PAN user.
Each session exchanges general, source-only, destination-only, and fully
compressed frames, one larger frame, both filter-request directions, and a
link teardown. ACL-MTU fragmentation stays covered by the in-process suite
because the shared live host reassembles L2CAP SDUs into a 672-octet buffer and
the virtual controller does not fragment HCI ACL packets. Bumble and Zephyr
do not expose a native PAN role. The in-process `bt-classic-tests` suite
(`stack_pan.rs`) covers the profile in depth.

The raw ERTM tests keep the cross-implementation canaries: the baseline exchange,
our retransmission path after a dropped outbound fragment, acceptance of the
peer's retransmissions, adaptation to the peer's smaller MTU, and FCS negotiation
against a peer that omits the option. The full loss, duplicate, reordering,
corruption, truncation, and hard-disconnect matrix lives in the in-process
`bt-classic-tests` suite (`stack_ertm_reliability.rs`), which drives two stacks
with an explicit clock and no external processes.

Sink-side media impairment (reordering, loss, malformed RTP/SBC, jitter, and
PCM ring overrun/underrun), source-side PCM ring behaviour, and the media flush
timeout are also asserted in-process. Those tests exercise our parser, jitter
window, and pacing logic; a live peer adds no independent protocol behavior.

The `--acl-mtu` peer option remains available for ad-hoc controller-fragment
checks. ACL-MTU fragmentation is asserted in-process for ERTM, A2DP, and RFCOMM,
so the default suite does not instantiate a live ACL-fragmentation test.

### Peer-side configuration

The harness also varies what the independent stack advertises. These knobs are
not faults; they check that our stack behaves correctly when the peer's
implementation configuration differs from the usual one.

- `--acl-mtu N` (all peers) limits the controller's advertised ACL payload.
  It remains available for ad-hoc peer-host checks; the default suite covers
  ACL fragmentation in-process instead.
- Bumble's `--rfcomm-l2cap-mtu N` changes the receive MTU of its RFCOMM
  multiplexer channel. `our_rfcomm_client_survives_a_small_peer_l2cap_mtu` uses
  96 octets, which forces our RFCOMM session to shrink its frames from the
  configured 127 octets; the peer's own echo verifies that both sides agree.
- BTstack's `--ertm-mtu N` and `--ertm-fcs 0|1` change the raw ERTM service's
  local MTU and FCS option. `our_ertm_channel_uses_a_small_peer_mtu` pins a
  500-octet peer MTU, and `our_ertm_channel_survives_a_peer_without_fcs` proves
  interoperability with a peer that requests no FCS.
- BTstack's `--hfp-audio` asks the HFP peer to exchange CVSD or mSBC SCO
  payloads. `PeerTuning::hfp_audio()` supplies it; the feature is off by default.
- BTstack's `--pan-destination nap|gn` selects the destination role a PAN user
  requests in its BNEP setup frame. `PeerTuning::pan_destination()` supplies it
  when the Rust side accepts that PAN user as a NAP or GN.
- Zephyr's `--transport l2cap|rfcomm` selects the PBAP/MAP OBEX bearer.
  `PeerTuning::rfcomm_transport()` supplies `rfcomm`.
- Bumble's `--local-name NAME` sets the name its controller returns, and
  `--name-delay-ms N` postpones the LMP name response so the cancellation test
  is deterministic. `PeerTuning::name_delay_ms(N)` supplies the delay.

Zephyr's L2CAP MTUs are Kconfig values compiled into the image
(`CONFIG_BT_L2CAP_TX_MTU`, `CONFIG_BT_BUF_ACL_RX_SIZE`).
`build-interop-zephyr.sh` accepts `ZEPHYR_L2CAP_TX_MTU`, `ZEPHYR_ACL_RX_SIZE`,
and `ZEPHYR_ACL_TX_SIZE` overrides; build into a separate `ZEPHYR_BUILD`
directory and run with `BT_INTEROP_ZEPHYR_BINARY` pointing at that image when a
Zephyr-side size variation is required. The default suite does not vary the
runtime ACL MTU because fragmentation is asserted in-process.

The gaps are deliberate:

- Bumble's peer has no `source-reconfigure`, `source-abort`, or `signaling`
  scenario, no second source endpoint, and no ERTM role. Its sink does not report
  the first-RTP/max-packet fields or send a delay report.
- Zephyr's Reconfigure rejection test is absent because Zephyr's host crashes
  when the AVDTP signaling channel is torn down while a stream is still Open.
  Zephyr validates the SetConfiguration parameters and that test runs; BTstack
  covers the Reconfigure rejection path. The Zephyr peer also has no raw L2CAP
  ERTM role, so the ERTM tests remain BTstack-only.
- BTstack is currently the only peer whose raw ERTM service can be driven by the
  suite. Bumble and Zephyr expose A2DP only.
- BTstack and Zephyr implement HID host/device roles, so both HID directions
  run against both peers. The tests cover SDP discovery, both L2CAP channels,
  an input report from the device, SET_REPORT and GET_REPORT, the boot/report
  protocol exchange, and teardown. Zephyr's HID servers require an encrypted
  link, so its suite secures the ACL first.
- BTstack provides a PBAP client and Zephyr implements both PBAP roles. Both
  live directions run against Zephyr: a peer PCE pulls from our PSE and our PCE
  pulls from a peer PSE. BTstack still covers its PCE against our PSE. BTstack
  has no PBAP server, so the BTstack suite omits the reverse direction.

Bumble-only coverage for the narrowband (16-block/4-subband) sink and AVDTP
signaling fragmentation remains in `interop_bumble.rs`. Zephyr-only coverage for
a peer-initiated direct-connect source remains in `interop_zephyr.rs`.

## RFCOMM

Every peer in this harness implements RFCOMM, so each `interop_*.rs` file also
runs shared tests from `support/rfcomm.rs`:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our client connects to the peer server | yes | yes | yes |
| Our server accepts a peer client | yes | yes | yes |
| Our client works with a 96-octet peer L2CAP MTU | yes | no | no |

Both directions open server channel `3` directly (no SDP query), exchange a
deterministic 512-byte payload (8 × 64 bytes, passed through `--packets`), check
the peer's echo byte-for-byte, then close the DLC and the multiplexer. The tests
verify the peer's own `rfcomm_open`, `rfcomm_bytes_received`,
`rfcomm_bytes_sent`, and `rfcomm_valid` result fields in addition to the Rust
session's events.

The RFCOMM tests deliberately keep the peer alive until the Rust side has closed
the DLC and the multiplexer, so the peer's supervisor must not exit as soon as
the DLC closes. The test harness keeps pumping the HCI link while waiting for
the peer process, which is what lets a deferred `L2CAP Disconnection Request`
reach the peer.

The 96-octet peer L2CAP MTU case remains a Bumble-only peer-configuration
canary: the peer's own echo verifies that both sides agree on the shrunken
frames. The in-process RFCOMM suite covers small ACL fragments, a small peer
L2CAP MTU, malformed frames, and link loss through `Disconnection Complete`.

## SPP

Only BTstack implements SPP among the pinned peers. The BTstack suite runs both
directions through `support/spp.rs`:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our client discovers the peer SPP record and exchanges data | no | yes | no |
| Our server accepts a peer SPP client and exchanges data | no | yes | no |

Both directions publish or discover the Serial Port service (`0x1101`) through
SDP and open RFCOMM server channel `3`. The Rust side exchanges the same
deterministic 512-byte payload used by the RFCOMM suite; the peer verifies the
payload and echo, and reports `spp_channel`, `spp_valid`, `rfcomm_open`,
`rfcomm_bytes_received`, `rfcomm_bytes_sent`, and `rfcomm_valid`. The Rust
client also checks the server channel reported by `SppEvent::Connected`.

Bumble and Zephyr expose RFCOMM but no SPP profile implementation, so their
suites continue to cover the shared RFCOMM harness instead of reimplementing SPP
inside a peer driver.

## MAP

Zephyr v4.5 implements both MAP roles. The Zephyr suite runs both directions
over L2CAP and over the RFCOMM OBEX bearer:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our MAS client discovers a peer MSE and walks the mailbox | no | no | yes (L2CAP + RFCOMM) |
| Our MAS server accepts a peer MCE and serves the mailbox | no | no | yes (L2CAP + RFCOMM) |
| Our MNS server receives a peer MSE event report | no | no | yes (RFCOMM) |

Our client discovers Zephyr's MAS record, navigates to `telecom/msg/inbox`,
pulls the folder listing and a message listing, downloads a bMessage, registers
notifications, changes a message status, uploads a message, updates the inbox,
and disconnects. Zephyr's MCE client runs the same sequence against our MAS
server. Both directions negotiate ERTM on the OBEX L2CAP channel and require an
encrypted link because Zephyr's GOEP server demands `BT_SECURITY_L2`. The
RFCOMM variants use the RFCOMM-only server facade and a shared `RfcommSession`;
the peer selects the bearer with `--transport rfcomm` (from
`PeerTuning::rfcomm_transport()`) and still requires an encrypted link.

Zephyr's MSE also acts as a MAP MNS client: it discovers our MNS record, opens
the OBEX RFCOMM channel, and sends an event report that our MNS server receives.
This is the reverse of the in-process notification test and gives the MNS path
live coverage in one direction.

Bumble and BTstack have no MAP implementation in the pinned peers. The
in-process `stack_map`, `stack_map_rfcomm`, and `stack_map_notification` suites
cover both MAS bearers, both roles, and MNS event reports.

## HSP

Only BTstack implements HSP natively. Each `interop_btstack.rs` file runs the two
shared tests from `support/hsp.rs`:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our Headset connects to the peer Audio Gateway | no | yes | no |
| Our Audio Gateway accepts the peer Headset | no | yes | no |

Both directions exercise SDP discovery, the RFCOMM service-level connection,
`RING`, `AT+CKPD`, `AT+VGS`/`AT+VGM`, SCO establishment, PCM flow, and teardown.
BTstack routes raw SCO payloads over HCI, so the peer verifies the deterministic
PCM sequence in both directions.

Bumble and Zephyr do not provide an HSP implementation, so the harness does not
run HSP tests against them. Implementing the AT state machine inside a peer
driver would compare our profile against our own code rather than against the
peer stack.

Known peer differences:

- BTstack's HSP Audio Gateway record does not advertise
  `RemoteAudioVolumeControl` (attribute `0x0302`), so the Headset test expects no
  volume-control capability from that peer.
- BTstack's HSP parsers accept one AT line per RFCOMM packet. The shared
  Audio Gateway test waits for the peer's answer before sending gain changes so
  back-to-back lines cannot be coalesced into one RFCOMM frame.
- The BTstack peer defines `ENABLE_SCO_OVER_HCI` and uses the public SCO packet
  API. HSP does not gate L2CAP on security, so BTstack does not query remote
  features automatically; the peer requests them on ACL connection complete so
  the SCO payload length is known before the audio link is set up.

## HFP

All three peers implement HFP in both roles. Each `interop_*.rs` file runs the
four shared tests from `support/hfp.rs`:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our Hands-Free unit connects to the peer Audio Gateway (CVSD) | yes | yes | yes |
| Our Audio Gateway accepts the peer Hands-Free unit (CVSD) | yes | yes | yes |
| Our Hands-Free unit negotiates mSBC with the peer Audio Gateway | yes | yes | yes |
| Our Audio Gateway negotiates mSBC with the peer Hands-Free unit | yes | yes | yes |

Both directions exercise SDP discovery, the SLC (`AT+BRSF`, `AT+BAC`,
`AT+CIND=?`/`?`, `AT+CMER`, `AT+CHLD=?`, and the optional `AT+CLIP`/`AT+CCWA`/
`AT+NREC`/`AT+CMEE` steps), an incoming call (`RING`, indicators, and `ATA`),
volume reports, SCO/eSCO establishment, and teardown. Bumble and BTstack
transport the deterministic PCM sequence in both directions, so their CVSD
tests validate the facade's PCM rings and pacing over a live SCO link. The
BTstack peer gates payload exchange behind `--hfp-audio` (rendered from
`PeerTuning::hfp_audio()`) so the negotiation-only assertions remain available.
Zephyr's HFP integration exposes the audio link's control plane but not a
host-side SCO payload path, so its tests assert the link state and leave PCM
coverage to Bumble and BTstack.

The mSBC tests advertise CVSD and mSBC, assert
`AudioConnected { codec: Msbc }` and the peer's reported `hfp_codec=msbc`, and
then tear down. On BTstack they also exchange PCM: the peer encodes the 16-bit
fixture with `hfp_msbc_encode_audio_frame` and decodes our frames with
`btstack_sbc_decoder_process_data` in `SBC_MODE_mSBC`. The fixture is 960
interleaved `i16` samples (8 packets × 120 samples) following
`((i % 32) - 16) * 1000`. mSBC is lossy, so the Rust side asserts the decoded
sample count and non-silence rather than sample-for-sample equality. Zephyr's
mSBC tests remain negotiation-only. `PeerOptions::wideband` (rendered as
`--wideband` on the peer command line) enables wideband mode. Our Audio
Gateway publishes the HFP Audio Gateway service record and listens on RFCOMM
channel `3`; our Hands-Free unit discovers the peer Audio Gateway's advertised
channel through SDP. Our Hands-Free unit also publishes its own HFP record so the
Zephyr Audio Gateway's SDP query succeeds. Wideband sessions advertise HFP 1.6,
because older profile versions do not carry codec negotiation.

### A2DP-to-HFP profile switch

The combined peer roles put one A2DP role and one HFP role behind a single ACL
link:

| Role | A2DP peer | HFP peer | Rust side |
| --- | --- | --- | --- |
| `a2dp-hf` | sink | Hands-Free unit | A2DP source + HFP Audio Gateway |
| `a2dp-ag` | sink | Audio Gateway | A2DP source + HFP Hands-Free unit |
| `a2dp-source-ag` | source | Audio Gateway | A2DP sink + HFP Hands-Free unit |

The first two roles share the Rust-side A2DP source harness in
`support/a2dp_hfp.rs`. The full reverse (`a2dp-source-ag`) uses the separate
`support/a2dp_sink_hfp.rs`: the peer pages us, discovers our Audio Sink record,
and drives the stream, while our Hands-Free unit opens the SLC over the same
link. A fourth combination (peer source + Hands-Free unit, Rust sink + Audio
Gateway) is not implemented.

The tests stream eight RTP packets, suspend the AVDTP stream, open the HFP
SLC, ring/answer, run the call, hang up, resume A2DP, and then close the HFP
SLC while media is flowing again. In the source-sided roles our Audio Gateway
or Hands-Free unit initiates the SLC; in the full reverse the peer Audio
Gateway rings as soon as our Hands-Free unit opens it. The peer source resumes
A2DP only after the SLC is released, not after SCO audio ends. Bumble exchanges
CVSD PCM in both directions for all three roles. BTstack and Zephyr assert the
mSBC negotiation and audio link in every role but expose no host-side SCO PCM
path here, so PCM coverage remains Bumble-only. The Zephyr full reverse runs
over an encrypted link and uses the wider sink SBC configuration its source
encoder requires.

Known peer differences:

- BTstack must be built with `ENABLE_HFP_WIDE_BAND_SPEECH`. The build script
  rebuilds objects when `btstack/btstack_config.h` changes. The peer's Audio
  Gateway leaves the in-band ring-tone feature disabled, because BTstack would
  otherwise open a CVSD SCO link before the call is answered and block a later
  mSBC negotiation.
- Zephyr needs `CONFIG_BT_HFP_HF_CODEC_NEG`/`_CODEC_MSBC` and the matching AG
  options. Its Audio Gateway only advertises codec negotiation when the
  application supplies a `.codec` callback.
- Zephyr strips wideband and codec-negotiation features from an SDP record whose
  profile version is 1.5 or older, so wideband sessions advertise HFP 1.6.
- BTstack and Zephyr use the legacy `Setup Synchronous Connection` command even
  for transparent-codec links. `peer_common.py` maps a transparent voice setting
  onto an LMP eSCO request so the Rust side sees an eSCO link.
- Bumble's controller reports zero eSCO packet lengths, so BTstack's
  `hci_get_sco_packet_length_for_connection` returns a 3-byte header. The peer
  falls back to a 60-byte HFP payload and sends `Write Synchronous Flow Control
  Enable` itself before exchanging audio, because the controller does not
  advertise the command during initialization.
- Zephyr's HFP implementation parses only one AT command per RFCOMM frame. The
  HFP engine therefore emits one complete AT line per frame and never appends a
  second line behind a frame that is still waiting for RFCOMM credits.
- HFP responses and unsolicited results use `<CR><LF>` framing; AT commands end
  with a lone `<CR>`. Zephyr's Hands-Free parser requires the CRLF form.
- `HfpConfig` raises the RFCOMM information-field size to 512 bytes because the
  `+CIND` indicator list does not fit in the generic 127-byte default.
- Zephyr's HFP Audio Gateway resets its internal call-setup indicator after the
  application's `connected` callback returns. The peer therefore defers
  `bt_hfp_ag_remote_incoming` to a work item and disables in-band ringing.
- BTstack reports CVSD PCM byte counts and mSBC PCM sample counts; Zephyr
  reports the call and audio-link state but no PCM counts.

## HID

BTstack and Zephyr implement both HID roles. Each HID suite runs the two tests
in `support/hid.rs`:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our HID Host connects to the peer HID Device | no | yes | yes |
| Our HID Device accepts the peer HID Host | no | yes | yes |

Our Host discovers the peer's keyboard SDP record, opens the control and
interrupt channels, receives the device's input report, sends SET_REPORT for
the LED report, and reads the input report back with GET_REPORT. Our Device
advertises a boot keyboard record, sends an input report, answers SET_REPORT
with a handshake, and serves GET_REPORT. The peer reports its own connection,
report, handshake, and GET_REPORT observations.

BTstack restores `HID_HOST_CONNECTION_ESTABLISHED` only after the
SET_REPORT_RESPONSE callback returns, so the peer issues GET_REPORT from a short
timer. The HID Device also sends an input report as soon as its channels open,
which can precede our Host's SDP discovery; the host deliberately drops
pre-discovery HIDP data because the report-ID declaration is not known yet.

Zephyr's HID host and device L2CAP servers require `BT_SECURITY_L2`, so both
Zephyr tests start the peer with `--encrypt` and secure the ACL first. Zephyr's
SDP server has a 200-byte data MTU, so the peer advertises a compact report
descriptor; the Rust host's HID discovery requests the full optional HID
attribute range, and a larger descriptor pushes the record over one response.

## PBAP

BTstack provides a Phonebook Access Client and Zephyr implements both PBAP
roles. The live suite runs the shared PBAP scenarios over each bearer the peer
supports:

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| A peer PBAP client pulls from our PSE | no | yes (L2CAP) | yes (L2CAP + RFCOMM) |
| Our PBAP client pulls from a peer PSE | no | no | yes (L2CAP + RFCOMM) |

The peer PCE (BTstack or Zephyr) discovers our `PSE_RECORD` through SDP, opens
OBEX over L2CAP in ERTM, queries the phonebook size, pulls the aggregate
phonebook, navigates `telecom` and `telecom/pb` with SETPATH, pulls a vCard
listing, pulls one vCard, and disconnects. The peer verifies the size, the
phonebook and vCard contents, and both listing entries. Our side checks the
request sequence, including the five SETPATH requests that the clients emit
while returning to the root and walking each folder.

Our PCE discovers Zephyr's PSE record, opens the same ERTM channel, and runs
the same sequence against Zephyr's deterministic database. Both Zephyr PBAP
tests require an encrypted link because its GOEP transport requires
`BT_SECURITY_L2`; the peer and our client negotiate SRM on the L2CAP bearer.
The RFCOMM variants select `BearerPreference::RfcommOnly`, discover the RFCOMM
channel from the PSE record, and use the RFCOMM-only PSE facade and a shared
`RfcommSession`. Zephyr assigns the PBAP PSE channel dynamically and still
advertises a zero GOEP L2CAP PSM in RFCOMM-only mode because its PSE record is
internal to the stack; the client's bearer preference ignores the PSM.

BTstack advertises a small OBEX maximum packet length on this bearer. The
interop fixture uses a compact listing so the response fits one packet; a real
PSE streams larger listings with `Continue` responses. The in-process
`stack_pbap` suite covers both PBAP roles with small fixtures.

## Bumble

`bumble_peer.py` (with its implementation split across `peers/bumble/`) is a
pure-Python A2DP source/sink, RFCOMM peer, HFP Audio
Gateway/Hands-Free unit, AVRCP target/controller, and combined A2DP sink plus
HFP Hands-Free (`--role a2dp-hf`) or Audio Gateway (`--role a2dp-ag`), or A2DP
source plus Audio Gateway (`--role a2dp-source-ag`). It also sets a known local
name (`--local-name`, default `bt-classic Bumble name peer`) so the GAP remote
name tests can assert the controller's `LMP_NAME_RES`. It does not provide HSP,
SPP, or BIP: Bumble has no implementation of those profiles.

The Bumble-only GAP tests cover `Host::remote_name`: our host discovers the
peer's local name, the device cache retains it across a disconnect, and a
cancelled request is followed by a successful retry. `--name-delay-ms` delays
the controller's LMP name response so the cancellation path is deterministic;
the shim only holds the response, it does not change the protocol.
Install it with:

```sh
testing/bt-classic-interop-tests/scripts/install-interop-bumble.sh
```

Run the Bumble suite from the repository root:

```sh
BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
BT_INTEROP_PEER="$PWD/testing/bt-classic-interop-tests/interop/bumble_peer.py" \
    cargo test -p bt-classic-interop-tests --test interop_bumble -- --ignored
```

## BTstack

`btstack/btstack_peer.c` is a classic-only A2DP source/sink, RFCOMM
server/client, SPP server/client, HSP Audio Gateway/Headset, HFP Audio
Gateway/Hands-Free unit with optional CVSD/mSBC SCO payload exchange, PBAP
client, HID host/device, PAN user (`--role panu`), NAP (`--role nap`), GN
(`--role gn`), combined A2DP sink plus HFP Hands-Free (`--role a2dp-hf`) or
Audio Gateway (`--role a2dp-ag`), A2DP source plus Audio Gateway
(`--role a2dp-source-ag`), and raw L2CAP ERTM server built on BlueKitchen
BTstack.
`btstack_peer.py` (with its supervisor in `peers/btstack/`) runs it behind a PTY
and bridges its H4 transport to a Bumble virtual BR/EDR controller.
Bumble supplies only the controller/link emulation here; SDP, AVDTP, RTP, SBC,
RFCOMM, SPP, BNEP, and ERTM on the peer side are BTstack.

Build the peer with:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-btstack.sh
```

The script clones the pinned BTstack commit into
`testing/bt-classic-interop-tests/interop/.btstack-src/` and writes
`testing/bt-classic-interop-tests/interop/.btstack-build/btstack_peer`. Those
directories are git-ignored. Run the suite from the repository root:

```sh
    BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
    BT_INTEROP_PEER=$PWD/testing/bt-classic-interop-tests/interop/btstack_peer.py \
        cargo test -p bt-classic-interop-tests --test interop_btstack -- --ignored
```

`BT_INTEROP_BTSTACK_BINARY` overrides the peer binary path. The BTstack suite
reuses the Bumble virtual controllers, so install Bumble as well.

Scenarios:

- `stream`: stream until the requested number of RTP packets.
- `lifecycle`: record Start/Suspend/Close from our source.
- `source-lifecycle`: the BTstack source suspends, resumes, and closes the
  stream against our sink.
- `source-reconfigure`: the BTstack source suspends, reconfigures the sampling
  frequency, resumes, and then disconnects.
- `source-abort`: the BTstack source aborts the stream mid-flight.
- `acceptor`: wait for our sink to discover, configure, and start the stream.
  This is the reverse-direction test: our sink drives SDP and AVDTP while the
  BTstack source accepts. The fixed-width 16-bit AVDTP PSM in our SDP record is
  what makes BTstack's SDP client accept the record; there is currently no
  BTstack-initiated peer scenario in the suite.
- `multi-endpoint`: expose an incompatible AAC endpoint before the SBC endpoint
  in either role, so our source and sink must discover past it.
- `signaling`: a sink that accepts AVDTP transactions but expects no media. Our
  side drives `GetAllCapabilities`, `GetConfiguration`, `Reconfigure`, and
  `Abort` directly against BTstack's endpoint state machine.
- `pbap-session`: the peer PCE pages our PSE, discovers the PSE record, and
  runs the size/phonebook/folder/listing/vCard sequence. Zephyr's PSE also
  serves our PCE the same sequence.
- `pan-session`: a PAN role registers its BNEP service and SDP record, opens or
  accepts the BNEP channel, and exchanges the deterministic frame and filter
  sequence described below.

`--role rfcomm-server` registers RFCOMM server channel `3` and lets our client
open the multiplexer and DLC. `--role rfcomm-client` pages the Rust host and
opens channel `3` against our listening server. In both roles the peer verifies
the payload, echoes it back, and reports the byte counts; the Rust side closes
the DLC and multiplexer afterwards.

`--role spp-server` registers RFCOMM server channel `3`, publishes the Serial
Port SDP record, and lets our SPP client discover it. `--role spp-client` pages
the Rust host, queries its SPP record through SDP, opens the discovered RFCOMM
channel, and reports `spp_channel`. Both SPP roles use the same deterministic
payload and echo validation as the RFCOMM roles and additionally report
`spp_valid`.

`--role panu` registers BTstack's PAN User service and pages the Rust host with
`bnep_connect`; `--pan-destination nap|gn` selects the destination UUID used in
the setup request. `--role nap` and `--role gn` register the matching BNEP
service and SDP record and accept the Rust PAN user. All three PAN roles send
eight Ethernet frames that cover the general, source-only, destination-only,
and fully compressed BNEP headers and one larger 640-octet payload, request an
IPv4-only network-type filter and a multicast range, validate every frame the
Rust side returns, and report `pan_role`, `pan_frames_sent`,
`pan_frames_received`, `pan_bytes_received`, `pan_net_filter_sent`,
`pan_multicast_filter_sent`, and `pan_valid`. Linux/BlueZ and BTstack resolve a
compressed header's omitted destination from the local BD_ADDR and its omitted
source from the remote BD_ADDR; the peer uses bytes from the link endpoints to
force each form.

`--role hfp-ag` and `--role hfp-hf` register BTstack's HFP roles. With
`--hfp-audio` they also exchange deterministic SCO payloads: CVSD bytes use the
same `(i * 3) & 0xff` sequence as HSP, and mSBC uses BTstack's encoder/decoder
with the shared 16-bit fixture. Without the flag the peer stops at the audio
link's control plane, which is what the combined A2DP-to-HFP tests use.

`--role ertm` runs a raw L2CAP Enhanced Retransmission Mode server instead of
an A2DP profile. It registers a private PSM, accepts our outbound ERTM channel,
echoes every SDU it receives, and sends a deterministic SDU sequence of its
own. `--ertm-mtu` and `--ertm-fcs 0|1` vary the service's local MTU and FCS
option. The ERTM tests use it because BTstack's A2DP media channel is basic-mode
L2CAP, so A2DP alone cannot exercise ERTM between the two stacks. The role
reports `sdus_sent`, `bytes_sent`, `sdus_received`, `bytes_received`, and
`valid` in its result file.

Known Abort finding: BTstack sends an Abort Accept response even though the
AVDTP specification describes Abort as unacknowledged. Our `Session` has
already torn the stream down by then and treats the extra response as a
benign `BadState` protocol event, so the live test confirms the teardown on
both sides without requiring BTstack to change.

Known GetConfiguration finding: BTstack returns only the configured capability
bytes in a GetConfiguration Accept, with no SEIDs. That matches AVDTP 1.3 and
Bumble; the live test pins the response shape so a regression cannot silently
restore the older two-SEID body.

## Zephyr

`zephyr_peer.py` (with its supervisor and console parser in `peers/zephyr/`)
runs Zephyr's BR/EDR host on the `native_sim/native/64` board
as a normal Linux process. The peer application uses Zephyr's built-in A2DP,
RFCOMM, HFP, HID, PBAP, AVRCP, BIP, and MAP implementations. Zephyr has no SPP
profile, so the Zephyr suite exercises the shared RFCOMM harness instead. It
also exposes combined A2DP sink plus HFP Hands-Free (`a2dp-hf`) or Audio
Gateway (`a2dp-ag`), A2DP source plus Audio Gateway (`a2dp-source-ag`), both HID
roles (`hid-device`, `hid-host`), both PBAP roles (`pbap-client`,
`pbap-server`), both MAP roles (`map-mse`, `map-mce`), and the MAP MNS path.
PBAP and MAP select the OBEX bearer with `--transport l2cap|rfcomm` (default
`l2cap`).
It connects to the harness over an
HCI H4 Unix socket, so no root, kernel module, `/dev/vhci`, emulator, or hardware
is required. Bumble still supplies both virtual controllers: one is served to the
Rust stack and the other to Zephyr over `--bt-dev=<socket>`.

Build the pinned Zephyr app with:

```sh
testing/bt-classic-interop-tests/scripts/build-interop-zephyr.sh
```

The script creates `testing/bt-classic-interop-tests/interop/.zephyr-venv/`,
clones the pinned Zephyr release tag into
`testing/bt-classic-interop-tests/interop/.zephyr-src/` and verifies that it is
at the pinned commit, builds with the host toolchain into
`testing/bt-classic-interop-tests/interop/.zephyr-build/`, and writes
`testing/bt-classic-interop-tests/interop/.zephyr-build/zephyr/zephyr.exe`.
Those directories are git-ignored. If the workspace is already at the wrong
revision, the script fails with the exact commands needed to re-pin it.

Run the suite from the repository root:

```sh
BT_INTEROP_PYTHON="$PWD/testing/bt-classic-interop-tests/interop/.interop-venv/bin/python" \
BT_INTEROP_PEER="$PWD/testing/bt-classic-interop-tests/interop/zephyr_peer.py" \
    cargo test -p bt-classic-interop-tests --test interop_zephyr -- --ignored
```

`BT_INTEROP_ZEPHYR_BINARY` overrides the built `zephyr.exe`. If the peer is
built as separate source/sink images, use
`BT_INTEROP_ZEPHYR_SOURCE_BINARY` and `BT_INTEROP_ZEPHYR_SINK_BINARY`.

Implemented scenarios:

- `stream`: our source streams to Zephyr's sink, and Zephyr's source streams to
  our sink.
- `lifecycle`: our source starts, suspends, resumes, and closes against
  Zephyr's sink.
- `source-lifecycle`, `source-reconfigure`, `source-abort`: Zephyr's source
  drives suspend/resume/reconfigure/abort against our sink.
- `acceptor`: Zephyr's source stays passive while our sink discovers and drives
  the stream.
- `direct-connect`: both roles open AVDTP without an SDP query.
- `multi-endpoint`: an incompatible MPEG-2/4 endpoint is registered before the
  SBC endpoint in either role, so our side must discover past it.
- `signaling`: a passive sink for raw AVDTP transactions and rejection tests.

`--role rfcomm-server` registers RFCOMM server channel `3`; `--role
rfcomm-client` waits for the Rust host to finish initialization, then pages it
and opens channel `3`. Both roles echo the deterministic payload and report
`rfcomm_open`, `rfcomm_bytes_received`, `rfcomm_bytes_sent`, and
`rfcomm_valid` through the normal `RESULT` lines.

`--role hfp-ag` registers Zephyr's HFP Audio Gateway and waits for our
Hands-Free unit; `--role hfp-hf` pages our Audio Gateway and drives Zephyr's
Hands-Free implementation. Both roles report `hfp_slc`, `hfp_ring`,
`hfp_answer`, `hfp_volume`, `hfp_audio`, and `hfp_valid`.

`--role avrcp-target` registers Zephyr's AVRCP target and its BIP Imaging
Responder; `--role avrcp-controller` pages our target and drives Zephyr's
cover-art controller through image properties, an image, and a linked
thumbnail. Both roles report `avrcp_connected`, `avrcp_bip_connected`, the
three BIP object flags, and `avrcp_valid`. The controller defers each follow-up
request to the system work queue because Zephyr's BIP client still owns the
response callback while the response handler runs.

The peer runs Zephyr with `--rt` so its timers track wall-clock time. The
application selects its role, scenario, addresses, packet target, and deadline
through environment variables set by the supervisor.

Zephyr-specific notes:

- Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`, so every Zephyr A2DP
  scenario authenticates and encrypts the link first. The tests start the peer
  with `Peer::spawn_encrypted`; plain `Peer::spawn` would leave Zephyr waiting
  for security. The `SourceHarness` path also secures the link when the backend
  sets [`Backend::REQUIRES_LINK_ENCRYPTION`]. Zephyr's AVRCP and BIP L2CAP
  servers have the same requirement, so the cover-art tests secure the link too.
- Zephyr's GOEP transport selects ERTM for the OBEX channel, and its L2CAP
  stack rejects our FCS option unless `CONFIG_BT_L2CAP_FCS` is enabled. The Zephyr
  peer image enables both, and the cover-art sessions open the OBEX channel in
  ERTM.
- Zephyr's RFCOMM OBEX DLC requires an N1 of at least 255 octets. The harness
  negotiates a 667-octet frame (the largest that fits the 672-octet L2CAP MTU)
  for PBAP and MAP over RFCOMM. Zephyr clients read the RFCOMM channel from
  either the primary or the additional protocol descriptor list, which matters
  for our dual-bearer records. RFCOMM PBAP/MAP sessions also require
  `BT_SECURITY_L2`, so the tests secure the link first.
- Zephyr's PBAP PSE record is internal to the stack, so its GOEP L2CAP PSM
  attribute stays at zero in RFCOMM-only mode. Our PCE selects
  `BearerPreference::RfcommOnly` and ignores the PSM. The MAP peer omits the PSM
  attribute from its own RFCOMM-only record.
- The live MAP MNS direction is a Zephyr MSE event report to our MNS RFCOMM
  server. The reverse would need an MCE-side MNS server and record in the peer
  application.
- Zephyr's SDP client uses a 64-byte L2CAP receive MTU. The SDP server now
  fragments Service Search Attribute responses with continuation state at
  attribute boundaries, so Zephyr-initiated source scenarios work normally.
- The pinned Zephyr v4.5.0 includes the two 64-bit `native_sim` fixes that the
  harness previously carried as patches: `br_sig_pool` now sizes its net_buf
  user data from `CONFIG_BT_CONN_TX_USER_DATA_SIZE`, and the userchan read frame
  is sized from `BT_BUF_RX_SIZE`. Re-check harness workarounds when moving the
  pin.

## AVRCP

Bumble, BTstack, and Zephyr all implement AVRCP, so their `interop_*.rs` files
run the two shared control-plane tests from `support/avrcp.rs`. Zephyr's
classic host also has both AVRCP 1.6 cover-art roles.

| Test | Bumble | BTstack | Zephyr |
| --- | --- | --- | --- |
| Our Controller drives the peer Target | yes | yes | yes |
| Our Target serves the peer Controller | yes | yes | yes |
| Our Controller fetches cover art from the peer | no | no | yes |
| Our Target serves the peer cover-art client | no | yes | yes |

Both control-plane directions cover SDP discovery, the AVCTP control channel,
unit and subunit information (BTstack and Zephyr), capability queries, play
status, passthrough operations, absolute volume, a registered volume
notification and its `CHANGED_STABLE` update, and teardown. The Controller-side
test also reads now-playing metadata from both peers; the Target-side test
answers the peer Controller's metadata query from `TargetConfig`.

BTstack and Zephyr cover the AVRCP browsing channel in both directions: SDP
discovery of the browsing PSM (BTstack), an ERTM L2CAP channel,
`SetBrowsedPlayer`, and `GetTotalNumberOfItems`. Their browsing services are
registered at L2CAP security level 2, so browsing-enabled sessions authenticate
and encrypt the ACL link before AVRCP starts, and the profile uses ERTM for the
browsing channel. Zephyr's browsing MTU is 339 and it rejects a larger peer
receive MTU, so the live harness advertises 339 in both directions. Bumble has
no browsing-channel implementation, so its tests run unencrypted and
control-only.

BTstack and Zephyr implement parts of AVRCP 1.6 cover art (BIP Image Pull over
OBEX). Bumble has no BIP/OBEX implementation, so its suite does not run cover
art:

- BTstack implements the cover-art *client* (`ENABLE_AVRCP_COVER_ART`) but no
  BIP responder. Our Target advertises its cover-art PSM in the AVRCP record's
  additional protocol descriptor list, and the BTstack client discovers it,
  opens an ERTM OBEX channel, and fetches the same three objects.
- Zephyr implements OBEX/GOEP, BIP Image Pull in both roles, and both AVRCP
  cover-art roles. Its AVRCP and BIP L2CAP servers require `BT_SECURITY_L2`,
  its GOEP transport selects ERTM, and its L2CAP stack needs
  `CONFIG_BT_L2CAP_FCS` to accept our FCS option. Both directions therefore
  authenticate and encrypt the ACL link and open the OBEX channel in ERTM.

The peers are spawned as `--role avrcp-target` and `--role avrcp-controller`
with the `avrcp-session` or `avrcp-cover-art` scenario. As with HFP, the Rust
side brings up the ACL link; the peer Target waits for it, and the peer
Controller starts AVRCP when the link is reported complete. Browsing-enabled
and cover-art sessions pass `--encrypt` to the peer and run SSP before starting
AVRCP. Zephyr validates the five-octet UNIT_INFO and SUBUNIT_INFO operand block
and the unit subunit type, so the shared controller sends the same shape that
BTstack uses.

## Encryption

The Rust tests can authenticate and encrypt the link before A2DP starts by
spawning the peer with `Peer::spawn_encrypted` (passed through as `--encrypt`).
Bumble's virtual controller implements only LE encryption, so both peer scripts
emulate the BR/EDR `Set Connection Encryption` command and mirror the resulting
encryption change to the independent host. In this mode the BTstack peer
auto-accepts SSP; Bumble's own host already accepts it through its default
pairing delegate.

The controller-side security contract (rejecting encryption before
authentication, key-size transitions, disabling and re-enabling encryption,
and timeout/failure handling) is asserted in-process by `bt-classic-tests`.
BTstack sends its own `Set Connection Encryption` as soon as authentication
completes, so the shared `secure_link` helper retries `WouldBlock` when an
explicit Rust request overlaps that peer-initiated procedure. The existing
encrypted A2DP tests cover that path end to end.

## Environment

- `BT_INTEROP_PYTHON` — Python interpreter with Bumble installed.
- `BT_INTEROP_PEER` — Python driver script (`bumble_peer.py`,
  `btstack_peer.py`, or `zephyr_peer.py`).
- `BT_INTEROP_BTSTACK_BINARY` — optional BTstack peer binary override.
- `BT_INTEROP_ZEPHYR_BINARY` — optional Zephyr `zephyr.exe` override.
- `BT_INTEROP_ZEPHYR_SOURCE_BINARY` / `BT_INTEROP_ZEPHYR_SINK_BINARY` —
  optional per-role Zephyr image overrides.
- `BTSTACK_LOGLEVEL` — Python/Bumble log level for the BTstack driver.
- `ZEPHYR_LOGLEVEL` — Zephyr app log level for the Zephyr driver.
- `BUMBLE_LOGLEVEL` — Python/Bumble log level for the Bumble driver.
