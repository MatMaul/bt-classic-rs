//! Live A2DP interoperability tests against BlueKitchen BTstack.
//!
//! BTstack (`https://github.com/bluekitchen/btstack`) is an independent C
//! Bluetooth stack. Each test spawns `btstack_peer.py`, which builds a virtual
//! BR/EDR link out of two Bumble controllers: one serves the Rust stack over a
//! Unix socket, and BTstack's POSIX H4 transport is bridged to the other over a
//! PTY. Bumble supplies only the controller/baseband emulation; SDP, AVDTP,
//! RTP, and SBC on the peer side are all BTstack.
//!
//! These tests are `#[ignore]`d by default because they need Python, a pinned
//! Bumble installation, and a compiled BTstack peer. Prepare both with:
//!
//! ```text
//! bt-classic-tests/scripts/install-interop-bumble.sh
//! bt-classic-tests/scripts/build-interop-btstack.sh
//! ```
//!
//! Then run the tests:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=bt-classic-tests/interop/btstack_peer.py \
//!     cargo test -p bt-classic-tests --test interop_btstack -- --ignored --test-threads=1
//! ```
//!
//! `BT_INTEROP_BTSTACK_BINARY` overrides the built peer path, which defaults to
//! `<repo>/.btstack-build/btstack_peer`.
//!
//! The assertions are semantic, not byte-identical: AVDTP lifecycle, RTP
//! sequence/timestamp progression, SBC frame counts, and decoded non-silent
//! PCM. BTstack's SSRC, timestamps, pacing, and bitpool choices legitimately
//! differ from ours.
//!
//! ## Raw ERTM coverage
//!
//! BTstack's A2DP media channel is basic-mode L2CAP, so A2DP cannot exercise
//! ERTM against it. The peer therefore also exposes a raw ERTM service on a
//! private PSM (`--role ertm`). Our stack opens an ERTM channel to it, exchanges
//! deterministic SDUs larger than the negotiated MPS in both directions, and
//! the tests deliberately drop I-frame fragments to prove that each stack's
//! retransmission path works against the other. BTstack reports its own SDU and
//! byte counts in the result file; the Rust side validates every payload.
//!
//! ### ERTM extended-features interoperability
//!
//! BTstack decides whether a peer supports ERTM by testing bit 3 (`0x08`) of
//! the L2CAP extended-features mask (`l2cap_ertm_mode` in `l2cap.c`, and its own
//! advertised mask is `0x28`), even though the Core specification assigns ERTM
//! to bit 0 and FCS to bit 2. `bt-classic-core` therefore advertises bit 0,
//! bit 2, and bit 3, and accepts the Extended Flow Specification option that
//! bit 3 implies. This is what lets BTstack accept our mandatory-ERTM channel.
//!
//! ## Reverse-direction coverage
//!
//! The reverse direction uses BTstack's passive A2DP source (the acceptor
//! scenario): our sink discovers the BTstack Audio Source record through SDP
//! and drives AVDTP. BTstack's SDP client requires the AVDTP PSM to be encoded
//! as a 16-bit integer (`de_element_get_uint16`); `bt-classic-core` now emits
//! fixed-width 16-bit protocol parameters, so that previous
//! `SDP_SERVICE_NOT_FOUND` blocker no longer applies. The peer does not
//! currently expose a BTstack-initiated A2DP scenario, so that path is not
//! exercised here; the suite drives the acceptor path explicitly.
//!
//! ## AVDTP transactions and media statistics
//!
//! The `signaling` scenario keeps BTstack in the A2DP sink role without media
//! and lets the suite drive `GetAllCapabilities`, `GetConfiguration`,
//! `Reconfigure`, and `Abort` through a raw `Session`. This covers the
//! transaction paths that the streaming tests never issue. It also pins the
//! wire format of the GetConfiguration response: AVDTP carries only the
//! configured capability list, with no SEIDs (BTstack and Bumble agree).
//!
//! The `inject` scenario makes BTstack send a deterministic media script with
//! reordering, forward sequence/timestamp gaps, and malformed RTP and SBC
//! packets (bad version, payload type, truncated header, bad SBC sync word,
//! fragmented frames, a zero frame count, and reserved payload-header bits).
//! The suite uses it to check the sink's jitter window, `late`, `reordered`,
//! `lost`, and `malformed` counters, and its `RtpLoss`, `PcmOverrun`, and
//! `PcmUnderrun` events. Source-side `PcmUnderrun` and `PcmOverrun`, the RTP
//! header knobs (`payload_type`, `ssrc`, initial sequence/timestamp,
//! `frames_per_packet`, `max_media_packet`), the media flush timeout, and both
//! `connect_direct` paths are also exercised against BTstack.
//!
//! The `multi-endpoint` scenario advertises an incompatible AAC endpoint ahead
//! of the SBC endpoint in both roles. The suite checks that our source and our
//! sink discover past it and configure the SBC endpoint.

#![cfg(unix)]

mod support;

use std::os::unix::net::UnixStream;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::avdtp::{
    self, Action as AvdtpAction, Input as AvdtpInput, MediaType, SepType, Session, SessionConfig,
    StreamState,
};
use bt_classic_a2dp::{
    A2dpEvent, A2dpInput, A2dpSink, A2dpSource, SinkConfig, SinkState, SourceConfig, SourceState,
    sdp,
};
use bt_classic_core::{
    ChannelId, ChannelState, ConnHandle, Error, ErtmCounters, ErtmParams, Event as CoreEvent,
    Instant, L2capChannelParams, L2capMode, L2capModeMask, PsmPolicy, ScanEnable,
    SecurityRequirements, StackConfig, Status,
};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};

use support::interop::{
    Clock, HciLink, InteropProfile, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole,
    PeerScenario, connect_encrypted, forward_sink, forward_source, secure_link,
};

const PSM: u16 = 0x0019;

/// The number of RTP packets each live test exchanges.
const PACKETS: u32 = 60;

fn policy() -> PsmPolicy {
    PsmPolicy::manual(672)
        .with_accept_modes(L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION))
        .with_ertm(ErtmParams::default())
}

fn stack_config(incoming: bool) -> StackConfig {
    let mut config = StackConfig::default();
    config.sdp.server = Some(&sdp::A2DP_RECORDS);
    if incoming {
        // Our sink must answer pages from the BTstack source.
        config.scan_enable = ScanEnable::Page;
        config.auto_accept_connections = true;
    }
    config
}

fn narrow_sbc_config() -> SbcConfig {
    SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Four,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    }
}

fn narrow_sink_config() -> SinkConfig {
    let config = narrow_sbc_config();
    SinkConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SinkConfig::default()
    }
}

fn connect_link(peer: &Peer, incoming: bool, clock: &Clock) -> HciLink {
    let stream = UnixStream::connect(peer.socket_path()).expect("connect to peer HCI socket");
    let mut link = HciLink::new(
        stream,
        bt_classic_core::DefaultStack::new(stack_config(incoming)),
    )
    .expect("wrap HCI socket");
    link.stack.init(clock.now());
    link
}

fn wait_initialized(link: &mut HciLink, clock: &Clock, timeout: StdDuration) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        link.service(now, |_, _| Ok(()))?;
        if link.stack.is_initialized() {
            link.stack
                .register_psm(PSM, policy())
                .map_err(|error| format!("cannot register the AVDTP PSM: {error:?}"))?;
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport during initialization".into());
        }
    }
    Err(format!(
        "the stack did not initialize; stage {:?}",
        link.stack.init_stage()
    ))
}

fn pump_source(link: &mut HciLink, source: &mut A2dpSource, now: Instant) -> Result<(), String> {
    link.service(now, |now, event| forward_source(source, now, event))?;
    while let Some(action) = source.poll_action() {
        link.apply(now, action)?;
    }
    source.handle_timeout(now);
    while let Some(event) = source.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("source reported {error:?}"));
        }
    }
    Ok(())
}

fn pump_sink_recording(
    link: &mut HciLink,
    sink: &mut A2dpSink,
    now: Instant,
    events: &mut Vec<A2dpEvent>,
) -> Result<(), String> {
    link.service(now, |now, event| forward_sink(sink, now, event))?;
    while let Some(action) = sink.poll_action() {
        link.apply(now, action)?;
    }
    sink.handle_timeout(now);
    while let Some(event) = sink.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("sink reported {error:?}"));
        }
        events.push(event);
    }
    Ok(())
}

/// Fills the source's PCM ring with a non-silent stereo tone.
fn fill_pcm(source: &mut A2dpSource, phase: &mut u32) {
    let Some(codec) = source.codec() else {
        return;
    };
    if source.buffered_frames() >= 128 {
        return;
    }

    let frames = 256;
    let channels = codec.channels();
    let step = core::f64::consts::TAU * 1000.0 / f64::from(codec.sample_rate());
    let mut samples = [0i16; 1024];
    for frame in 0..frames {
        let value = (f64::from(*phase) * step).sin() * 8000.0;
        *phase = phase.wrapping_add(1);
        for channel in 0..channels {
            samples[frame * channels + channel] = value as i16;
        }
    }
    let _ = source.write_pcm(&samples[..frames * channels]);
}

fn wait_source_streaming(
    link: &mut HciLink,
    source: &mut A2dpSource,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_source(link, source, now)?;
        if source.state() == SourceState::Streaming {
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport before streaming".into());
        }
    }
    Err(format!(
        "source did not start streaming; state={}",
        source.state_name()
    ))
}

fn wait_source_state(
    link: &mut HciLink,
    source: &mut A2dpSource,
    clock: &Clock,
    desired: SourceState,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_source(link, source, now)?;
        if source.state() == desired {
            return Ok(());
        }
    }
    Err(format!(
        "source did not reach {desired:?}; state={}",
        source.state_name()
    ))
}

fn event_count(events: &str, name: &str) -> usize {
    events.split(',').filter(|event| *event == name).count()
}

/// Builds an AVDTP capability list for one SBC configuration.
fn configuration_capabilities(config: SbcConfig, delay_reporting: bool) -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::from_config(config)
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![
        0x01,
        0x00,
        0x07,
        u8::try_from(len).expect("capability length"),
    ];
    capabilities.extend_from_slice(&sbc[..len]);
    if delay_reporting {
        capabilities.extend_from_slice(&[0x08, 0x00]);
    }
    capabilities
}

/// Builds the Media Codec capability that Reconfigure allows.
fn codec_capabilities(config: SbcConfig) -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::from_config(config)
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![0x07, u8::try_from(len).expect("capability length")];
    capabilities.extend_from_slice(&sbc[..len]);
    capabilities
}

/// Builds the full mandatory SBC capability list plus Delay Reporting.
fn mandatory_capabilities() -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::a2dp_mandatory()
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![
        0x01,
        0x00,
        0x07,
        u8::try_from(len).expect("capability length"),
    ];
    capabilities.extend_from_slice(&sbc[..len]);
    capabilities.extend_from_slice(&[0x08, 0x00]);
    capabilities
}

fn sbc_config(
    frequency: SamplingFrequency,
    channel_mode: ChannelMode,
    blocks: Blocks,
    subbands: Subbands,
    allocation: AllocationMethod,
) -> SbcConfig {
    SbcConfig {
        frequency,
        channel_mode,
        blocks,
        subbands,
        allocation,
        bitpool: 32,
    }
}

/// Builds a source that advertises exactly `config` and selects it.
fn source_config_for(config: SbcConfig) -> SourceConfig {
    SourceConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SourceConfig::default()
    }
}

/// Pumps the source and records its application events.
fn pump_source_recording(
    link: &mut HciLink,
    source: &mut A2dpSource,
    now: Instant,
    events: &mut Vec<A2dpEvent>,
) -> Result<(), String> {
    link.service(now, |now, event| forward_source(source, now, event))?;
    while let Some(action) = source.poll_action() {
        link.apply(now, action)?;
    }
    source.handle_timeout(now);
    while let Some(event) = source.poll_event() {
        match event {
            A2dpEvent::Error(error) => return Err(format!("source reported {error:?}")),
            other => events.push(other),
        }
    }
    Ok(())
}

/// Pages the peer and returns the ACL handle as soon as the link exists.
fn page_peer(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<ConnHandle, String> {
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .map_err(|error| format!("cannot page the peer: {error:?}"))?;
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        link.service(clock.now(), |_, _| Ok(()))?;
        if let Some(connection) = link.stack.connections().next() {
            return Ok(connection.handle);
        }
        if link.is_closed() {
            return Err("peer closed the transport before the link was established".into());
        }
    }
    Err("the link was not established in time".into())
}

/// Sends one RTP packet if the source has one ready and the ACL has room.
fn send_media(link: &mut HciLink, source: &mut A2dpSource) -> Result<bool, String> {
    if link.has_pending_sends() {
        return Ok(false);
    }
    let Some(tx) = source.poll_media() else {
        return Ok(false);
    };
    let cid = tx.cid;
    let data = tx.data.to_vec();
    link.send_media(cid, &data)?;
    Ok(true)
}

/// A source-to-BTstack-sink session used by the configuration tests.
struct SourceHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    source: A2dpSource,
    phase: u32,
    produced: u32,
}

impl SourceHarness {
    fn start(config: SourceConfig, packets: u32, direct: bool) -> Result<Self, String> {
        let mut peer = Peer::spawn(PeerOptions {
            role: PeerRole::Sink,
            scenario: PeerScenario::Stream,
            packets,
            duration: StdDuration::from_secs(30),
        })
        .map_err(|error| format!("spawn BTstack peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let clock = Clock::new();
        let mut link = connect_link(&peer, false, &clock);
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        peer.signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let mut source =
            A2dpSource::new(config).map_err(|error| format!("create source: {error:?}"))?;
        if direct {
            let handle = page_peer(&mut link, &clock, StdDuration::from_secs(10))?;
            source
                .connect_direct(clock.now(), handle, PEER_ADDR)
                .map_err(|error| format!("connect directly: {error:?}"))?;
        } else {
            source
                .connect(clock.now(), PEER_ADDR)
                .map_err(|error| format!("start source: {error:?}"))?;
            link.stack
                .connect(clock.now(), PEER_ADDR)
                .map_err(|error| format!("page the peer: {error:?}"))?;
        }
        wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))?;

        Ok(Self {
            peer,
            link,
            clock,
            source,
            phase: 0,
            produced: 0,
        })
    }

    fn pump_media(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        pump_source(&mut self.link, &mut self.source, now)?;
        fill_pcm(&mut self.source, &mut self.phase);
        if send_media(&mut self.link, &mut self.source)? {
            self.produced += 1;
        }
        Ok(())
    }

    fn run_to(&mut self, packets: u32) -> Result<(), String> {
        let deadline = StdInstant::now() + StdDuration::from_secs(20);
        while self.produced < packets {
            self.pump_media()?;
            if self.link.is_closed() {
                break;
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "source produced {} of {packets} packets",
                    self.produced
                ));
            }
        }
        Ok(())
    }

    fn drain(&mut self) -> Result<(), String> {
        let grace = StdInstant::now() + StdDuration::from_secs(1);
        while StdInstant::now() < grace && !self.link.is_closed() {
            let now = self.clock.now();
            pump_source(&mut self.link, &mut self.source, now)?;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<PeerOutcome, String> {
        self.peer.finish(StdDuration::from_secs(10))
    }
}

/// Pumps our sink until it reports that audio is streaming.
fn wait_sink_streaming(
    link: &mut HciLink,
    sink: &mut A2dpSink,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<Vec<A2dpEvent>, String> {
    let mut events = Vec::new();
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_sink_recording(link, sink, now, &mut events)?;
        if sink.state() == SinkState::Streaming {
            return Ok(events);
        }
        if link.is_closed() {
            return Err("peer closed the transport before streaming".into());
        }
    }
    Err(format!(
        "sink did not reach Streaming; state={:?}",
        sink.state()
    ))
}

/// The narrow 16-block/4-subband sink configuration used by media tests.
fn inject_sink_config(jitter_target: u32) -> SinkConfig {
    SinkConfig {
        jitter_target,
        ..narrow_sink_config()
    }
}

/// A sink that accepts both 44.1 and 48 kHz so a peer can reconfigure it.
fn reconfigure_sink_config() -> SinkConfig {
    let base = SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    };
    let mut local_capabilities = Capabilities::from_config(base);
    local_capabilities.sampling_frequencies |= SamplingFrequency::Hz48000.mask();
    SinkConfig {
        local_capabilities,
        preferences: Preferences {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: base.channel_mode,
            blocks: base.blocks,
            subbands: base.subbands,
            allocation: base.allocation,
            bitpool: BitpoolPolicy::Fixed(base.bitpool),
        },
        ..SinkConfig::default()
    }
}

/// Forwards one core event to an AVDTP session.
fn forward_avdtp(session: &mut Session, now: Instant, event: CoreEvent<'_>) -> Result<(), String> {
    let result = match event {
        CoreEvent::L2capChannelRequest { handle, cid, psm } => {
            session.handle_core_event(now, AvdtpInput::L2capChannelRequest { handle, cid, psm })
        }
        CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            ..
        } => session.handle_core_event(
            now,
            AvdtpInput::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
            },
        ),
        CoreEvent::L2capData { handle, cid, data } => {
            session.handle_core_event(now, AvdtpInput::L2capData { handle, cid, data })
        }
        CoreEvent::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => session.handle_core_event(
            now,
            AvdtpInput::L2capChannelClosed {
                handle,
                cid,
                reason,
            },
        ),
        CoreEvent::L2capTxReady { cid } => {
            session.handle_core_event(now, AvdtpInput::L2capTxReady { cid })
        }
        CoreEvent::SecurityRequired {
            handle,
            requirements,
            ..
        } => session.handle_core_event(
            now,
            AvdtpInput::SecurityRequired {
                handle,
                requirements,
            },
        ),
        CoreEvent::Disconnected { handle, reason, .. } => {
            session.handle_core_event(now, AvdtpInput::Disconnected { handle, reason })
        }
        _ => Ok(()),
    };
    result.map_err(|error| format!("AVDTP session rejected a core event: {error:?}"))
}

/// Applies one AVDTP action to the core stack.
fn apply_avdtp(link: &mut HciLink, now: Instant, action: AvdtpAction<'_>) -> Result<(), String> {
    match action {
        AvdtpAction::L2capConnect {
            handle,
            psm,
            params,
        } => match link
            .stack
            .l2cap_connect_with_params(now, handle, psm, params)
        {
            Ok(_) => {}
            Err(Error::WouldBlock) => link.pending_connects.push((handle, psm, params)),
            Err(error) => return Err(format!("AVDTP L2CAP connect failed: {error:?}")),
        },
        AvdtpAction::L2capAccept { cid, params } => {
            link.stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("AVDTP L2CAP accept failed: {error:?}"))?;
        }
        AvdtpAction::L2capReject { cid, result } => {
            link.stack
                .l2cap_reject(cid, result)
                .map_err(|error| format!("AVDTP L2CAP reject failed: {error:?}"))?;
        }
        AvdtpAction::L2capSend { cid, data } => match link.stack.l2cap_send(cid, data) {
            Ok(()) => {}
            Err(Error::WouldBlock) => link.pending_sends.push((cid, data.to_vec())),
            Err(error) => return Err(format!("AVDTP L2CAP send failed: {error:?}")),
        },
        AvdtpAction::L2capDisconnect { cid } => {
            let _ = link.stack.l2cap_disconnect(cid);
        }
    }
    Ok(())
}

fn pump_avdtp(link: &mut HciLink, session: &mut Session, clock: &Clock) -> Result<(), String> {
    let now = clock.now();
    link.service(now, |now, event| forward_avdtp(session, now, event))?;
    while let Some(action) = session.poll_action() {
        apply_avdtp(link, now, action)?;
    }
    session.handle_timeout(now);
    Ok(())
}

/// Drives an AVDTP session until `matches` accepts an event.
fn wait_avdtp_event(
    link: &mut HciLink,
    session: &mut Session,
    clock: &Clock,
    timeout: StdDuration,
    mut matches: impl FnMut(&avdtp::Event) -> bool,
) -> Result<avdtp::Event, String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        pump_avdtp(link, session, clock)?;
        while let Some(event) = session.poll_event() {
            if matches(&event) {
                return Ok(event);
            }
        }
        if link.is_closed() {
            return Err("peer closed the transport while waiting for AVDTP".into());
        }
    }
    Err(format!(
        "AVDTP transaction did not complete; stream={:?} counters={:?}",
        session.stream().map(|stream| stream.state),
        session.counters()
    ))
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_streams_to_a_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    link.stack.connect(now, PEER_ADDR).expect("page the peer");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        if u32::from(source.sequence()) >= PACKETS || link.is_closed() {
            break;
        }
    }

    // Let packets queued behind ACL backpressure reach BTstack before it exits.
    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack did not configure a stream: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "BTstack configured the wrong codec"
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start"
    );
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received {received} of {produced} produced packets"
    );
    assert!(
        outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
        "BTstack decoded no SBC frames"
    );
    assert!(
        outcome
            .u32("decoded_samples")
            .expect("decoded_samples field")
            > 0,
        "BTstack decoded no PCM samples"
    );
    assert!(
        outcome.bool("delay_sent").expect("delay_sent field"),
        "BTstack sink did not send a delay report"
    );
    assert_eq!(
        source.last_delay(),
        1500,
        "our source did not receive BTstack's delay report"
    );
    assert_eq!(
        outcome
            .u32("first_payload_type")
            .expect("first_payload_type field"),
        96,
        "the default RTP payload type changed"
    );
    assert_eq!(
        outcome.u32("first_ssrc").expect("first_ssrc field"),
        0x1234_5678,
        "the default SSRC changed"
    );
    assert_eq!(
        outcome.u32("first_sequence").expect("first_sequence field"),
        0,
        "the default initial sequence changed"
    );
    assert_eq!(
        outcome
            .u32("first_timestamp")
            .expect("first_timestamp field"),
        0,
        "the default initial timestamp changed"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_streams_to_an_encrypted_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // Authenticate and encrypt the ACL before the stream starts. BTstack
    // auto-accepts SSP when the peer is started with `--encrypt`.
    let handle = connect_encrypted(&mut link, &clock, PEER_ADDR, StdDuration::from_secs(10))
        .expect("link should authenticate and encrypt");
    let security = link.stack.security(handle).expect("security state");
    assert!(
        security.authenticated,
        "link is not authenticated: {security:?}"
    );
    assert!(security.encrypted, "link is not encrypted: {security:?}");
    assert_eq!(security.key_size, 16, "unexpected key size: {security:?}");

    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    // The harness consumed the link's `Connected` event while securing it.
    source
        .handle_core_event(
            now,
            A2dpInput::Connected {
                handle,
                addr: PEER_ADDR,
            },
        )
        .expect("deliver connected event");

    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        if u32::from(source.sequence()) >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    assert!(
        link.stack
            .security(handle)
            .is_some_and(|state| state.encrypted),
        "the link stopped being encrypted while streaming"
    );

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "BTstack did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "encryption") >= 1,
        "BTstack did not report an encryption change: `{peer_events}`"
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "BTstack configured the wrong codec"
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start"
    );
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received {received} of {produced} produced packets"
    );
    assert!(
        outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
        "BTstack decoded no SBC frames"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_retries_after_security_required_from_btstack() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let config = SourceConfig {
        avdtp: SessionConfig {
            security: SecurityRequirements {
                authentication: true,
                encryption: true,
                ..SecurityRequirements::NONE
            },
            ..SessionConfig::default()
        },
        ..SourceConfig::default()
    };
    let mut source = A2dpSource::new(config).expect("create source");
    source
        .connect(clock.now(), PEER_ADDR)
        .expect("start source");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");

    // SDP succeeds, then AVDTP signaling is blocked until the link is secured.
    let mut events = Vec::new();
    let deadline = StdInstant::now() + StdDuration::from_secs(10);
    let mut handle = None;
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source_recording(&mut link, &mut source, now, &mut events).expect("pump source");
        if let Some(required) = events.iter().rev().find_map(|event| match event {
            A2dpEvent::SecurityRequired { handle, .. } => Some(*handle),
            _ => None,
        }) {
            handle = Some(required);
            break;
        }
        assert!(
            !link.is_closed(),
            "peer closed the transport before reporting SecurityRequired"
        );
    }
    let handle = handle.expect("source never reported SecurityRequired");
    assert_eq!(source.state(), SourceState::WaitingForSecurity);

    secure_link(&mut link, &clock, handle, StdDuration::from_secs(10))
        .expect("the link should authenticate and encrypt");
    let security = link.stack.security(handle).expect("security state");
    assert!(security.authenticated, "link is not authenticated");
    assert!(security.encrypted, "link is not encrypted");

    source
        .handle_core_event(
            clock.now(),
            A2dpInput::SecurityState {
                handle,
                state: security,
            },
        )
        .expect("deliver the security state");

    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming after the security retry");

    let mut phase = 0u32;
    let mut produced = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while produced < PACKETS {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if send_media(&mut link, &mut source).expect("send media") {
            produced += 1;
        }
        if link.is_closed() || StdInstant::now() >= deadline {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert!(outcome.bool("valid").expect("valid field"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "encryption") >= 1,
        "BTstack did not observe encryption: `{peer_events}`"
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received {received} of {produced} produced packets"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_connects_to_a_btstack_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // This is the sink-initiated path: our sink resolves the BTstack Audio
    // Source record through SDP, then drives Discover/GetCapabilities/
    // SetConfiguration/Open/Start while BTstack waits as the acceptor.
    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.connect(clock.now(), PEER_ADDR)
        .expect("start A2DP sink");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = Vec::new();
    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let mut delay_sent = false;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        if !delay_sent
            && events
                .iter()
                .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
        {
            match sink.report_delay(now, 1500) {
                Ok(()) => delay_sent = true,
                Err(bt_classic_a2dp::Error::WouldBlock) => {}
                Err(error) => panic!("delay report failed: {error:?}"),
            }
        }
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack did not accept our SetConfiguration: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start: {:?}",
        outcome.text("error")
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "configure") >= 1,
        "BTstack did not configure a stream: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "start") >= 1,
        "BTstack did not start the stream: `{peer_events}`"
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "BTstack sent only {sent} packets");
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
    assert!(delay_sent, "our sink did not send a delay report");
    assert!(
        outcome
            .bool("delay_received")
            .expect("delay_received field"),
        "BTstack source did not receive the delay report"
    );
    assert_eq!(outcome.u32("delay_100us").expect("delay_100us field"), 1500);
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn a_btstack_source_streams_to_our_listening_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    // The BTstack source pages us, opens AVDTP, and drives the stream setup.
    let mut link = connect_link(&peer, true, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("sink should listen");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");
    assert_eq!(sink.state(), SinkState::Streaming);

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let mut delay_sent = false;
    let mut delay_available = true;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        if delay_available
            && !delay_sent
            && events
                .iter()
                .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
        {
            match sink.report_delay(now, 1500) {
                Ok(()) => delay_sent = true,
                Err(bt_classic_a2dp::Error::WouldBlock) => {}
                // BTstack's source discovers endpoints with GetCapabilities,
                // which omits the non-basic Delay Reporting category.
                Err(bt_classic_a2dp::Error::Unsupported) => delay_available = false,
                Err(error) => panic!("delay report failed: {error:?}"),
            }
        }
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "signaling") >= 1,
        "BTstack did not open AVDTP signaling: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "configure") >= 1,
        "BTstack did not configure a stream: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "start") >= 1,
        "BTstack did not start the stream: `{peer_events}`"
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "BTstack sent only {sent} packets");
    assert_eq!(
        stats.malformed, 0,
        "sink rejected malformed media: {stats:?}"
    );
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
    assert!(
        delay_sent || !delay_available,
        "our sink did not send a delay report"
    );
    if delay_available {
        assert!(
            outcome
                .bool("delay_received")
                .expect("delay_received field"),
            "BTstack source did not receive the delay report"
        );
        assert_eq!(outcome.u32("delay_100us").expect("delay_100us field"), 1500);
    }
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn a_btstack_source_drives_our_sink_lifecycle() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::SourceLifecycle,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, true, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("sink should listen");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let mut reported_on = 0usize;
    let mut delay_reports = 0usize;
    let mut delay_available = true;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");

        let streaming_events = events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
            .count();
        if delay_available && streaming_events > reported_on {
            reported_on = streaming_events;
            match sink.report_delay(now, 1500) {
                Ok(()) => delay_reports += 1,
                Err(bt_classic_a2dp::Error::WouldBlock) => reported_on -= 1,
                Err(bt_classic_a2dp::Error::Unsupported) => delay_available = false,
                Err(error) => panic!("delay report failed: {error:?}"),
            }
        }

        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 2,
        "BTstack saw {} Start transitions, expected two: `{peer_events}`",
        event_count(peer_events, "start")
    );
    assert!(
        event_count(peer_events, "suspend") >= 1,
        "BTstack saw no Suspend transition: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "close") >= 1,
        "BTstack saw no Close transition: `{peer_events}`"
    );

    let streaming = events
        .iter()
        .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
        .count();
    assert!(
        streaming >= 2,
        "sink saw {streaming} Streaming events, expected two: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. })),
        "sink saw no Suspended event: {events:?}"
    );
    assert!(
        delay_reports >= 1 || !delay_available,
        "our sink sent no delay report"
    );
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert_eq!(
        sink.state(),
        SinkState::Listening,
        "the sink should return to Listening after the peer disconnects"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn a_btstack_source_reconfigures_our_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::SourceReconfigure,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, true, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    let mut sink = A2dpSink::new(reconfigure_sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("sink should listen");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");
    assert_eq!(
        sink.codec().expect("negotiated codec").sbc.frequency,
        SamplingFrequency::Hz44100,
        "the initial configuration should use 44.1 kHz"
    );

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let mut saw_48k = false;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        for event in &events {
            if let A2dpEvent::Configured { codec, .. } = event {
                if codec.sbc.frequency == SamplingFrequency::Hz48000 {
                    saw_48k = true;
                }
            }
        }
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert!(
        outcome.bool("reconfigured").expect("reconfigured field"),
        "BTstack did not complete Reconfigure: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome
            .u32("reconfigure_sampling_frequency")
            .expect("reconfigure_sampling_frequency field"),
        48_000
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 2,
        "BTstack saw {} Start transitions: `{peer_events}`",
        event_count(peer_events, "start")
    );
    assert!(
        event_count(peer_events, "suspend") >= 1,
        "BTstack saw no Suspend transition: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "reconfigure") >= 1,
        "BTstack saw no Reconfigure transition: `{peer_events}`"
    );

    assert!(
        events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
            .count()
            >= 2,
        "sink saw fewer than two Streaming events: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. })),
        "sink saw no Suspended event: {events:?}"
    );
    assert!(
        saw_48k,
        "sink did not adopt the reconfigured 48 kHz codec: {events:?}"
    );
    assert_eq!(
        stats.malformed, 0,
        "sink rejected media after Reconfigure: {stats:?}"
    );
    assert_eq!(
        stats.lost, 0,
        "sink reported loss after Reconfigure: {stats:?}"
    );
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert_eq!(sink.state(), SinkState::Listening);
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn a_btstack_source_aborts_our_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::SourceAbort,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, true, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("sink should listen");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "abort") >= 1,
        "BTstack did not send Abort: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "stream-stopped") >= 1 || event_count(peer_events, "close") >= 1,
        "BTstack did not observe the stream stopping: `{peer_events}`"
    );
    assert!(
        stats.received > 0,
        "sink received no media before Abort: {stats:?}"
    );
    assert!(
        stats.received < PACKETS,
        "the source sent the full stream instead of aborting: {stats:?}"
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert_eq!(
        sink.state(),
        SinkState::Listening,
        "the sink should return to Listening after Abort"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_connects_to_an_encrypted_btstack_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // Encrypt the link before the sink starts SDP and AVDTP. BTstack
    // auto-accepts SSP when the peer is started with `--encrypt`.
    let handle = connect_encrypted(&mut link, &clock, PEER_ADDR, StdDuration::from_secs(10))
        .expect("link should authenticate and encrypt");
    let security = link.stack.security(handle).expect("security state");
    assert!(
        security.authenticated,
        "link is not authenticated: {security:?}"
    );
    assert!(security.encrypted, "link is not encrypted: {security:?}");
    assert_eq!(security.key_size, 16, "unexpected key size: {security:?}");

    peer.signal_rust_ready().expect("signal rust ready");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    let now = clock.now();
    sink.connect(now, PEER_ADDR).expect("start A2DP sink");
    // The harness consumed the link's `Connected` event while securing it.
    sink.handle_core_event(
        now,
        A2dpInput::Connected {
            handle,
            addr: PEER_ADDR,
        },
    )
    .expect("deliver connected event");

    let mut events = Vec::new();
    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    assert!(
        link.stack
            .security(handle)
            .is_some_and(|state| state.encrypted),
        "the link stopped being encrypted while streaming"
    );

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "BTstack did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "encryption") >= 1,
        "BTstack did not report an encryption change: `{peer_events}`"
    );
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack did not accept our SetConfiguration: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start: {:?}",
        outcome.text("error")
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "BTstack sent only {sent} packets");
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_suspend_resume_and_close_against_a_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Lifecycle,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    link.stack.connect(now, PEER_ADDR).expect("page the peer");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let mut stream_packets = 0u32;

    while stream_packets < PACKETS / 2 {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        stream_packets = u32::from(source.sequence());
    }

    source.suspend(clock.now()).expect("suspend stream");
    wait_source_state(
        &mut link,
        &mut source,
        &clock,
        SourceState::Suspended,
        StdDuration::from_secs(10),
    )
    .expect("source should suspend");

    let quiet = StdInstant::now() + StdDuration::from_millis(200);
    while StdInstant::now() < quiet {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump suspended source");
    }

    source.resume(clock.now()).expect("resume stream");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(10))
        .expect("source should resume");

    while stream_packets < PACKETS {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        stream_packets = u32::from(source.sequence());
    }

    source.close(clock.now()).expect("close stream");
    let close_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < close_window {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump close");
    }
    let _ = source.disconnect(clock.now());
    let finish_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < finish_window {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump disconnect");
        if link.is_closed() {
            break;
        }
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "start") >= 2,
        "BTstack saw {} Start transitions, expected two: `{events}`",
        event_count(events, "start")
    );
    assert!(
        event_count(events, "suspend") >= 1,
        "BTstack saw no Suspend transition: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "BTstack saw no Close transition: `{events}`"
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received only {received} packets"
    );
}

// ---------------------------------------------------------------------------
// AVDTP transactions, direct connects, configuration knobs, and media stats
// ---------------------------------------------------------------------------

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_connects_directly_to_a_btstack_sink() {
    let mut harness = SourceHarness::start(SourceConfig::default(), PACKETS, true)
        .expect("source should connect and stream without SDP");

    // `connect_direct` skips SDP, so the endpoint information comes from the
    // live AVDTP Discover and GetAllCapabilities exchange.
    let stream = harness.source.session().stream().expect("active stream");
    let remote = harness
        .source
        .session()
        .remote_sep(stream.remote_seid)
        .expect("cached remote endpoint");
    assert!(remote.has_capabilities, "no capabilities cached");
    assert!(remote.contains_category(0x01), "Media Transport missing");
    assert!(remote.contains_category(0x07), "Media Codec missing");
    assert!(
        remote.contains_category(0x08),
        "GetAllCapabilities did not return Delay Reporting"
    );

    harness.run_to(PACKETS).expect("source should stream");
    harness.drain().expect("drain source");
    let produced = harness.produced;
    let outcome = harness.finish().expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert!(outcome.bool("valid").expect("valid field"));
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received {received} of {produced} packets"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_connects_directly_to_a_btstack_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: 8,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let handle = page_peer(&mut link, &clock, StdDuration::from_secs(10))
        .expect("the ACL link should come up");
    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.connect_direct(clock.now(), handle, PEER_ADDR)
        .expect("sink should connect without SDP");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= 8 || link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    sink.disconnect(clock.now()).expect("disconnect sink");
    assert_eq!(sink.state(), SinkState::Idle);

    let close_window = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < close_window && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump disconnect");
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");
    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 1,
        "BTstack did not start the stream: `{peer_events}`"
    );
    assert!(
        stats.received >= 6,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence");
    assert!(
        event_count(peer_events, "signaling-close") >= 1,
        "BTstack did not observe the AVDTP signaling channel closing: `{peer_events}`"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_skips_an_incompatible_endpoint_on_a_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::MultiEndpoint,
        packets: 20,
        duration: StdDuration::from_secs(20),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    // BTstack exposes an AAC sink endpoint before its SBC endpoint. Our source
    // must discover past the AAC endpoint and configure the SBC one.
    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    link.stack.connect(now, PEER_ADDR).expect("page the peer");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        if u32::from(source.sequence()) >= 20 || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack never configured the SBC endpoint: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "BTstack configured the wrong codec"
    );
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= produced.saturating_sub(5),
        "BTstack received {received} of {produced} produced packets"
    );
    assert!(
        outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
        "BTstack decoded no SBC frames"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_skips_an_incompatible_endpoint_on_a_btstack_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::MultiEndpoint,
        packets: 20,
        duration: StdDuration::from_secs(20),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // BTstack exposes an AAC source endpoint before its SBC endpoint. Our sink
    // must skip the AAC endpoint and configure the SBC one.
    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.connect(clock.now(), PEER_ADDR).expect("start sink");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= 20 || link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= 15, "BTstack sent only {sent} packets");
    assert_eq!(
        stats.malformed, 0,
        "sink rejected malformed media: {stats:?}"
    );
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= 15,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_applies_rtp_header_configuration_to_a_btstack_sink() {
    let config = SourceConfig {
        payload_type: 104,
        ssrc: 0xDEAD_BEEF,
        initial_sequence: 500,
        initial_timestamp: 0x0100_0000,
        frames_per_packet: 2,
        ..SourceConfig::default()
    };

    let mut harness = SourceHarness::start(config, 30, false).expect("source should start");
    harness.run_to(30).expect("source should stream");
    harness.drain().expect("drain source");
    let outcome = harness.finish().expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert!(outcome.bool("valid").expect("valid field"));
    assert_eq!(
        outcome.u32("first_sequence").expect("first_sequence field"),
        500
    );
    assert_eq!(
        outcome
            .u32("first_timestamp")
            .expect("first_timestamp field"),
        0x0100_0000
    );
    assert_eq!(
        outcome.u32("first_ssrc").expect("first_ssrc field"),
        0xDEAD_BEEF
    );
    assert_eq!(
        outcome
            .u32("first_payload_type")
            .expect("first_payload_type field"),
        104
    );
    assert_eq!(outcome.u32("first_frames").expect("first_frames field"), 2);
    assert_eq!(
        outcome
            .u32("max_frames_per_packet")
            .expect("max_frames_per_packet field"),
        2
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_limits_media_packet_size_for_a_btstack_sink() {
    let codec = SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 53,
    };
    let mut config = source_config_for(codec);
    config.frames_per_packet = 8;
    config.max_media_packet = 200;

    let mut harness = SourceHarness::start(config, 20, false).expect("source should start");
    harness.run_to(20).expect("source should stream");
    let frame_len = harness
        .source
        .codec()
        .expect("negotiated codec")
        .sbc
        .frame_len();
    let expected_frames = ((200 - 13) / frame_len).clamp(1, 8) as u32;
    harness.drain().expect("drain source");
    let outcome = harness.finish().expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert!(outcome.bool("valid").expect("valid field"));
    assert!(
        outcome.u32("max_rtp_size").expect("max_rtp_size field") <= 200,
        "the source emitted a packet larger than max_media_packet"
    );
    assert_eq!(
        outcome
            .u32("max_frames_per_packet")
            .expect("max_frames_per_packet field"),
        expected_frames,
        "max_media_packet did not constrain the packet to {expected_frames} frames"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_advertises_a_media_flush_timeout_to_a_btstack_sink() {
    let config = SourceConfig {
        avdtp: SessionConfig {
            media_flush_timeout: Some(150),
            ..SessionConfig::default()
        },
        ..SourceConfig::default()
    };

    let mut harness = SourceHarness::start(config, 20, false).expect("source should start");
    let cid = harness.source.media_cid().expect("media channel");
    let info = harness
        .link
        .stack
        .l2cap_channel(cid)
        .expect("media channel info");
    assert_eq!(
        info.flush_timeout,
        Some(150),
        "the media channel did not carry the configured flush timeout"
    );

    harness.run_to(20).expect("source should stream");
    harness.drain().expect("drain source");
    let outcome = harness.finish().expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should accept the flush timeout");
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert!(outcome.bool("valid").expect("valid field"));
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_reports_pcm_underrun_and_overrun_against_a_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Lifecycle,
        packets: 8,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    source
        .connect(clock.now(), PEER_ADDR)
        .expect("start source");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let mut sent = 0u32;
    while sent < 10 {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if send_media(&mut link, &mut source).expect("send media") {
            sent += 1;
        }
    }

    // Stop feeding PCM. The source must report the empty ring exactly as a
    // PcmUnderrun rather than silently producing silence.
    let mut events = Vec::new();
    let deadline = StdInstant::now() + StdDuration::from_secs(2);
    while !events
        .iter()
        .any(|event| matches!(event, A2dpEvent::PcmUnderrun { .. }))
    {
        assert!(
            StdInstant::now() < deadline,
            "source never reported a PCM underrun"
        );
        let now = clock.now();
        pump_source_recording(&mut link, &mut source, now, &mut events).expect("pump source");
        let _ = source.poll_media();
    }

    let oversized = vec![0i16; bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES + 4];
    let written = source.write_pcm(&oversized).expect("write PCM");
    assert!(
        written < oversized.len(),
        "the PCM ring accepted every sample"
    );
    let now = clock.now();
    pump_source_recording(&mut link, &mut source, now, &mut events).expect("pump source");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmOverrun { .. })),
        "source never reported a PCM overrun: {events:?}"
    );

    source.close(clock.now()).expect("close stream");
    let close_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < close_window {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump close");
    }
    let _ = source.disconnect(clock.now());
    let finish_window = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < finish_window && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump disconnect");
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");
    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 1,
        "BTstack did not start the stream: `{peer_events}`"
    );
}

/// Connects our sink to the BTstack `inject` source and returns the running
/// test state. The peer sends a deterministic script that includes malformed,
/// reordered, and lost packets.
fn start_inject_sink(jitter_target: u32) -> (Peer, HciLink, Clock, A2dpSink, Vec<A2dpEvent>) {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Inject,
        packets: 60,
        duration: StdDuration::from_secs(40),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut sink = A2dpSink::new(inject_sink_config(jitter_target)).expect("create sink");
    sink.connect(clock.now(), PEER_ADDR).expect("start sink");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");
    let events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(15))
        .expect("sink should reach Streaming");

    (peer, link, clock, sink, events)
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_handles_reordering_loss_and_malformed_media_from_a_btstack_source() {
    let (mut peer, mut link, clock, mut sink, mut events) = start_inject_sink(1024);

    let mut pcm = [0i16; 4096];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= 50 || link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert_eq!(outcome.u32("packets_sent").expect("packets_sent field"), 60);

    // Packets 4..=7, 12, 13, and 14 are malformed: bad RTP version, wrong
    // payload type, truncated header, bad SBC sync word, a fragmented SBC
    // payload, a zero frame count, and reserved payload-header bits.
    assert!(
        stats.malformed >= 7,
        "sink accepted malformed RTP/SBC packets: {stats:?}"
    );
    assert!(
        stats.reordered >= 2,
        "sink did not accept reordered packets inside the jitter window: {stats:?}"
    );
    assert_eq!(
        stats.late, 0,
        "sink dropped packets inside the jitter window: {stats:?}"
    );
    assert!(
        stats.lost >= 5,
        "sink did not report the sequence and timestamp gaps: {stats:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::RtpLoss { .. })),
        "sink never emitted RtpLoss: {events:?}"
    );
    assert!(non_silent > 0, "the sink decoded only silence");
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_drops_late_media_outside_a_small_jitter_target() {
    let (mut peer, mut link, clock, mut sink, mut events) = start_inject_sink(0);

    let mut pcm = [0i16; 4096];
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let _ = sink.read_pcm(&mut pcm);
        if sink.stats().received >= 50 || link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert!(
        stats.late >= 1,
        "sink accepted a packet outside the jitter window: {stats:?}"
    );
    assert_eq!(
        stats.reordered, 0,
        "sink accepted a reordered packet with a zero jitter target: {stats:?}"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_reports_pcm_overrun_and_underrun_against_a_btstack_source() {
    let (mut peer, mut link, clock, mut sink, mut events) = start_inject_sink(1024);

    // Do not read PCM until the receive ring has overflowed.
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        if sink.stats().overruns > 0 || sink.stats().received >= 50 || link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    assert!(
        stats.overruns > 0,
        "the sink never overflowed its PCM ring: {stats:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmOverrun { .. })),
        "sink never emitted PcmOverrun: {events:?}"
    );

    // Draining more than one ring worth while streaming is a short read, so the
    // sink must report an underrun too.
    let mut pcm = [0i16; 16384];
    let read = sink.read_pcm(&mut pcm);
    assert!(read > 0, "the PCM ring was empty after an overrun");
    while let Some(event) = sink.poll_event() {
        events.push(event);
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmUnderrun { .. })),
        "sink never emitted PcmUnderrun: {events:?}"
    );

    let deadline = StdInstant::now() + StdDuration::from_secs(10);
    while StdInstant::now() < deadline && !link.is_closed() && sink.stats().received < 50 {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let _ = sink.read_pcm(&mut pcm);
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_session_exercises_get_configuration_reconfigure_and_abort_with_btstack() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Signaling,
        packets: 1,
        duration: StdDuration::from_secs(20),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");
    let handle = page_peer(&mut link, &clock, StdDuration::from_secs(10))
        .expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");

    session
        .connect_signaling(clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    let signaling_cid = session.signaling_cid();

    session.discover(clock.now()).expect("discover endpoints");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");

    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("BTstack should expose an audio sink endpoint");

    // GetAllCapabilities is the only way to see Delay Reporting, which
    // GetCapabilities omits.
    session
        .get_all_capabilities(clock.now(), seid)
        .expect("request all capabilities");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::CapabilitiesReceived { seid: received } if *received == seid),
    )
    .expect("all capabilities should arrive");
    let remote = session.remote_sep(seid).expect("cached endpoint");
    assert!(remote.contains_category(0x01), "Media Transport missing");
    assert!(remote.contains_category(0x07), "Media Codec missing");
    assert!(
        remote.contains_category(0x08),
        "GetAllCapabilities did not return Delay Reporting"
    );

    let configuration = configuration_capabilities(
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
        ),
        true,
    );
    session
        .set_configuration(clock.now(), seid, local_seid, &configuration)
        .expect("configure the stream");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("SetConfiguration should be accepted");

    session.open(clock.now(), seid).expect("open the stream");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Opened { .. }),
    )
    .expect("Open should be accepted");

    let media_cid = match wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::MediaConnected { .. }),
    )
    .expect("the media channel should connect")
    {
        avdtp::Event::MediaConnected { cid } => cid,
        other => panic!("unexpected AVDTP event: {other:?}"),
    };

    session
        .get_configuration(clock.now(), seid)
        .expect("request the configuration");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::CapabilitiesReceived { seid: received } if *received == seid),
    )
    .expect("GetConfiguration should return a configuration");
    assert!(
        session
            .remote_sep(seid)
            .expect("cached endpoint")
            .contains_category(0x07),
        "GetConfiguration response has no Media Codec"
    );

    let reconfigured = codec_capabilities(sbc_config(
        SamplingFrequency::Hz44100,
        ChannelMode::JointStereo,
        Blocks::Sixteen,
        Subbands::Four,
        AllocationMethod::Loudness,
    ));
    session
        .reconfigure(clock.now(), seid, &reconfigured)
        .expect("reconfigure the stream");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("Reconfigure should be accepted");
    assert_eq!(
        session.stream().expect("active stream").capabilities,
        reconfigured.as_slice()
    );

    session.start(clock.now(), seid).expect("start the stream");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Started { .. }),
    )
    .expect("Start should be accepted");

    session.abort(clock.now(), seid).expect("abort the stream");
    assert!(session.stream().is_none(), "Abort kept a stream");
    assert!(
        session.media_cid().is_none(),
        "Abort kept the media channel"
    );

    // Let Abort complete on both sides before closing the signaling channel.
    // BTstack acknowledges Abort and tears down its media channel, and the
    // single outstanding L2CAP signaling transaction must finish first.
    let settle = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < settle && link.stack.l2cap_channel(media_cid).is_some() {
        pump_avdtp(&mut link, &mut session, &clock).expect("pump abort");
    }
    assert!(
        link.stack.l2cap_channel(media_cid).is_none(),
        "the media channel did not close after Abort"
    );

    session.disconnect().expect("disconnect signaling");

    // A local `Session::disconnect` tears the session down immediately, so it
    // does not emit `SignalingClosed`; wait for the L2CAP channel itself.
    let signaling_cid = signaling_cid.expect("signaling channel");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !link.is_closed()
        && link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut link, &mut session, &clock).expect("pump disconnect");
    }
    assert!(
        link.stack.l2cap_channel(signaling_cid).is_none() || link.is_closed(),
        "the signaling channel did not close"
    );

    let finish_window = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < finish_window && !link.is_closed() {
        pump_avdtp(&mut link, &mut session, &clock).expect("pump signaling");
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "configure") >= 2,
        "BTstack did not report the SetConfiguration and Reconfigure: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "close") >= 1,
        "BTstack did not release the stream on Abort: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "signaling-close") >= 1,
        "BTstack did not observe the signaling channel closing: `{peer_events}`"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_session_observes_a_set_configuration_rejection_from_btstack() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Signaling,
        packets: 1,
        duration: StdDuration::from_secs(20),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");
    let handle = page_peer(&mut link, &clock, StdDuration::from_secs(10))
        .expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");
    session
        .connect_signaling(clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    session.discover(clock.now()).expect("discover endpoints");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");
    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("BTstack should expose an audio sink endpoint");

    // Two sampling-frequency bits set: BTstack reports a codec-specific error.
    let invalid_configuration = [0x01, 0x00, 0x07, 0x06, 0x00, 0x00, 0x31, 0x15, 0x20, 0x20];
    session
        .set_configuration(clock.now(), seid, local_seid, &invalid_configuration)
        .expect("send an invalid configuration");
    let rejected = wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Rejected { .. }),
    )
    .expect("BTstack should reject the invalid SBC configuration");
    assert_eq!(
        rejected,
        avdtp::Event::Rejected {
            signal: avdtp::SignalId::SetConfiguration,
            error: bt_classic_a2dp::avdtp::ProtocolError::CodecSpecific(0xC3),
        }
    );
    assert!(
        session.stream().is_none(),
        "a rejected configuration kept a stream"
    );
    assert_eq!(
        session.local_seps()[0].state,
        StreamState::Idle,
        "a rejected configuration changed the local endpoint state"
    );

    // BTstack records a remotely-initiated configuration even when it rejects
    // that configuration, so a retry on the same signaling channel is answered
    // with BadState. Recovery is therefore covered on a fresh connection by the
    // other AVDTP tests.
    let signaling_cid = session.signaling_cid().expect("signaling channel");
    session.disconnect().expect("disconnect signaling");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !link.is_closed()
        && link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut link, &mut session, &clock).expect("pump disconnect");
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_session_observes_a_reconfigure_rejection_from_btstack() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Signaling,
        packets: 1,
        duration: StdDuration::from_secs(20),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");
    let handle = page_peer(&mut link, &clock, StdDuration::from_secs(10))
        .expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");
    session
        .connect_signaling(clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    session.discover(clock.now()).expect("discover endpoints");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");
    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("BTstack should expose an audio sink endpoint");

    let configuration = configuration_capabilities(
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
        ),
        true,
    );
    session
        .set_configuration(clock.now(), seid, local_seid, &configuration)
        .expect("configure the stream");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("SetConfiguration should be accepted");
    session.open(clock.now(), seid).expect("open the stream");
    wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Opened { .. }),
    )
    .expect("Open should be accepted");

    // Reconfigure may only carry Media Codec or Content Protection.
    session
        .reconfigure(clock.now(), seid, &[0x01, 0x00])
        .expect("send an invalid reconfigure");
    let rejected = wait_avdtp_event(
        &mut link,
        &mut session,
        &clock,
        StdDuration::from_secs(10),
        |event| matches!(event, avdtp::Event::Rejected { .. }),
    )
    .expect("BTstack should reject a Reconfigure with Media Transport");
    assert_eq!(
        rejected,
        avdtp::Event::Rejected {
            signal: avdtp::SignalId::Reconfigure,
            error: bt_classic_a2dp::avdtp::ProtocolError::InvalidCapabilities,
        }
    );
    assert_eq!(
        session.stream().expect("active stream").state,
        StreamState::Open,
        "a rejected Reconfigure changed the stream state"
    );
    assert_eq!(
        session.stream().expect("active stream").capabilities,
        configuration.as_slice(),
        "a rejected Reconfigure changed the stream capabilities"
    );

    let signaling_cid = session.signaling_cid().expect("signaling channel");
    session.disconnect().expect("disconnect signaling");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !link.is_closed()
        && link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut link, &mut session, &clock).expect("pump disconnect");
    }

    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_streams_every_mandatory_sbc_configuration_to_a_btstack_sink() {
    let frequencies = [SamplingFrequency::Hz44100, SamplingFrequency::Hz48000];
    let modes = [
        ChannelMode::Mono,
        ChannelMode::DualChannel,
        ChannelMode::Stereo,
        ChannelMode::JointStereo,
    ];
    let blocks = [Blocks::Four, Blocks::Eight, Blocks::Twelve, Blocks::Sixteen];
    let subbands = [Subbands::Four, Subbands::Eight];
    let allocations = [AllocationMethod::Snr, AllocationMethod::Loudness];

    for frequency in frequencies {
        for channel_mode in modes {
            for block_count in blocks {
                for subband_count in subbands {
                    for allocation in allocations {
                        let config = sbc_config(
                            frequency,
                            channel_mode,
                            block_count,
                            subband_count,
                            allocation,
                        );
                        let mut harness = SourceHarness::start(source_config_for(config), 4, false)
                            .unwrap_or_else(|error| panic!("{config:?}: {error}"));
                        assert_eq!(
                            harness.source.codec().expect("negotiated codec").sbc,
                            config,
                            "source negotiated a different configuration"
                        );
                        harness
                            .run_to(4)
                            .unwrap_or_else(|error| panic!("{config:?}: {error}"));
                        harness
                            .drain()
                            .unwrap_or_else(|error| panic!("{config:?}: {error}"));
                        let outcome = harness
                            .finish()
                            .unwrap_or_else(|error| panic!("{config:?}: {error}"));
                        outcome
                            .require_success()
                            .unwrap_or_else(|error| panic!("{config:?}: {error}"));
                        assert_eq!(outcome.text("configured_codec"), Some("sbc"), "{config:?}");
                        assert!(
                            outcome.u32("rtp_packets").expect("rtp_packets field") >= 1,
                            "{config:?}: BTstack received no media"
                        );
                        assert!(
                            outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
                            "{config:?}: BTstack decoded no SBC frames"
                        );
                        assert!(
                            outcome
                                .u32("decoded_samples")
                                .expect("decoded_samples field")
                                > 0,
                            "{config:?}: BTstack decoded no PCM"
                        );
                        assert!(
                            outcome.bool("valid").expect("valid field"),
                            "{config:?}: BTstack rejected the media: {:?}",
                            outcome.text("error")
                        );
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Raw L2CAP Enhanced Retransmission Mode
// ---------------------------------------------------------------------------

/// The private PSM the BTstack peer registers for its raw ERTM service.
const ERTM_PSM: u16 = 0x1001;
/// The MPS our side advertises, small enough that test SDUs are segmented into
/// several I-frames in both directions.
const ERTM_MPS: u16 = 128;
const ERTM_TX_WINDOW: u8 = 8;
/// The number of SDUs each direction exchanges. The BTstack peer also uses this
/// value as its receive expectation, so both sides send and expect the same
/// count.
const ERTM_PACKETS: u32 = 24;

fn ertm_channel_params() -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(
        672,
        ErtmParams {
            tx_window: ERTM_TX_WINDOW,
            max_transmit: 3,
            retransmission_timeout: 200,
            monitor_timeout: 12_000,
            mps: ERTM_MPS,
            fcs: true,
        },
    )
}

/// Rebuilds the SDUs `btstack_peer.c` sends, so the test validates the peer's
/// payloads instead of merely counting them.
fn peer_sdu(index: u32) -> Vec<u8> {
    let length = 160 + usize::try_from(index % 4).expect("small index") * 80;
    (0..length)
        .map(|offset| {
            (index
                .wrapping_mul(37)
                .wrapping_add((offset as u32).wrapping_mul(11))
                .wrapping_add(5)) as u8
        })
        .collect()
}

/// Builds the SDUs the Rust side sends. The peer echoes them unchanged.
fn rust_sdu(index: u32) -> Vec<u8> {
    let length = 150 + usize::try_from(index % 4).expect("small index") * 100;
    (0..length)
        .map(|offset| {
            (index
                .wrapping_mul(53)
                .wrapping_add((offset as u32).wrapping_mul(17))
                .wrapping_add(3)) as u8
        })
        .collect()
}

fn peer_bytes() -> u32 {
    (0..ERTM_PACKETS)
        .map(|index| peer_sdu(index).len() as u32)
        .sum()
}

fn rust_bytes() -> u32 {
    (0..ERTM_PACKETS)
        .map(|index| rust_sdu(index).len() as u32)
        .sum()
}

#[derive(Debug)]
enum ErtmEvent {
    Data { cid: ChannelId, data: Vec<u8> },
    Closed { cid: ChannelId, reason: Status },
}

fn service_ertm(
    link: &mut HciLink,
    clock: &Clock,
    events: &mut Vec<ErtmEvent>,
) -> Result<(), String> {
    link.service(clock.now(), |_, event| {
        match event {
            CoreEvent::L2capData { cid, data, .. } => events.push(ErtmEvent::Data {
                cid,
                data: data.to_vec(),
            }),
            CoreEvent::L2capChannelClosed { cid, reason, .. } => {
                events.push(ErtmEvent::Closed { cid, reason });
            }
            CoreEvent::InitFailed { stage, status } => {
                return Err(format!(
                    "HCI initialization failed at {stage:?}: {status:?}"
                ));
            }
            CoreEvent::Disconnected { reason, .. } => {
                return Err(format!("the link disconnected: {reason:?}"));
            }
            _ => {}
        }
        Ok(())
    })
}

/// Pages the peer, waits for the ACL link, and opens an ERTM channel to its
/// raw L2CAP service.
fn open_ertm_channel(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
) -> Result<(ConnHandle, ChannelId), String> {
    let start = StdInstant::now();
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .map_err(|error| format!("cannot page the peer: {error:?}"))?;

    let handle = loop {
        service_ertm(link, clock, events)?;
        if let Some(connection) = link.stack.connections().next() {
            break connection.handle;
        }
        if link.is_closed() {
            return Err("peer closed the transport before the link was established".into());
        }
        if start.elapsed() >= timeout {
            return Err("the link was not established in time".into());
        }
    };

    let start = StdInstant::now();
    let cid = loop {
        match link.stack.l2cap_connect_with_params(
            clock.now(),
            handle,
            ERTM_PSM,
            ertm_channel_params(),
        ) {
            Ok(cid) => break cid,
            Err(Error::WouldBlock) => {
                service_ertm(link, clock, events)?;
                if start.elapsed() >= timeout {
                    return Err("L2CAP signaling stayed busy".into());
                }
            }
            Err(error) => return Err(format!("cannot open the ERTM channel: {error:?}")),
        }
    };

    let start = StdInstant::now();
    loop {
        service_ertm(link, clock, events)?;
        let closed = events.iter().find_map(|event| match event {
            ErtmEvent::Closed {
                cid: closed,
                reason,
            } if *closed == cid => Some(*reason),
            _ => None,
        });
        match link.stack.l2cap_channel(cid) {
            Some(info) if info.state == ChannelState::Open => return Ok((handle, cid)),
            None => {
                return Err(match closed {
                    Some(reason) => format!("the ERTM channel closed before opening ({reason:?})"),
                    None => "the peer rejected the ERTM channel".to_string(),
                });
            }
            Some(_) => {}
        }
        if start.elapsed() >= timeout {
            return Err("the ERTM channel did not open in time".into());
        }
    }
}

struct ErtmExchange {
    counters: ErtmCounters,
}

/// Sends one SDU at a time, waits for its echo, and records the peer's own
/// SDUs. The core retains one SDU per direction, so the next send waits until
/// the previous echo proves the SDU was acknowledged.
fn exchange_ertm(
    link: &mut HciLink,
    clock: &Clock,
    cid: ChannelId,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
) -> Result<ErtmExchange, String> {
    let mut sent = 0u32;
    let mut echoes = 0u32;
    let mut peer_sdus = 0u32;
    let start = StdInstant::now();

    while echoes < ERTM_PACKETS || peer_sdus < ERTM_PACKETS {
        service_ertm(link, clock, events)?;

        for event in events.drain(..) {
            match event {
                ErtmEvent::Data {
                    cid: data_cid,
                    data,
                } if data_cid == cid => {
                    if echoes < ERTM_PACKETS && data == rust_sdu(echoes) {
                        echoes += 1;
                    } else if peer_sdus < ERTM_PACKETS && data == peer_sdu(peer_sdus) {
                        peer_sdus += 1;
                    } else {
                        return Err(format!(
                            "unexpected ERTM SDU ({} bytes) after {echoes} echoes and \
                             {peer_sdus} peer SDUs",
                            data.len()
                        ));
                    }
                }
                ErtmEvent::Closed {
                    cid: closed,
                    reason,
                } if closed == cid => {
                    return Err(format!(
                        "the ERTM channel closed ({reason:?}) after {echoes} echoes and \
                         {peer_sdus} peer SDUs"
                    ));
                }
                _ => {}
            }
        }

        if sent < ERTM_PACKETS && echoes >= sent {
            match link.stack.l2cap_send(cid, &rust_sdu(sent)) {
                Ok(()) => sent += 1,
                Err(Error::WouldBlock) => {}
                Err(error) => return Err(format!("cannot send ERTM SDU {sent}: {error:?}")),
            }
        }

        if start.elapsed() >= timeout {
            return Err(format!(
                "ERTM exchange stalled after {echoes} echoes and {peer_sdus} peer SDUs; \
                 sent {sent}"
            ));
        }
    }

    let counters = link
        .stack
        .l2cap_ertm_counters(cid)
        .ok_or_else(|| "the ERTM channel has no counters".to_string())?;
    Ok(ErtmExchange { counters })
}

fn close_ertm_channel(
    link: &mut HciLink,
    clock: &Clock,
    cid: ChannelId,
    timeout: StdDuration,
) -> Result<(), String> {
    let _ = link.stack.l2cap_disconnect(cid);
    let mut events = Vec::new();
    let start = StdInstant::now();

    loop {
        service_ertm(link, clock, &mut events)?;
        if events
            .iter()
            .any(|event| matches!(event, ErtmEvent::Closed { cid: closed, .. } if *closed == cid))
        {
            return Ok(());
        }
        events.clear();
        if link.is_closed() {
            return Err("peer closed the transport before the channel closed".into());
        }
        if start.elapsed() >= timeout {
            return Err("the ERTM channel did not close in time".into());
        }
    }
}

/// Spawns the BTstack raw ERTM peer, brings up the link, and opens the channel.
///
/// The returned event buffer preserves SDUs that BTstack already sent while
/// the channel was completing configuration; discarding them would lose the
/// first few peer SDUs.
fn start_ertm_peer() -> (Peer, HciLink, Clock, ChannelId, Vec<ErtmEvent>) {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Ertm,
        scenario: PeerScenario::Stream,
        packets: ERTM_PACKETS,
        duration: StdDuration::from_secs(40),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = Vec::new();
    let (_handle, cid) =
        open_ertm_channel(&mut link, &clock, StdDuration::from_secs(10), &mut events)
            .expect("the ERTM channel should open");
    (peer, link, clock, cid, events)
}

fn assert_ertm_outcome(outcome: &support::interop::PeerOutcome) {
    outcome
        .require_success()
        .expect("BTstack ERTM peer should succeed");
    assert_eq!(outcome.text("role"), Some("ertm"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack reported an ERTM error: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.u32("sdus_sent").expect("sdus_sent field"),
        ERTM_PACKETS,
        "BTstack sent the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("sdus_received").expect("sdus_received field"),
        ERTM_PACKETS,
        "BTstack received the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("bytes_sent").expect("bytes_sent field"),
        peer_bytes(),
        "BTstack reported the wrong number of sent bytes"
    );
    assert_eq!(
        outcome.u32("bytes_received").expect("bytes_received field"),
        rust_bytes(),
        "BTstack reported the wrong number of received bytes"
    );
    assert!(
        !outcome
            .bool("ertm_channel_open")
            .expect("ertm_channel_open field"),
        "BTstack still reports an open ERTM channel"
    );
    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "open") >= 1,
        "BTstack did not report the ERTM channel opening: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "BTstack did not report the ERTM channel closing: `{events}`"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_ertm_channel_exchanges_data_with_a_btstack_peer() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    assert_eq!(info.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(info.local_mtu, 672);
    let remote = info.remote_ertm.expect("BTstack did not configure ERTM");
    assert!(remote.fcs, "BTstack disabled FCS");
    assert!(
        remote.mps >= ERTM_MPS,
        "BTstack advertised an MPS smaller than ours: {}",
        remote.mps
    );
    assert_eq!(
        remote.tx_window, ERTM_TX_WINDOW,
        "unexpected remote TX window"
    );
    assert_eq!(
        remote.retransmission_timeout, 2_000,
        "unexpected remote retransmission timeout"
    );
    assert_eq!(
        remote.monitor_timeout, 12_000,
        "unexpected remote monitor timeout"
    );
    assert_eq!(info.remote_mtu, Some(672), "unexpected remote MTU");

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should complete");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );
    assert_eq!(
        result.counters.sequence_errors, 0,
        "the peer violated the ERTM sequence: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_ertm_channel_retransmits_to_a_btstack_peer() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    let remote_cid = info.remote_cid.expect("the peer CID should be known");

    // Drop the first fragment of the first I-frame we send. BTstack never sees
    // that frame, so only our retransmission can complete the SDU.
    link.drop_next_outgoing_acl(remote_cid, 1);

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should complete despite the drop");
    assert!(
        result.counters.retransmissions >= 1,
        "the stack did not retransmit the dropped I-frame: {:?}",
        result.counters
    );
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_ertm_channel_accepts_retransmissions_from_a_btstack_peer() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer();

    // Drop the next I-frame the peer sends before the stack sees it. BTstack
    // must retransmit it for the exchange to complete.
    link.drop_next_incoming_acl(cid.raw(), 1);

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should complete despite the drop");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}
