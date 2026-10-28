//! Shared live harness for the full-reverse A2DP-to-HFP switch.
//!
//! The combined peer is an A2DP source plus an HFP Audio Gateway. Our side is
//! an A2DP sink and a Hands-Free unit, so this is the mirror image of
//! [`super::a2dp_hfp`]: the peer pages us, discovers our Audio Sink record, and
//! drives the stream, while we open the HFP service-level connection over the
//! same ACL link.
//!
//! The test streams media first, lets the peer suspend the AVDTP stream, opens
//! the HFP SLC, runs the call, and exchanges CVSD PCM in both directions where
//! the peer supports it. Closing the SLC is the peer's cue to resume A2DP, which
//! proves both profiles really share the link.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{A2dpEvent, A2dpSink, SinkConfig, SinkState};
use bt_classic_core::{
    DefaultStack, Event as CoreEvent, Instant, PsmPolicy, SdpConfig, ServiceRecord, StackConfig,
    sdp_records,
};
use bt_classic_hfp::CallState;
use bt_classic_hfp::hfp::{DefaultHfpHandsFree, HfpConfig, HfpEvent, HfpFacade};
use bt_classic_rfcomm::PSM as RFCOMM_PSM;
use bt_classic_tests::support::{
    a2dp as shared_a2dp, hfp as shared_hfp, pending::PendingSco, record::CoreRecord,
};

use super::a2dp::{event_count, wait_initialized};
use super::hfp::{
    AUDIO_BYTES, AUDIO_PACKETS, AUDIO_SAMPLES_PER_PACKET, HfpCapabilities, HfpCodec,
    SERVER_CHANNEL, audio_payload,
};
use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
};

/// A2DP packets the peer source sends before it suspends. It sends two more
/// after the HFP session closes.
const A2DP_PACKETS: u32 = AUDIO_PACKETS;

/// PCM samples read from our sink in each A2DP phase.
const SINK_PCM_SAMPLES: usize = 128;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

const HF_FEATURES: u16 = 0x0077;
const WIDEBAND_HF_FEATURES: u16 = 0x02f7;
const PROFILE_VERSION: u16 = 0x0105;
const WIDEBAND_PROFILE_VERSION: u16 = 0x0106;

static HF_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_hands_free_record!(SERVER_CHANNEL, HF_FEATURES, PROFILE_VERSION);
static WIDEBAND_HF_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hfp_hands_free_record!(
    SERVER_CHANNEL,
    WIDEBAND_HF_FEATURES,
    WIDEBAND_PROFILE_VERSION
);
static HF_DATABASE: &[ServiceRecord] =
    sdp_records![bt_classic_a2dp::sdp::AUDIO_SINK_RECORD, HF_RECORDS[0]];
static WIDEBAND_HF_DATABASE: &[ServiceRecord] = sdp_records![
    bt_classic_a2dp::sdp::AUDIO_SINK_RECORD,
    WIDEBAND_HF_RECORDS[0]
];

/// Our stack accepts the peer source's ACL connection and advertises the
/// Audio Sink record it discovers through SDP.
fn stack_config(wideband: bool) -> StackConfig {
    StackConfig {
        scan_enable: bt_classic_core::ScanEnable::Page,
        auto_accept_connections: true,
        accept_incoming_sco: true,
        sdp: SdpConfig {
            server: Some(if wideband {
                WIDEBAND_HF_DATABASE
            } else {
                HF_DATABASE
            }),
            ..SdpConfig::default()
        },
        ..StackConfig::default()
    }
}

/// A live peer source + Audio Gateway plus our A2DP sink and Hands-Free unit.
pub struct A2dpSinkHfpHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    sink: A2dpSink,
    hfp: DefaultHfpHandsFree,
    sink_events: Vec<A2dpEvent>,
    hfp_events: Vec<HfpEvent>,
    pending_sco: PendingSco,
    codec: HfpCodec,
    capabilities: HfpCapabilities,
}

impl A2dpSinkHfpHarness {
    /// Spawns the combined peer and waits for it to page us and start media.
    ///
    /// `sink_config` must describe a codec configuration the peer source can
    /// encode; peers advertise different SBC capability sets.
    pub fn start(
        codec: HfpCodec,
        capabilities: HfpCapabilities,
        secure: bool,
        sink_config: SinkConfig,
    ) -> Result<Self, String> {
        let wideband = codec.wideband();
        let clock = Clock::new();
        let options = PeerOptions {
            role: PeerRole::A2dpSourceAudioGateway,
            scenario: PeerScenario::Stream,
            packets: A2DP_PACKETS,
            duration: PEER_DURATION,
            wideband,
            acl_mtu: None,
            tuning: PeerTuning::default(),
        };
        let mut peer = if secure {
            Peer::spawn_encrypted(options)
        } else {
            Peer::spawn(options)
        }
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultStack::new(stack_config(wideband)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        // `wait_initialized` registers the AVDTP PSM for our listening sink.
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        link.stack
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        let mut sink =
            A2dpSink::new(sink_config).map_err(|error| format!("create sink: {error:?}"))?;
        sink.listen(clock.now())
            .map_err(|error| format!("listen for an inbound stream: {error:?}"))?;
        let config = HfpConfig {
            server_channel: SERVER_CHANNEL,
            ..HfpConfig::hands_free()
        }
        .with_wideband(wideband);
        let hfp = DefaultHfpHandsFree::new(config)
            .map_err(|error| format!("create the HFP Hands-Free unit: {error:?}"))?;

        if secure {
            // The peer source requires an encrypted link before it opens A2DP.
            // Answer its pairing prompts as they arrive; we never page it.
            link.answer_security(true);
        }

        peer.signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let mut harness = Self {
            peer,
            link,
            clock,
            sink,
            hfp,
            sink_events: Vec::new(),
            hfp_events: Vec::new(),
            pending_sco: PendingSco::new(false),
            codec,
            capabilities,
        };
        harness.wait_sink_state(SinkState::Streaming, StdDuration::from_secs(15))?;
        Ok(harness)
    }

    /// Services the link, both profiles, and their deferred operations.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            sink,
            hfp,
            sink_events,
            hfp_events,
            pending_sco,
            ..
        } = self;

        let mut failure = None;
        link.service(now, |now, event| {
            match &event {
                CoreEvent::InitFailed { stage, status } => {
                    failure = Some(format!(
                        "HCI initialization failed at {stage:?}: {status:?}"
                    ));
                }
                CoreEvent::ConnectionFailed { addr, status } => {
                    failure = Some(format!("connection to {addr} failed: {status:?}"));
                }
                _ => {}
            }
            if let Some(record) = CoreRecord::from_core(event) {
                if let Some(input) = shared_a2dp::input(&record) {
                    sink.handle_core_event(now, input).map_err(|error| {
                        format!("the A2DP sink rejected a core event: {error:?}")
                    })?;
                }
                if let Some(input) = shared_hfp::input(&record) {
                    hfp.handle_core_event(now, input).map_err(|error| {
                        format!("the HFP endpoint rejected a core event: {error:?}")
                    })?;
                }
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("retry deferred L2CAP operations: {error}"))?;
        pending_sco
            .retry(&mut link.stack)
            .map_err(|error| format!("retry deferred SCO sends: {error}"))?;

        apply_actions(link, now, sink, hfp, pending_sco)?;
        sink.handle_timeout(now);
        hfp.handle_timeout(now);
        apply_actions(link, now, sink, hfp, pending_sco)?;

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("retry deferred L2CAP operations: {error}"))?;
        pending_sco
            .retry(&mut link.stack)
            .map_err(|error| format!("retry deferred SCO sends: {error}"))?;

        while let Some(event) = sink.poll_event() {
            match event {
                A2dpEvent::Error(error) => {
                    return Err(format!("the A2DP sink reported an error: {error:?}"));
                }
                other => sink_events.push(other),
            }
        }
        while let Some(event) = hfp.poll_event() {
            match event {
                HfpEvent::Error(error) => {
                    return Err(format!("the HFP endpoint reported an error: {error:?}"));
                }
                other => hfp_events.push(other),
            }
        }
        Ok(())
    }

    /// Waits until the peer's suspended stream is active again.
    pub fn wait_sink_streaming(&mut self) -> Result<(), String> {
        self.wait_sink_state(SinkState::Streaming, StdDuration::from_secs(15))
    }

    /// Waits for the peer source to suspend the stream.
    pub fn wait_sink_suspended(&mut self) -> Result<(), String> {
        self.wait_sink_state(SinkState::Suspended, StdDuration::from_secs(15))
    }

    /// Opens the HFP service-level connection from our Hands-Free unit.
    ///
    /// The peer pages us, so the ACL handle arrives through the core event
    /// stream rather than from a `connect` call.
    pub fn start_hfp_slc(&mut self) -> Result<(), String> {
        self.wait_until(CONNECT_TIMEOUT, |harness| {
            harness.link.stack.connections().next().is_some()
        })?;
        let now = self.clock.now();
        self.hfp
            .connect(now, PEER_ADDR)
            .map_err(|error| format!("cannot start the HFP SLC: {error:?}"))?;
        self.wait_for_event(CONNECT_TIMEOUT, |event| {
            matches!(event, HfpEvent::ServiceLevelConnection { .. })
        })?;
        if !self.hfp.is_connected() {
            return Err("the HFP endpoint did not report a connected session".into());
        }
        if self.hfp.peer_features() == 0 {
            return Err("the peer did not report its HFP features".into());
        }
        Ok(())
    }

    /// Answers the incoming call the peer Audio Gateway rings and waits for SCO
    /// audio.
    pub fn start_call(&mut self) -> Result<(), String> {
        let expected = self.codec.audio_codec();
        // The peer Audio Gateway rings as soon as the SLC is up.
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, HfpEvent::Ring { .. })
        })?;
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                HfpEvent::CallState {
                    state: CallState::Incoming,
                    ..
                }
            )
        })?;
        self.set_gains()?;
        let now = self.clock.now();
        self.hfp
            .answer(now)
            .map_err(|error| format!("cannot answer the call: {error:?}"))?;

        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                HfpEvent::AudioConnected { codec: seen, .. } if *seen == expected
            )
        })?;
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                HfpEvent::CallState {
                    state: CallState::Active,
                    ..
                }
            )
        })?;
        if !self.hfp.is_audio_active() {
            return Err("the HFP audio link is not active".into());
        }
        if self.hfp.codec() != expected {
            return Err(format!(
                "the negotiated codec was {:?}, expected {:?}",
                self.hfp.codec(),
                expected
            ));
        }
        Ok(())
    }

    fn set_gains(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.hfp
            .set_speaker_gain(now, 7)
            .map_err(|error| format!("cannot set the speaker gain: {error:?}"))?;
        self.pump()?;
        let now = self.clock.now();
        self.hfp
            .set_microphone_gain(now, 7)
            .map_err(|error| format!("cannot set the microphone gain: {error:?}"))?;
        self.pump()?;
        self.drain(StdDuration::from_millis(300))
    }

    /// Exchanges the deterministic PCM sequence in both directions.
    pub fn exchange_audio(&mut self) -> Result<(), String> {
        let payload = audio_payload();
        let mut offset = 0;
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        while offset < payload.len() {
            let written = self
                .hfp
                .write_pcm(&payload[offset..])
                .map_err(|error| format!("cannot write PCM: {error:?}"))?;
            if written == 0 {
                if StdInstant::now() >= deadline {
                    return Err(format!(
                        "the PCM ring did not drain ({} of {} samples buffered)",
                        self.hfp.buffered_samples(),
                        payload.len()
                    ));
                }
                self.pump()?;
                continue;
            }
            offset += written;
        }
        self.wait_for_tx_drained()?;

        let received = self.read_pcm_bytes(AUDIO_BYTES)?;
        if received != payload {
            return Err("the peer PCM sequence did not match".into());
        }
        Ok(())
    }

    /// Hangs up and closes the HFP SLC, which tells the peer to resume A2DP.
    pub fn hang_up_and_close_hfp(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.hfp
            .hang_up(now)
            .map_err(|error| format!("cannot hang up: {error:?}"))?;
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, HfpEvent::AudioDisconnected { .. })
        })?;

        let now = self.clock.now();
        self.hfp
            .disconnect(now)
            .map_err(|error| format!("cannot disconnect the HFP session: {error:?}"))?;
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, HfpEvent::Disconnected { .. })
        })
    }

    /// Reads decoded PCM from the sink and fails if it is entirely silent.
    pub fn read_sink_pcm(&mut self) -> Result<Vec<i16>, String> {
        let samples = self.read_pcm_samples(SINK_PCM_SAMPLES)?;
        if !samples.iter().any(|sample| *sample != 0) {
            return Err("the sink decoded only silence".into());
        }
        Ok(samples)
    }

    /// Returns the recorded A2DP events.
    pub fn sink_events(&self) -> &[A2dpEvent] {
        &self.sink_events
    }

    /// Returns the recorded HFP events.
    pub fn hfp_events(&self) -> &[HfpEvent] {
        &self.hfp_events
    }

    /// Waits for the peer to exit and validates its combined result.
    pub fn finish(mut self) -> Result<(), String> {
        let deadline = StdInstant::now() + FINISH_TIMEOUT;
        loop {
            if let Err(error) = self.pump() {
                if let Some(outcome) = self.peer.try_finish()? {
                    return assert_outcome(&outcome, self.codec, self.capabilities);
                }
                return Err(error);
            }
            if let Some(outcome) = self.peer.try_finish()? {
                return assert_outcome(&outcome, self.codec, self.capabilities);
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the peer did not exit; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    fn wait_sink_state(&mut self, desired: SinkState, timeout: StdDuration) -> Result<(), String> {
        self.wait_until(timeout, |harness| harness.sink.state() == desired)
    }

    fn wait_for_event<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
    where
        F: FnMut(&HfpEvent) -> bool,
    {
        self.wait_until(timeout, |harness| {
            harness.hfp_events.iter().any(&mut predicate)
        })
    }

    fn wait_until<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if predicate(self) {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out after {timeout:?}; sink state {:?}; HFP events {:?}; \
                     peer log:\n{}",
                    self.sink.state(),
                    self.hfp_events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    fn wait_for_tx_drained(&mut self) -> Result<(), String> {
        self.wait_until(EVENT_TIMEOUT, |harness| harness.hfp.buffered_samples() == 0)
    }

    fn read_pcm_samples(&mut self, expected: usize) -> Result<Vec<i16>, String> {
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        let mut received = Vec::new();
        let mut buffer = [0i16; 512];
        loop {
            self.pump()?;
            loop {
                let read = self.sink.read_pcm(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected {
                received.truncate(expected);
                return Ok(received);
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport before PCM arrived; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "decoded {} of {expected} PCM samples; peer log:\n{}",
                    received.len(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    fn read_pcm_bytes(&mut self, expected: usize) -> Result<Vec<i8>, String> {
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        let mut received = Vec::new();
        let mut buffer = [0i8; 256];
        loop {
            self.pump()?;
            loop {
                let read = self.hfp.read_pcm(&mut buffer);
                if read == 0 {
                    break;
                }
                received.extend_from_slice(&buffer[..read]);
            }
            if received.len() >= expected {
                received.truncate(expected);
                return Ok(received);
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport before PCM arrived; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "received {} of {expected} PCM samples; peer log:\n{}",
                    received.len(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    fn drain(&mut self, duration: StdDuration) -> Result<(), String> {
        let deadline = StdInstant::now() + duration;
        while StdInstant::now() < deadline && !self.link.is_closed() {
            self.pump()?;
        }
        Ok(())
    }
}

fn apply_actions(
    link: &mut HciLink,
    now: Instant,
    sink: &mut A2dpSink,
    hfp: &mut DefaultHfpHandsFree,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    while let Some(action) = sink.poll_action() {
        link.apply(now, action)?;
    }
    while let Some(action) = hfp.poll_action() {
        shared_hfp::apply_action(&mut link.stack, now, action, &mut link.pending, pending_sco)?;
    }
    Ok(())
}

fn assert_outcome(
    outcome: &PeerOutcome,
    codec: HfpCodec,
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    outcome.require_success()?;

    if !outcome.bool("valid")? {
        return Err(format!(
            "the peer rejected the A2DP stream: {:?}; peer log:\n{}",
            outcome.text("error"),
            outcome.log_tail
        ));
    }
    if outcome.text("configured") != Some("true") {
        return Err(format!(
            "the peer did not configure a stream; error: {:?}; peer log:\n{}",
            outcome.text("error"),
            outcome.log_tail
        ));
    }
    if outcome.text("configured_codec") != Some("sbc") {
        return Err(format!(
            "the peer configured {:?} instead of SBC",
            outcome.text("configured_codec")
        ));
    }
    // The peer sends the initial batch, then two packets after the HFP session
    // closes.
    let sent = outcome.u32("packets_sent")?;
    if sent < A2DP_PACKETS + 2 {
        return Err(format!(
            "the peer sent {sent} of {} A2DP packets",
            A2DP_PACKETS + 2
        ));
    }

    let events = outcome.text("events").unwrap_or_default();
    if event_count(events, "start") < 2 {
        return Err(format!(
            "the peer saw {} Start transitions, expected two: `{events}`",
            event_count(events, "start")
        ));
    }
    if event_count(events, "suspend") < 1 {
        return Err(format!("the peer saw no Suspend transition: `{events}`"));
    }
    if event_count(events, "close") < 1 {
        return Err(format!("the peer saw no Close transition: `{events}`"));
    }

    for (field, description) in [
        ("hfp_slc", "the service-level connection"),
        ("hfp_ring", "RING"),
        ("hfp_answer", "answer"),
        ("hfp_audio", "SCO audio"),
    ] {
        if !outcome.bool(field)? {
            return Err(format!(
                "the peer did not observe {description} ({field}); error: {:?}; \
                 result: {:?}; peer log:\n{}",
                outcome.text("error"),
                outcome.fields,
                outcome.log_tail
            ));
        }
    }
    if capabilities.peer_volume && !outcome.bool("hfp_volume")? {
        return Err(format!(
            "the peer did not observe a volume change; peer log:\n{}",
            outcome.log_tail
        ));
    }
    if outcome.text("hfp_codec") != Some(codec.result_name()) {
        return Err(format!(
            "the peer negotiated {:?} instead of {}",
            outcome.text("hfp_codec"),
            codec.result_name()
        ));
    }
    if capabilities.audio_data && codec == HfpCodec::Cvsd {
        if !outcome.bool("hfp_audio_valid")? {
            return Err("the peer rejected the PCM sequence".into());
        }
        let expected = AUDIO_BYTES as u32;
        let received = outcome.u32("hfp_audio_rx")?;
        if received < expected.saturating_sub(AUDIO_SAMPLES_PER_PACKET as u32) {
            return Err(format!(
                "the peer received {received} of {expected} HFP PCM bytes"
            ));
        }
        let sent = outcome.u32("hfp_audio_tx")?;
        if sent != expected {
            return Err(format!("the peer sent {sent} of {expected} HFP PCM bytes"));
        }
    }
    if !outcome.bool("hfp_valid")? {
        return Err(format!(
            "the peer rejected the HFP session: {:?}",
            outcome.text("error")
        ));
    }
    Ok(())
}

/// Runs the full-reverse switch: the peer is the A2DP source and the HFP Audio
/// Gateway, while our side is the A2DP sink and Hands-Free unit.
///
/// `sink_config` follows the peer's advertised SBC capabilities; the Zephyr
/// source's encoder needs a wider configuration than the narrow default.
pub fn sink_hands_free_switches_from_a2dp_to_hfp(
    codec: HfpCodec,
    capabilities: HfpCapabilities,
    secure: bool,
    sink_config: SinkConfig,
) -> Result<(), String> {
    let mut harness = A2dpSinkHfpHarness::start(codec, capabilities, secure, sink_config)?;

    // The peer streams first and then suspends. Read media from both phases.
    harness.read_sink_pcm()?;
    harness.wait_sink_suspended()?;
    if harness.sink.state() != SinkState::Suspended {
        return Err("the A2DP sink did not report the suspension".into());
    }

    harness.start_hfp_slc()?;
    harness.start_call()?;
    if !harness
        .sink_events()
        .iter()
        .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    {
        return Err("the A2DP sink never reported streaming".into());
    }
    if !harness
        .hfp_events()
        .iter()
        .any(|event| matches!(event, HfpEvent::AudioConnected { .. }))
    {
        return Err("the HFP endpoint never reported audio".into());
    }
    if capabilities.audio_data && codec == HfpCodec::Cvsd {
        harness.exchange_audio()?;
    }

    // Closing the SLC is the peer source's cue to resume A2DP on the same link.
    harness.hang_up_and_close_hfp()?;
    harness.wait_sink_streaming()?;
    harness.read_sink_pcm()?;
    if harness.link.is_closed() {
        return Err("the link closed with the HFP session".into());
    }
    harness.finish()
}
